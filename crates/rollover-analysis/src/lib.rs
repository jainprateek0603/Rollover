//! System model (C library, distribution, kernel) and the rule engine.
//!
//! [`scan`] runs the pipeline of docs/ARCHITECTURE.md section 5 for a directory or a single
//! ELF file and returns the canonical [`Report`]: inventory, facts (in parallel on the
//! current rayon pool), system model with linking, rules, suppressions, summary.
#![forbid(unsafe_code)]

pub mod catalogue;
pub mod classify;
pub mod config;
pub mod glob;
pub mod heuristics;
pub mod image;
pub mod inventory;
pub mod link;
pub mod system;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use rollover_elf::{Needles, Options as ElfOptions};
use rollover_fs::WalkLimits;
use rollover_kb::{Kb, Version};
use rollover_model::{
    ByteStr, Dependency, Evidence, Finding, ImageInfo, InputInfo, InputKind, KbInfo, LibcFamily,
    LibcInstance, LinkInfo, ObjectReport, PathText, REPORT_SCHEMA, Report, Risk, RunInfo, Summary,
    SystemInfo, TOOL_VERSION, TimeAbi, TimeMode, ToolInfo,
};

pub mod dynamic;
pub use catalogue::{RULES, rule_info};

use classify::finding;
use link::{Linked, Linker, SearchConfig};

/// Options of one scan.
#[derive(Clone, Debug)]
pub struct ScanOptions {
    /// ELF files larger than this are recorded as issues and not read.
    pub max_file_size: u64,
    pub walk: WalkLimits,
    /// Omit wall-clock facts (start time, duration) from the report.
    pub reproducible: bool,
    /// Suppressions from the configuration file.
    pub suppressions: Vec<config::Suppression>,
    /// Dynamic probe results to merge (`rollover scan --evidence`, v0.4).
    pub dynamic: Vec<rollover_model::ProbeResult>,
    /// Heuristic stage (v0.5); `None` runs without it.
    pub heuristics: Option<heuristics::HeuristicsHandle>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_size: 256 << 20,
            walk: WalkLimits::default(),
            reproducible: false,
            suppressions: Vec::new(),
            dynamic: Vec::new(),
            heuristics: None,
        }
    }
}

/// Strings the ELF stage looks for: every time-symbol name (for `dlsym` lookups and the
/// guarded fallback), the uClibc-ng banner, Rust panic paths and version-shaped strings
/// (the musl version in `libc.so`).
pub fn needles(kb: &Kb) -> Needles {
    let mut prefixes = vec![b"uClibc-ng release".to_vec(), b"/rustc/".to_vec()];
    for c in &kb.time_consumers {
        prefixes.extend(c.strings.iter().map(|s| s.as_bytes().to_vec()));
    }
    Needles::new(kb.all_symbol_names(), prefixes).with_version_strings()
}

/// DWARF assist for RO-LIB-002 (v0.5): when the library describes the bound functions,
/// time types in their interface raise the confidence to Medium; an interface without
/// any (every bound function described, none with a time type) lowers the risk to Info.
fn dwarf_assist(
    f: &mut Finding,
    dwarf: Option<&rollover_model::DwarfSummary>,
    syms: &BTreeSet<ByteStr>,
) {
    let Some(d) = dwarf else { return };
    let mut described = 0usize;
    let mut with_time = Vec::new();
    for s in syms {
        let name = String::from_utf8_lossy(s.as_bytes());
        if let Some(func) = d.functions.iter().find(|x| x.name == name) {
            described += 1;
            if !func.time_types.is_empty() {
                with_time.push(format!("{}({})", func.name, func.time_types.join(", ")));
            }
        }
    }
    if !with_time.is_empty() {
        f.confidence = Some(rollover_model::Confidence::Medium);
        f.evidence.push(Evidence::Note {
            text: format!(
                "DWARF of the library: time types cross the interface: {}",
                with_time.join("; ")
            ),
        });
    } else if described == syms.len() && !d.truncated {
        f.risk = Risk::Info;
        f.evidence.push(Evidence::Note {
            text: "DWARF of the library: none of the bound functions passes a time type".into(),
        });
    }
}

/// Scans a directory (root file system) or a single file.
pub fn scan(path: &Path, kb: &Kb, opts: &ScanOptions) -> std::io::Result<Report> {
    use std::os::unix::ffi::OsStrExt;
    let kind = if std::fs::metadata(path)?.is_dir() {
        InputKind::Directory
    } else {
        InputKind::File
    };
    let input = InputInfo {
        path: PathText::from_bytes(path.as_os_str().as_bytes()),
        kind,
        rootfs: None,
    };
    scan_target(path, input, None, kb, opts)
}

/// Scans `target` (a directory or a single file) and describes the input as `input`:
/// used for a root file system inside a directory (`--rootfs`) and for the root file
/// system of an unpacked firmware image, whose facts come in `image`.
pub fn scan_target(
    path: &Path,
    input: InputInfo,
    image: Option<ImageInfo>,
    kb: &Kb,
    opts: &ScanOptions,
) -> std::io::Result<Report> {
    let started = Instant::now();
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let elf_opts = ElfOptions {
        needles: needles(kb),
    };
    let inv = inventory::build(
        path,
        &opts.walk,
        opts.max_file_size,
        &elf_opts,
        opts.heuristics.as_ref().map(|h| &*h.0),
    )?;

    // ABI per object.
    let abis: Vec<Option<&rollover_kb::Abi>> = inv
        .objects
        .iter()
        .map(|o| kb.match_abi(o.facts.class.bits(), o.facts.machine, o.facts.flags))
        .collect();
    let abi_ids: Vec<Option<String>> = abis.iter().map(|a| a.map(|a| a.id.clone())).collect();

    // C library instances.
    let n = inv.objects.len();
    let instances = system::find_instances(&inv.objects, &abi_ids, kb);
    let bionic = instances.iter().any(|i| i.family == LibcFamily::Bionic);
    let families: Vec<Option<LibcFamily>> = inv
        .objects
        .iter()
        .map(|o| system::object_family(&o.facts, bionic))
        .collect();
    let instance_of: HashMap<usize, usize> = instances
        .iter()
        .enumerate()
        .map(|(k, inst)| (inst.object, k))
        .collect();
    let c_part: Vec<bool> = inv
        .objects
        .iter()
        .map(|o| system::is_c_library_part(&o.facts, &o.paths[0]))
        .collect();

    // Linking: each dynamic object with its own load scope (directory input only).
    let linked: Vec<Option<Linked>> = match (&inv.root, &inv.tree) {
        (Some(root), Some(tree)) => {
            let cfg = SearchConfig::read(root, tree);
            let linker = Linker::new(&inv.objects, &abi_ids, &families, tree, &cfg);
            (0..n)
                .into_par_iter()
                .map(|i| link::is_linkable(&inv.objects[i].facts).then(|| linker.link(i)))
                .collect()
        }
        _ => vec![None; n],
    };

    // The C library instance of each object: the first one in its load scope, else the
    // default instance of its family and ABI.
    let mut inst_idx: Vec<Option<usize>> = vec![None; n];
    let mut bound = vec![false; n];
    for i in 0..n {
        let Some(fam) = families[i] else { continue };
        let found = linked[i].as_ref().and_then(|l| {
            l.scope.iter().find_map(|x| {
                instance_of
                    .get(&x.object)
                    .copied()
                    .filter(|&k| instances[k].family == fam)
            })
        });
        if found.is_some() {
            inst_idx[i] = found;
            bound[i] = true;
        } else {
            inst_idx[i] = instances
                .iter()
                .position(|x| x.default && x.family == fam && Some(&x.abi) == abi_ids[i].as_ref());
        }
    }
    let mut users = vec![0u64; instances.len()];
    for k in inst_idx.iter().flatten() {
        users[*k] += 1;
    }

    // Per-object classification. Imports bound outside the C library do not count.
    let mut classified: Vec<classify::Classified> = (0..n)
        .into_par_iter()
        .map(|i| {
            let elsewhere: Vec<bool> = linked[i]
                .as_ref()
                .map(|l| {
                    l.providers
                        .iter()
                        .map(|p| p.is_some_and(|p| !c_part[p]))
                        .collect()
                })
                .unwrap_or_default();
            classify::classify(
                &inv.objects[i].facts,
                abis[i],
                families[i],
                inst_idx[i].map(|k| &instances[k]),
                &elsewhere,
                kb,
                inv.objects[i].heur.as_ref(),
            )
        })
        .collect();

    // Graph rules (RO-LIB-002, RO-LIB-003) over the classified objects.
    let path_of = |i: usize| PathText::from_bytes(&inv.objects[i].paths[0]);
    let mut graph_findings: Vec<Vec<Finding>> = vec![Vec::new(); n];
    for i in 0..n {
        let Some(l) = &linked[i] else { continue };
        let mut edges: BTreeMap<usize, BTreeSet<ByteStr>> = BTreeMap::new();
        for (imp, p) in inv.objects[i].facts.imports.iter().zip(&l.providers) {
            if let Some(p) = *p {
                if p != i && !c_part[p] {
                    edges.entry(p).or_default().insert(imp.name.clone());
                }
            }
        }
        for (&p, syms) in &edges {
            let (a, b) = (classified[i].time_abi, classified[p].time_abi);
            if matches!(
                (a, b),
                (TimeAbi::Time64, TimeAbi::Time32) | (TimeAbi::Time32, TimeAbi::Time64)
            ) {
                let mut f = finding(
                    "RO-LIB-002",
                    vec![
                        Evidence::Dependency {
                            from: path_of(i),
                            to: path_of(p),
                            symbols: syms.iter().cloned().collect(),
                        },
                        Evidence::Note {
                            text: format!(
                                "this object is {}, the library is {}",
                                a.name(),
                                b.name()
                            ),
                        },
                    ],
                );
                dwarf_assist(&mut f, inv.objects[p].facts.dwarf.as_ref(), syms);
                graph_findings[i].push(f);
            }
        }
        let mut seen = BTreeSet::new();
        for r in l.needed.iter().flatten() {
            if r.object == i || c_part[r.object] || !seen.insert(r.object) {
                continue;
            }
            let high: BTreeSet<&str> = classified[r.object]
                .findings
                .iter()
                .filter(|f| f.risk == Risk::High)
                .map(|f| f.rule)
                .collect();
            if high.is_empty() {
                continue;
            }
            graph_findings[i].push(finding(
                "RO-LIB-003",
                vec![
                    Evidence::Dependency {
                        from: path_of(i),
                        to: path_of(r.object),
                        symbols: edges
                            .get(&r.object)
                            .map(|s| s.iter().cloned().collect())
                            .unwrap_or_default(),
                    },
                    Evidence::Note {
                        text: format!(
                            "High findings of the library: {}",
                            high.into_iter().collect::<Vec<_>>().join(", ")
                        ),
                    },
                ],
            ));
        }
    }
    for (c, extra) in classified.iter_mut().zip(graph_findings) {
        c.findings.extend(extra);
    }

    let mut objects = Vec::with_capacity(n);
    for (idx, (o, c)) in inv.objects.iter().zip(classified).enumerate() {
        let link = linked[idx].as_ref().map(|l| LinkInfo {
            dependencies: o
                .facts
                .needed
                .iter()
                .zip(&l.needed)
                .map(|(name, r)| Dependency {
                    name: name.clone(),
                    path: r.as_ref().map(|r| path_of(r.object)),
                    found_via: r.as_ref().map(|r| r.source),
                    symbols: r.as_ref().map_or(0, |r| {
                        l.providers.iter().filter(|p| **p == Some(r.object)).count() as u64
                    }),
                })
                .collect(),
            libc: bound[idx]
                .then(|| inst_idx[idx].map(|k| path_of(instances[k].object)))
                .flatten(),
            unresolved_symbols: o
                .facts
                .imports
                .iter()
                .zip(&l.providers)
                .filter(|(imp, p)| p.is_none() && !imp.weak)
                .count() as u64,
            missing_versions: l.missing_versions.clone(),
        });
        objects.push(ObjectReport {
            path: PathText::from_bytes(&o.paths[0]),
            same_content: o.paths[1..]
                .iter()
                .map(|p| PathText::from_bytes(p))
                .collect(),
            sha256: o.sha256.clone(),
            size: o.size,
            kind: o.facts.kind,
            class: o.facts.class,
            machine: o.facts.machine,
            abi: abi_ids[idx].clone(),
            linkage: o.facts.linkage,
            sections: o.facts.sections,
            interp: o.facts.interp.clone(),
            needed: o.facts.needed.clone(),
            libc: c.family,
            link,
            time_abi: c.time_abi,
            unknown_reason: c.reason,
            runtime: o.facts.runtime.clone(),
            status: c.status,
            findings: c.findings,
            heuristics: o.heur.clone().filter(|h| {
                h.syscall_sites > 0
                    || h.libc.is_some()
                    || h.symbol_table
                    || h.difftime_bits.is_some()
                    || !h.constants.is_empty()
                    || !h.truncations.is_empty()
                    || !h.notes.is_empty()
            }),
            warnings: o.facts.warnings.clone(),
        });
    }

    // System model and system-level rules.
    let mut system = SystemInfo::default();
    let mut findings: Vec<Finding> = Vec::new();
    for (i, inst) in instances.iter().enumerate() {
        let o = &inv.objects[inst.object];
        let mut evidence = inst.evidence.clone();
        let group = instances
            .iter()
            .filter(|x| x.family == inst.family && x.abi == inst.abi)
            .count();
        if inst.default && group > 1 {
            evidence.push(format!(
                "fallback for {} objects whose library search finds no {} library",
                inst.abi,
                inst.family.name()
            ));
        }
        system.libc.push(LibcInstance {
            family: inst.family,
            abi: Some(inst.abi.clone()),
            version: inst.version.as_ref().map(Version::to_string),
            time64_capable: inst.time64_capable,
            path: Some(PathText::from_bytes(&o.paths[0])),
            evidence,
            users: users[i],
        });
        // RO-LIB-001: the C library has no time64 entry points.
        let abi = kb.abis.iter().find(|a| a.id == inst.abi);
        let mode = abi.map(|a| a.mode(inst.family));
        let lacks = match (inst.family, mode) {
            (LibcFamily::Glibc, Some(TimeMode::Dual))
            | (LibcFamily::Musl, Some(TimeMode::Redirect)) => inst.time64_capable == Some(false),
            (LibcFamily::UclibcNg, Some(TimeMode::Switch)) => inst.time64_capable == Some(false),
            _ => false,
        };
        if lacks && (users[i] > 0 || inst.default) {
            let fact = kb.libc_fact(inst.family);
            let mut ev = vec![Evidence::Libc {
                family: inst.family,
                version: inst.version.as_ref().map(Version::to_string),
                path: Some(PathText::from_bytes(&o.paths[0])),
                detail: inst.evidence.join("; "),
            }];
            if let Some(f) = fact {
                ev.push(Evidence::Kb {
                    key: format!("libc:{}", inst.family.name()),
                    source: format!("time64 since {}: {}", f.time64_since, f.source),
                });
            }
            let mut f = finding("RO-LIB-001", ev);
            if inst.heuristic {
                f.confidence = Some(rollover_model::Confidence::Medium);
            }
            findings.push(f);
        }
        if inst.time64_without_syscalls && (users[i] > 0 || inst.default) {
            findings.push(finding(
                "RO-LIB-004",
                vec![Evidence::Libc {
                    family: inst.family,
                    version: inst.version.as_ref().map(Version::to_string),
                    path: Some(PathText::from_bytes(&o.paths[0])),
                    detail: inst.evidence.join("; "),
                }],
            ));
        }
    }
    if let Some(root) = &inv.root {
        system.distro = system::distro(root);
    }
    system.kernel = system::kernels(&inv.objects);
    if let Some(im) = &image {
        system.kernel.extend(image::kernels(im));
    }
    let syscalls = kb
        .kernel_fact("time64-syscalls")
        .and_then(|k| Version::parse(&k.version));
    let complete = kb
        .kernel_fact("time64-complete")
        .and_then(|k| Version::parse(&k.version));
    for k in &system.kernel {
        let (Some(v), Some(s), Some(c)) =
            (system::kernel_version(&k.version), &syscalls, &complete)
        else {
            continue;
        };
        if k.class.bits() != 32 {
            continue;
        }
        let rule = if &v < s {
            "RO-KRN-001"
        } else if &v < c {
            "RO-KRN-002"
        } else {
            continue;
        };
        findings.push(finding(
            rule,
            vec![Evidence::Kernel {
                version: k.version.clone(),
                source: k.source.clone(),
            }],
        ));
    }
    if let Some(d) = &system.distro {
        for b in kb.baselines.iter().filter(|b| b.distro == d.id) {
            let version_ok = match (&b.max_version, &d.version_id) {
                (None, _) => true,
                (Some(max), Some(v)) => release_at_most(v, max),
                (Some(_), None) => false,
            };
            let abi_ok = objects.iter().any(|o| {
                let Some(id) = &o.abi else { return false };
                b.abis.iter().any(|a| {
                    a == id
                        || (a == "per-libc" && kb.abis.iter().any(|x| &x.id == id && !x.always64))
                })
            });
            if version_ok && abi_ok {
                findings.push(finding(
                    "RO-BASE-001",
                    vec![
                        Evidence::File {
                            path: d.source.clone(),
                            detail: format!(
                                "{} {}",
                                d.id,
                                d.version_id.as_deref().unwrap_or("(no version)")
                            ),
                        },
                        Evidence::Kb {
                            key: format!("baseline:{}", b.key),
                            source: b.source.clone(),
                        },
                    ],
                ));
            }
        }
    }
    // Firmware context: components, time-zone data, image facts (docs/ARCHITECTURE.md 13).
    if let (Some(root), Some(tree)) = (&inv.root, &inv.tree) {
        for (i, c) in image::components(root, tree, &inv.objects, opts.max_file_size) {
            objects[i]
                .findings
                .extend(image::component_findings(kb, &c));
            system.components.push(c);
        }
        system.zoneinfo = image::zoneinfo(root, tree);
    }
    // Heuristic object rules: RO-HEU-004, RO-NTP-002, RO-GPS-001.
    for (i, o) in inv.objects.iter().enumerate() {
        let busybox = system
            .components
            .iter()
            .any(|c| c.name == "busybox" && c.path.text.as_bytes() == o.paths[0].as_slice());
        let extra = heuristics::object_findings(kb, &o.facts, o.heur.as_ref(), &o.paths, busybox);
        objects[i].findings.extend(extra);
    }
    let time32 = objects
        .iter()
        .filter(|o| matches!(o.time_abi, TimeAbi::Time32 | TimeAbi::Mixed))
        .count();
    findings.extend(image::system_findings(
        image.as_ref(),
        system.zoneinfo.as_ref(),
        time32,
    ));

    let mut meta001 = Vec::new();
    if inv.objects.is_empty() {
        meta001.push(Evidence::Note {
            text: "no analysable ELF file in the input".into(),
        });
    }
    let mut meta002 = Vec::new();
    if let Some(im) = &image {
        if im.unknown_chunks > 0 {
            meta001.push(Evidence::Note {
                text: format!(
                    "{} bytes in {} stretches of the image were not identified by the extractor",
                    im.unknown_bytes, im.unknown_chunks
                ),
            });
        }
        if im.extraction.status != "complete" {
            meta002.push(Evidence::Note {
                text: format!(
                    "extraction {}: {}; the analysed tree may be incomplete",
                    im.extraction.status, im.extraction.detail
                ),
            });
        }
        let others: Vec<&str> = im
            .roots
            .iter()
            .filter(|r| !r.analysed)
            .map(|r| r.path.text.as_str())
            .collect();
        if !others.is_empty() {
            meta002.push(Evidence::Note {
                text: format!(
                    "further root file systems not analysed in this run (select one with --rootfs): {}",
                    others.join(", ")
                ),
            });
        }
        if im.roots.is_empty() {
            meta002.push(Evidence::Note {
                text: "no root file system found in the image; the whole extraction directory was analysed".into(),
            });
        }
        if im.kernels.iter().any(|k| k.class.is_none()) {
            meta002.push(Evidence::Note {
                text: "a kernel's word size could not be told (no embedded configuration, no compiler triplet in its banner); RO-KRN-001/002 were not evaluated for it".into(),
            });
        }
    }
    if !meta001.is_empty() {
        findings.push(finding("RO-META-001", meta001));
    }
    findings.push(finding("RO-META-002", meta002));

    let dynamic = opts.dynamic.clone();
    dynamic::apply(&dynamic, &mut objects, &mut findings);
    let suppressions = config::apply(&opts.suppressions, &mut objects, &mut findings);
    for o in &mut objects {
        o.status = classify::status(&o.findings, o.time_abi);
    }
    let summary = summarise(&objects, &findings);
    let run = (!opts.reproducible).then(|| RunInfo {
        started_unix,
        duration_ms: started.elapsed().as_millis() as u64,
    });
    Ok(Report {
        schema: REPORT_SCHEMA,
        tool: ToolInfo {
            name: "rollover",
            version: TOOL_VERSION,
        },
        kb: KbInfo {
            version: kb.version.clone(),
            sha256: kb.sha256.clone(),
            source: kb.source.clone(),
        },
        input,
        image,
        run,
        system,
        summary,
        findings,
        objects,
        issues: inv.issues,
        suppressions,
        dynamic,
        statistics: inv.stats,
    })
}

/// Whether a release (`VERSION_ID`, e.g. "21.02.7") is at most `max` (e.g. "21.02"),
/// comparing only as many components as `max` has: 21.02.7 belongs to the 21.02 series.
fn release_at_most(v: &str, max: &str) -> bool {
    let parts = max.split('.').count();
    let Some(lead) = leading_text(v) else {
        return false;
    };
    let head: Vec<&str> = lead.split('.').take(parts).collect();
    match (Version::parse(&head.join(".")), Version::parse(max)) {
        (Some(v), Some(m)) => v <= m,
        _ => false,
    }
}

fn leading_text(s: &str) -> Option<&str> {
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let t = s[..end].trim_end_matches('.');
    (!t.is_empty()).then_some(t)
}

fn summarise(objects: &[ObjectReport], system: &[Finding]) -> Summary {
    let mut s = Summary {
        objects: objects.len() as u64,
        ..Default::default()
    };
    for o in objects {
        *s.by_status.entry(o.status).or_default() += 1;
        *s.by_time_abi.entry(o.time_abi).or_default() += 1;
    }
    for f in objects.iter().flat_map(|o| &o.findings).chain(system) {
        if f.suppressed.is_some() {
            s.suppressed += 1;
            continue;
        }
        *s.findings_by_risk.entry(f.risk).or_default() += 1;
        s.highest_risk = s.highest_risk.max(Some(f.risk));
    }
    s
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod release_tests {
    use super::release_at_most;

    #[test]
    fn releases_compare_within_the_series() {
        assert!(release_at_most("21.02.7", "21.02"));
        assert!(release_at_most("21.02", "21.02"));
        assert!(release_at_most("19.07.10", "21.02"));
        assert!(!release_at_most("22.03.5", "21.02"));
        assert!(release_at_most("12", "12"));
        assert!(release_at_most("12.4", "12"));
        assert!(!release_at_most("13", "12"));
        assert!(!release_at_most("SNAPSHOT", "21.02"));
    }
}
