//! System model (C library, distribution, kernel) and the rule engine.
//!
//! [`scan`] runs the pipeline of docs/ARCHITECTURE.md section 5 for a directory or a single
//! ELF file and returns the canonical [`Report`]: inventory, facts (in parallel on the
//! current rayon pool), system model, rules, summary.
#![forbid(unsafe_code)]

pub mod catalogue;
pub mod classify;
pub mod inventory;
pub mod system;

use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rollover_elf::{Needles, Options as ElfOptions};
use rollover_fs::WalkLimits;
use rollover_kb::{Kb, Version};
use rollover_model::{
    Evidence, Finding, InputInfo, InputKind, KbInfo, LibcFamily, LibcInstance, ObjectReport,
    PathText, REPORT_SCHEMA, Report, RunInfo, Summary, SystemInfo, TOOL_VERSION, TimeMode,
    ToolInfo,
};

pub use catalogue::{RULES, rule_info};

use classify::finding;

/// Options of one scan.
#[derive(Clone, Debug)]
pub struct ScanOptions {
    /// ELF files larger than this are recorded as issues and not read.
    pub max_file_size: u64,
    pub walk: WalkLimits,
    /// Omit wall-clock facts (start time, duration) from the report.
    pub reproducible: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_size: 256 << 20,
            walk: WalkLimits::default(),
            reproducible: false,
        }
    }
}

/// Strings the ELF stage looks for: every time-symbol name (for `dlsym` lookups and the
/// guarded fallback), the uClibc-ng banner and Rust panic paths.
pub fn needles(kb: &Kb) -> Needles {
    Needles::new(
        kb.all_symbol_names(),
        [b"uClibc-ng release".to_vec(), b"/rustc/".to_vec()],
    )
}

/// Scans a directory (root file system) or a single file.
pub fn scan(path: &Path, kb: &Kb, opts: &ScanOptions) -> std::io::Result<Report> {
    let started = Instant::now();
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let elf_opts = ElfOptions {
        needles: needles(kb),
    };
    let inv = inventory::build(path, &opts.walk, opts.max_file_size, &elf_opts)?;

    // ABI per object.
    let abis: Vec<Option<&rollover_kb::Abi>> = inv
        .objects
        .iter()
        .map(|o| kb.match_abi(o.facts.class.bits(), o.facts.machine, o.facts.flags))
        .collect();
    let abi_ids: Vec<Option<String>> = abis.iter().map(|a| a.map(|a| a.id.clone())).collect();

    // C library instances and which one each object uses.
    let instances = system::find_instances(&inv.objects, &abi_ids, kb);
    let bionic = instances.iter().any(|i| i.family == LibcFamily::Bionic);
    let mut users = vec![0u64; instances.len()];
    let mut objects = Vec::with_capacity(inv.objects.len());
    for (idx, o) in inv.objects.iter().enumerate() {
        let family = system::object_family(&o.facts, bionic);
        let inst_idx = family.and_then(|fam| {
            instances
                .iter()
                .position(|i| i.family == fam && Some(&i.abi) == abi_ids[idx].as_ref())
        });
        if let Some(i) = inst_idx {
            users[i] += 1;
        }
        let c = classify::classify(
            &o.facts,
            abis[idx],
            family,
            inst_idx.map(|i| &instances[i]),
            kb,
        );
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
            time_abi: c.time_abi,
            unknown_reason: c.reason,
            runtime: o.facts.runtime.clone(),
            status: c.status,
            findings: c.findings,
            warnings: o.facts.warnings.clone(),
        });
    }

    // System model and system-level rules.
    let mut system = SystemInfo::default();
    let mut findings: Vec<Finding> = Vec::new();
    for (i, inst) in instances.iter().enumerate() {
        let o = &inv.objects[inst.object];
        let mut evidence = inst.evidence.clone();
        for &other in &inst.others {
            evidence.push(format!(
                "another {} library of this ABI not chosen: {}",
                inst.family.name(),
                String::from_utf8_lossy(&inv.objects[other].paths[0])
            ));
        }
        system.libc.push(LibcInstance {
            family: inst.family,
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
        if lacks {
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
            findings.push(finding("RO-LIB-001", ev));
        }
    }
    if let Some(root) = &inv.root {
        system.distro = system::distro(root);
    }
    system.kernel = system::kernels(&inv.objects);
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
                (Some(max), Some(v)) => match (leading_version(v), Version::parse(max)) {
                    (Some(v), Some(max)) => v <= max,
                    _ => false,
                },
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
    if inv.objects.is_empty() {
        findings.push(finding(
            "RO-META-001",
            vec![Evidence::Note {
                text: "no analysable ELF file in the input".into(),
            }],
        ));
    }
    findings.push(finding("RO-META-002", Vec::new()));

    let summary = summarise(&objects, &findings);
    let run = (!opts.reproducible).then(|| RunInfo {
        started_unix,
        duration_ms: started.elapsed().as_millis() as u64,
    });
    use std::os::unix::ffi::OsStrExt;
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
        input: InputInfo {
            path: PathText::from_bytes(path.as_os_str().as_bytes()),
            kind: if inv.kind == InputKind::Directory {
                InputKind::Directory
            } else {
                InputKind::File
            },
        },
        run,
        system,
        summary,
        findings,
        objects,
        issues: inv.issues,
        statistics: inv.stats,
    })
}

/// Leading dotted-number part of a version string ("21.02.3" -> 21.2.3, "12" -> 12).
fn leading_version(s: &str) -> Option<Version> {
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    Version::parse(s[..end].trim_end_matches('.'))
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
        *s.findings_by_risk.entry(f.risk).or_default() += 1;
        s.highest_risk = s.highest_risk.max(Some(f.risk));
    }
    s
}

#[cfg(test)]
mod tests;
