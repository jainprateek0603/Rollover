//! Per-object time ABI (docs/ARCHITECTURE.md 8.3, 8.6), the object rules of docs/RULES.md
//! and the object status (8.8).

use std::collections::BTreeSet;

use rollover_kb::{Abi, Kb, Version};
use rollover_model::{
    ByteStr, Category, Confidence, ElfClass, ElfFacts, ElfKind, Evidence, Finding, LibcFamily,
    Linkage, Risk, Runtime, Status, TimeAbi, TimeMode, UnknownReason,
};

use crate::catalogue::rule_info;
use crate::system::Instance;

/// What the classifier concluded about one object.
#[derive(Debug)]
pub struct Classified {
    pub family: Option<LibcFamily>,
    pub time_abi: TimeAbi,
    pub reason: Option<UnknownReason>,
    pub findings: Vec<Finding>,
    pub status: Status,
}

/// A time-related import with its category.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TimeImport {
    category: Category,
    name: ByteStr,
    version: Option<ByteStr>,
}

/// Builds a finding from the catalogue entry of `rule`.
pub fn finding(rule: &'static str, evidence: Vec<Evidence>) -> Finding {
    let info = rule_info(rule).expect("rule in catalogue");
    Finding {
        rule: info.id,
        title: info.title.to_owned(),
        risk: info.risk,
        confidence: info.confidence,
        rollover: info.rollover,
        evidence,
        failure_mode: info.failure_mode.map(str::to_owned),
        remediation: info.remediation.map(str::to_owned),
        suppressed: None,
    }
}

fn import_evidence(imports: &[TimeImport]) -> Vec<Evidence> {
    imports
        .iter()
        .map(|t| Evidence::Import {
            symbol: t.name.clone(),
            version: t.version.clone(),
            category: Some(t.category),
        })
        .collect()
}

/// GOARCH of a Go binary: from its build information, else from the ELF header.
fn goarch(f: &ElfFacts, from_build: Option<&str>) -> Option<String> {
    if let Some(g) = from_build {
        return Some(g.to_owned());
    }
    Some(
        match (f.machine, f.class, f.endian) {
            (3, ElfClass::Elf32, _) => "386",
            (40, ElfClass::Elf32, _) => "arm",
            (8, ElfClass::Elf32, rollover_model::Endian::Big) => "mips",
            (8, ElfClass::Elf32, rollover_model::Endian::Little) => "mipsle",
            _ => return None,
        }
        .to_owned(),
    )
}

/// Status from findings and time ABI (docs/ARCHITECTURE.md 8.8). Suppressed findings do
/// not count.
pub fn status(findings: &[Finding], time_abi: TimeAbi) -> Status {
    let findings: Vec<&Finding> = findings.iter().filter(|f| f.suppressed.is_none()).collect();
    let strong = |f: &&Finding| {
        matches!(f.risk, Risk::High | Risk::Medium)
            && matches!(f.confidence, Some(Confidence::High | Confidence::Medium))
    };
    if findings.iter().any(strong) {
        Status::AtRisk
    } else if findings.iter().any(|f| f.risk >= Risk::Low) {
        Status::Review
    } else if time_abi == TimeAbi::Unknown {
        Status::NotAnalysable
    } else {
        Status::NoIssueFound
    }
}

fn failure_mode_for(
    base: &str,
    instance: Option<&Instance>,
    kb: &Kb,
    family: LibcFamily,
) -> String {
    let since = kb
        .libc_fact(family)
        .and_then(|l| l.eoverflow_since.as_deref())
        .and_then(Version::parse);
    let note = match (
        instance.and_then(|i| i.version.as_ref()),
        &since,
        instance.and_then(|i| i.time64_capable),
    ) {
        (Some(v), Some(s), _) if v >= s => format!(
            " This C library ({} {v}) returns EOVERFLOW from the legacy entry points.",
            family.name()
        ),
        (Some(v), Some(_), _) => format!(
            " This C library ({} {v}) passes the kernel's truncated values on.",
            family.name()
        ),
        (None, Some(_), Some(true)) if family == LibcFamily::Musl => {
            " This C library (musl >= 1.2.0) returns EOVERFLOW from the legacy entry points."
                .to_owned()
        }
        (None, Some(_), Some(false)) if family == LibcFamily::Musl => {
            " This C library (musl < 1.2.0) passes the kernel's truncated values on.".to_owned()
        }
        _ => String::new(),
    };
    format!("{base}{note}")
}

/// Classifies one object and evaluates the object rules.
///
/// `elsewhere[i]` is true when import `i` binds to a library outside the C library
/// (crate::link); such imports do not count for the time ABI. An empty slice means no
/// binding information (every import counts, as for single-file input).
pub fn classify(
    f: &ElfFacts,
    abi: Option<&Abi>,
    family: Option<LibcFamily>,
    instance: Option<&Instance>,
    elsewhere: &[bool],
    kb: &Kb,
) -> Classified {
    let mut findings = Vec::new();
    let done = |time_abi, reason, findings: Vec<Finding>| {
        let status = status(&findings, time_abi);
        Classified {
            family,
            time_abi,
            reason,
            findings,
            status,
        }
    };

    if !matches!(
        f.kind,
        ElfKind::Executable | ElfKind::PieExecutable | ElfKind::SharedLibrary
    ) {
        let what = match f.kind {
            ElfKind::KernelModule => "kernel module",
            ElfKind::Relocatable => "relocatable object",
            ElfKind::Core => "core file",
            _ => "ELF file of unknown type",
        };
        findings.push(finding(
            "RO-META-001",
            vec![Evidence::Note {
                text: format!("{what}; not user-space code"),
            }],
        ));
        return done(TimeAbi::Unknown, Some(UnknownReason::NotUserland), findings);
    }
    let Some(abi) = abi else {
        findings.push(finding(
            "RO-META-001",
            vec![Evidence::Note {
                text: format!(
                    "ELF{} machine {} (e_flags {:#x}) is not in data/abi.toml",
                    f.class.bits(),
                    f.machine,
                    f.flags
                ),
            }],
        ));
        return done(TimeAbi::Unknown, Some(UnknownReason::UnknownAbi), findings);
    };
    let abi_ev = Evidence::Abi {
        abi: abi.id.clone(),
        libc: family,
        libc_version: instance
            .and_then(|i| i.version.as_ref())
            .map(Version::to_string),
    };

    // Language runtimes first: Go binaries carry their own system-call layer.
    if let Some(Runtime::Go { goarch: g, .. }) = &f.runtime {
        let arch = goarch(f, g.as_deref());
        let fact = kb.runtimes.iter().find(|r| r.runtime == "go");
        let affected = match (&arch, fact) {
            (Some(a), Some(r)) => r.goarch.iter().any(|x| x == a),
            _ => false,
        };
        let rt_ev = Evidence::Runtime {
            runtime: f.runtime.clone().expect("go runtime"),
        };
        if affected {
            let r = fact.expect("checked above");
            let kb_ev = Evidence::Kb {
                key: format!("runtime:{}", r.key),
                source: r.source.clone(),
            };
            findings.push(finding(
                "RO-RT-001",
                vec![rt_ev.clone(), abi_ev.clone(), kb_ev.clone()],
            ));
            findings.push(finding("RO-RT-002", vec![rt_ev, abi_ev, kb_ev]));
            return done(TimeAbi::Time32, None, findings);
        }
        if arch.is_some() || abi.always64 {
            return done(TimeAbi::Time64, None, findings);
        }
    }

    if matches!(f.linkage, Linkage::Static | Linkage::StaticPie) {
        findings.push(finding("RO-ABI-011", vec![abi_ev]));
        return done(
            TimeAbi::Unknown,
            Some(UnknownReason::StaticNoImports),
            findings,
        );
    }

    let Some(fam) = family else {
        return done(TimeAbi::Unknown, Some(UnknownReason::UnknownLibc), findings);
    };
    let mode = abi.mode(fam);
    match mode {
        TimeMode::Always64 | TimeMode::Single64 => return done(TimeAbi::Time64, None, findings),
        TimeMode::None | TimeMode::Unknown => {
            return done(TimeAbi::Unknown, Some(UnknownReason::UnknownAbi), findings);
        }
        _ => {}
    }

    // Imports bound to the C library. glibc versions every libc import (GLIBC_*); other
    // C libraries have no versions, so every import counts there unless the linker bound
    // it to another library.
    let versioned_glibc = f.imports.iter().any(|i| {
        i.version
            .as_ref()
            .is_some_and(|v| v.as_bytes().starts_with(b"GLIBC_"))
    });
    let counted = f
        .imports
        .iter()
        .enumerate()
        .filter(|(n, _)| !elsewhere.get(*n).copied().unwrap_or(false))
        .map(|(_, i)| i)
        .filter(|i| match fam {
            LibcFamily::Glibc if versioned_glibc => i
                .version
                .as_ref()
                .is_some_and(|v| v.as_bytes().starts_with(b"GLIBC_")),
            _ => true,
        });

    match mode {
        TimeMode::Dual | TimeMode::Redirect => {
            let table = kb
                .symbols(fam)
                .expect("dual/redirect families have symbol tables");
            let mut legacy = BTreeSet::new();
            let mut time64 = BTreeSet::new();
            let mut imports_dlsym = false;
            for i in counted {
                if i.name.as_bytes() == b"dlsym" {
                    imports_dlsym = true;
                }
                if let Some(e) = table.legacy(i.name.as_bytes()) {
                    legacy.insert(TimeImport {
                        category: e.category,
                        name: i.name.clone(),
                        version: i.version.clone(),
                    });
                } else if let Some(e) = table.time64(i.name.as_bytes()) {
                    time64.insert(TimeImport {
                        category: e.category,
                        name: i.name.clone(),
                        version: i.version.clone(),
                    });
                }
            }
            let has_string = |s: &str| f.strings.iter().any(|h| h.text == s);
            // Guarded fallback (Rust std): legacy clock_gettime with a run-time lookup of
            // __clock_gettime64 counts as time64 if the C library has that symbol.
            let guarded = legacy.iter().any(|t| t.name.as_bytes() == b"clock_gettime")
                && has_string("__clock_gettime64");
            if guarded {
                legacy.retain(|t| t.name.as_bytes() != b"clock_gettime");
                let ev = vec![
                    Evidence::Import {
                        symbol: "clock_gettime".into(),
                        version: None,
                        category: Some(Category::WallclockRead),
                    },
                    Evidence::StringRef {
                        text: "__clock_gettime64".into(),
                        offset: f
                            .strings
                            .iter()
                            .find(|h| h.text == "__clock_gettime64")
                            .map_or(0, |h| h.offset),
                    },
                    abi_ev.clone(),
                ];
                if instance.and_then(|i| i.time64_capable) == Some(false) {
                    findings.push(finding("RO-ABI-012", ev));
                }
            }
            let (old, new) = (!legacy.is_empty(), !time64.is_empty() || guarded);
            let time_abi = match (old, new) {
                (true, true) => TimeAbi::Mixed,
                (true, false) => TimeAbi::Time32,
                (false, true) => TimeAbi::Time64,
                (false, false) => TimeAbi::NoneObserved,
            };
            if old {
                let mut by_sev: Vec<TimeImport> = legacy.iter().cloned().collect();
                by_sev.sort_by(|a, b| b.category.cmp(&a.category).then(a.name.cmp(&b.name)));
                let top = by_sev[0].category;
                let rule = match top {
                    Category::WallclockRead | Category::WallclockSet => "RO-ABI-001",
                    Category::Deadline => "RO-ABI-002",
                    Category::Conversion => "RO-ABI-003",
                    Category::FileTime => "RO-ABI-004",
                    Category::Interval | Category::Usage | Category::IpcMetadata => "RO-ABI-005",
                    Category::AbiOnly => "RO-ABI-006",
                };
                let mut ev = import_evidence(&by_sev);
                ev.push(abi_ev.clone());
                let mut fi = finding(rule, ev);
                if rule != "RO-ABI-006" {
                    if let Some(base) = &fi.failure_mode {
                        fi.failure_mode = Some(failure_mode_for(base, instance, kb, fam));
                    }
                }
                findings.push(fi);
                if new {
                    let mut ev = import_evidence(&by_sev);
                    ev.extend(import_evidence(&time64.iter().cloned().collect::<Vec<_>>()));
                    ev.push(abi_ev.clone());
                    findings.push(finding("RO-ABI-007", ev));
                }
            }
            if imports_dlsym {
                let names: Vec<&rollover_model::StringHit> = f
                    .strings
                    .iter()
                    .filter(|h| table.legacy(h.text.as_bytes()).is_some())
                    .collect();
                if !names.is_empty() {
                    let mut ev = vec![Evidence::Import {
                        symbol: "dlsym".into(),
                        version: None,
                        category: None,
                    }];
                    ev.extend(names.iter().map(|h| Evidence::StringRef {
                        text: h.text.clone(),
                        offset: h.offset,
                    }));
                    ev.push(abi_ev.clone());
                    findings.push(finding("RO-ABI-010", ev));
                }
            }
            done(time_abi, None, findings)
        }
        TimeMode::Switch | TimeMode::Always32 => {
            // No renames: categories come from the plain POSIX names. abi-only names
            // (ioctl, fcntl, ...) are time-related only because glibc redirects them.
            let imports: Vec<TimeImport> = counted
                .filter_map(|i| {
                    let c = kb.category_of_plain(i.name.as_bytes())?;
                    (c != Category::AbiOnly).then(|| TimeImport {
                        category: c,
                        name: i.name.clone(),
                        version: None,
                    })
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut by_sev = imports.clone();
            by_sev.sort_by(|a, b| b.category.cmp(&a.category).then(a.name.cmp(&b.name)));
            if mode == TimeMode::Always32 {
                if by_sev.is_empty() {
                    return done(TimeAbi::NoneObserved, None, findings);
                }
                let mut ev = import_evidence(&by_sev);
                ev.push(abi_ev);
                findings.push(finding("RO-ABI-008", ev));
                return done(TimeAbi::Time32, None, findings);
            }
            // uClibc-ng: the library's build decides for every object.
            match instance.and_then(|i| i.time64_capable) {
                Some(false) => {
                    if !by_sev.is_empty() {
                        let mut ev = import_evidence(&by_sev);
                        ev.push(abi_ev);
                        let i = instance.expect("instance");
                        ev.push(Evidence::Libc {
                            family: LibcFamily::UclibcNg,
                            version: i.version.as_ref().map(Version::to_string),
                            path: None,
                            detail: i.evidence.join("; "),
                        });
                        findings.push(finding("RO-ABI-009", ev));
                    }
                    done(TimeAbi::Time32, None, findings)
                }
                Some(true) => done(TimeAbi::Time64, None, findings),
                None => done(
                    TimeAbi::Unknown,
                    Some(UnknownReason::UclibcTime64State),
                    findings,
                ),
            }
        }
        _ => unreachable!("handled above"),
    }
}
