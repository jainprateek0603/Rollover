//! Per-object time ABI (docs/ARCHITECTURE.md 8.3, 8.6), the object rules of docs/RULES.md
//! and the object status (8.8).

use std::collections::BTreeSet;

use rollover_kb::{Abi, Kb, Version};
use rollover_model::{
    ByteStr, Category, Confidence, ElfClass, ElfFacts, ElfKind, Evidence, Finding, HeurFacts,
    LibcFamily, Linkage, Risk, Runtime, Status, SyscallAbi, TimeAbi, TimeMode, UnknownReason,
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

/// System calls that read, set or wait on time (futex is left out: C libraries use it
/// without a timeout everywhere).
fn decisive_syscall(name: &str) -> bool {
    name != "futex" && name != "futex_time64"
}

/// Evidence lines for the heuristic facts of a static binary.
pub fn heur_evidence(h: &HeurFacts) -> Vec<Evidence> {
    let mut ev = Vec::new();
    if let Some(fam) = h.libc {
        ev.push(Evidence::Note {
            text: format!(
                "C library {} recognised by marker strings: {}",
                fam.name(),
                h.libc_markers.join(", ")
            ),
        });
    }
    let list = |abi: SyscallAbi| -> Vec<String> {
        h.syscalls
            .iter()
            .filter(|s| s.abi == abi)
            .map(|s| format!("{} ({}) x{}", s.name, s.number, s.count))
            .collect()
    };
    let (t32, t64) = (list(SyscallAbi::Time32), list(SyscallAbi::Time64));
    if h.syscall_sites > 0 {
        ev.push(Evidence::Note {
            text: format!(
                "syscall scan: {} sites, {} with unknown number; 32-bit time calls: {}; time64 calls: {}",
                h.syscall_sites,
                h.syscall_unresolved,
                if t32.is_empty() { "none".into() } else { t32.join(", ") },
                if t64.is_empty() { "none".into() } else { t64.join(", ") },
            ),
        });
    }
    if h.symbol_table {
        ev.push(Evidence::Note {
            text: format!(
                "symbol table: direct calls to legacy functions: {}; to time64 functions: {}{}",
                if h.legacy_calls.is_empty() {
                    "none".into()
                } else {
                    h.legacy_calls.join(", ")
                },
                if h.time64_calls.is_empty() {
                    "none".into()
                } else {
                    h.time64_calls.join(", ")
                },
                if h.legacy_library_calls.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; legacy functions called from C++ library code: {}",
                        h.legacy_library_calls.join(", ")
                    )
                }
            ),
        });
    }
    ev
}

/// Time ABI of a static binary from heuristic facts (docs/ARCHITECTURE.md 14).
fn classify_static(
    h: &HeurFacts,
    abi: &Abi,
    abi_ev: Evidence,
    kb: &Kb,
    findings: &mut Vec<Finding>,
) -> (TimeAbi, Option<UnknownReason>, Option<LibcFamily>) {
    let fam = h.libc;
    let mode = if abi.always64 {
        TimeMode::Always64
    } else {
        match fam {
            Some(f) => abi.mode(f),
            None => {
                return (TimeAbi::Unknown, Some(UnknownReason::StaticNoImports), None);
            }
        }
    };
    let mut ev = vec![abi_ev];
    ev.extend(heur_evidence(h));
    let t64 = h.syscalls.iter().any(|s| s.abi == SyscallAbi::Time64);
    let t32 = h
        .syscalls
        .iter()
        .any(|s| s.abi == SyscallAbi::Time32 && decisive_syscall(&s.name));
    // Legacy calls of categories that decide (interval and usage functions such as
    // setitimer are called from inside glibc as well).
    let decisive = |names: &[String]| -> Vec<String> {
        names
            .iter()
            .filter(|n| {
                kb.glibc.legacy(n.as_bytes()).is_some_and(|e| {
                    !matches!(
                        e.category,
                        Category::Interval
                            | Category::Usage
                            | Category::IpcMetadata
                            | Category::AbiOnly
                    )
                })
            })
            .cloned()
            .collect()
    };
    let likely32 = |ev: Vec<Evidence>, findings: &mut Vec<Finding>| {
        findings.push(finding("RO-HEU-001", ev));
        (TimeAbi::Time32, None, fam)
    };
    let info = |ta: TimeAbi, ev: Vec<Evidence>, findings: &mut Vec<Finding>| {
        findings.push(finding("RO-HEU-002", ev));
        (ta, None, fam)
    };
    match mode {
        TimeMode::Always64 | TimeMode::Single64 => info(TimeAbi::Time64, ev, findings),
        TimeMode::Always32 => likely32(ev, findings),
        TimeMode::Dual => {
            if h.symbol_table {
                let legacy = decisive(&h.legacy_calls);
                let library = decisive(&h.legacy_library_calls);
                if !legacy.is_empty() {
                    likely32(ev, findings)
                } else if !library.is_empty() {
                    findings.push(finding("RO-HEU-003", ev));
                    (TimeAbi::Mixed, None, fam)
                } else if h.time64_calls.iter().any(|n| {
                    kb.glibc.time64(n.as_bytes()).is_some_and(|e| {
                        !matches!(
                            e.category,
                            Category::Interval
                                | Category::Usage
                                | Category::IpcMetadata
                                | Category::AbiOnly
                        )
                    })
                }) {
                    // Time64 system calls alone say nothing here: glibc >= 2.31 makes
                    // them internally whatever the program's time_t.
                    info(TimeAbi::Time64, ev, findings)
                } else {
                    info(TimeAbi::NoneObserved, ev, findings)
                }
            } else if !t64 && t32 {
                // glibc 2.31 and later call the time64 system calls internally; a C
                // library without them is older and has only 32-bit time_t.
                ev.push(Evidence::Note {
                    text: "no time64 system call anywhere: glibc older than 2.31".into(),
                });
                likely32(ev, findings)
            } else {
                (TimeAbi::Unknown, Some(UnknownReason::StaticUndecided), fam)
            }
        }
        TimeMode::Redirect => {
            if t64 {
                info(TimeAbi::Time64, ev, findings)
            } else if t32 {
                // musl 1.2 tries the time64 call first wherever it uses a 32-bit one.
                ev.push(Evidence::Note {
                    text: "32-bit time system calls without time64 ones: musl older than 1.2.0"
                        .into(),
                });
                likely32(ev, findings)
            } else {
                (TimeAbi::Unknown, Some(UnknownReason::StaticUndecided), fam)
            }
        }
        TimeMode::Switch => {
            let mut notes = Vec::new();
            let state = crate::system::uclibc_switch(h, &mut notes);
            ev.extend(notes.into_iter().map(|text| Evidence::Note { text }));
            match state {
                Some((true, _)) => info(TimeAbi::Time64, ev, findings),
                Some((false, _)) => likely32(ev, findings),
                None => (
                    TimeAbi::Unknown,
                    Some(UnknownReason::UclibcTime64State),
                    fam,
                ),
            }
        }
        TimeMode::None | TimeMode::Unknown => {
            (TimeAbi::Unknown, Some(UnknownReason::UnknownAbi), fam)
        }
    }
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
    heur: Option<&HeurFacts>,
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
        let (time_abi, reason, family) = match heur {
            Some(h) => classify_static(h, abi, abi_ev.clone(), kb, &mut findings),
            None => (TimeAbi::Unknown, Some(UnknownReason::StaticNoImports), None),
        };
        if time_abi == TimeAbi::Unknown {
            let mut ev = vec![abi_ev];
            if let Some(h) = heur {
                ev.extend(heur_evidence(h));
            }
            findings.push(finding("RO-ABI-011", ev));
        }
        let status = status(&findings, time_abi);
        return Classified {
            family,
            time_abi,
            reason,
            findings,
            status,
        };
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
            // musl's <dlfcn.h> redirects dlsym only when an earlier header defined
            // _REDIR_TIME64, so a time64 build can import the legacy dlsym (RESEARCH.md
            // 2.2; OpenWrt 22.03's rpcd and uhttpd). With other time64 imports present it
            // says nothing about time_t; a dlsym lookup of a legacy time name is RO-ABI-010.
            if mode == TimeMode::Redirect && !time64.is_empty() {
                legacy.retain(|t| t.name.as_bytes() != b"dlsym");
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
