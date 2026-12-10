//! Interface to the heuristic stage (docs/ARCHITECTURE.md section 14).
//!
//! The analysis crate does not link the disassembler: the caller passes an
//! implementation of [`Heuristics`] (the command line uses `rollover-heur`), and
//! [`request`] decides per object what it should look at.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use rollover_kb::Kb;
use rollover_model::{
    ElfFacts, ElfKind, Evidence, Finding, HeurFacts, HeurRequest, LibcFamily, Linkage,
};

use crate::classify::finding;

use crate::system::library_family;

/// The heuristic stage, run once per unique ELF file.
pub trait Heuristics: Send + Sync {
    fn analyse(&self, data: &[u8], req: &HeurRequest) -> HeurFacts;
}

/// A shareable handle in [`crate::ScanOptions`].
#[derive(Clone)]
pub struct HeuristicsHandle(pub Arc<dyn Heuristics>);

impl std::fmt::Debug for HeuristicsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HeuristicsHandle")
    }
}

/// What to look at in one object.
pub fn request(f: &ElfFacts) -> HeurRequest {
    if !matches!(
        f.kind,
        ElfKind::Executable | ElfKind::PieExecutable | ElfKind::SharedLibrary
    ) {
        return HeurRequest::default();
    }
    let is64 = f.class == rollover_model::ElfClass::Elf64;
    let truncation = is64 && matches!(f.machine, 62 | 183);
    if matches!(f.linkage, Linkage::Static | Linkage::StaticPie) && f.runtime.is_none() {
        return HeurRequest {
            syscalls: true,
            fingerprint: true,
            symbol_calls: true,
            difftime: true,
            constants: true,
            truncation,
        };
    }
    // The uClibc-ng library itself: its UCLIBC_USE_TIME64 state (research item 2).
    let uclibc = library_family(f) == Some(LibcFamily::UclibcNg);
    HeurRequest {
        syscalls: uclibc,
        difftime: uclibc,
        constants: f.runtime.is_none(),
        truncation: truncation && f.runtime.is_none(),
        ..HeurRequest::default()
    }
}

/// Runs the stage on one file, isolating panics. `None`: nothing requested or the
/// stage failed (the note says why).
pub fn run(h: &dyn Heuristics, data: &[u8], f: &ElfFacts) -> Option<HeurFacts> {
    let req = request(f);
    if !req.any() {
        return None;
    }
    match catch_unwind(AssertUnwindSafe(|| h.analyse(data, &req))) {
        Ok(r) => Some(r),
        Err(_) => Some(HeurFacts {
            notes: vec!["heuristic stage panicked; no heuristic facts for this file".into()],
            ..HeurFacts::default()
        }),
    }
}

/// Object rules from heuristic facts and KB consumers: RO-HEU-004 (truncation),
/// RO-NTP-002 (NTP offset constant), RO-GPS-001 (GPS time consumer). `busybox`: the
/// object is a BusyBox component, whose NTP client RO-NTP-001 judges by version.
pub fn object_findings(
    kb: &Kb,
    f: &ElfFacts,
    heur: Option<&HeurFacts>,
    paths: &[Vec<u8>],
    busybox: bool,
) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(h) = heur {
        if !h.truncations.is_empty() {
            let ev = h
                .truncations
                .iter()
                .take(16)
                .map(|t| Evidence::Note {
                    text: format!(
                        "result of {}() first used as 32 bits at {:#x}: {}",
                        t.callee, t.address, t.instruction
                    ),
                })
                .collect();
            out.push(finding("RO-HEU-004", ev));
        }
        let ntp: Vec<&rollover_model::ConstantHit> = h
            .constants
            .iter()
            .filter(|c| c.name == "ntp-unix-offset" || c.name == "ntp-unix-offset-f64")
            .collect();
        let client = kb.ntp_clients.iter().find(|c| {
            paths
                .iter()
                .any(|p| c.paths.iter().any(|q| q.as_bytes() == p.as_slice()))
        });
        if !ntp.is_empty() && !busybox && !client.is_some_and(|c| c.era_handling) {
            let mut ev: Vec<Evidence> = h
                .constants
                .iter()
                .filter(|c| c.name.starts_with("ntp-"))
                .map(|c| Evidence::Note {
                    text: format!(
                        "{} {:#x} ({}) x{}, first at file offset {:#x}",
                        c.name, c.value, c.how, c.count, c.offset
                    ),
                })
                .collect();
            if let Some(k) = kb.constants.iter().find(|c| c.key == "ntp-unix-offset") {
                ev.push(Evidence::Kb {
                    key: "constant:ntp-unix-offset".into(),
                    source: format!("{}: {}", k.note, k.source),
                });
            }
            let mut fi = finding("RO-NTP-002", vec![]);
            if let Some(c) = client {
                // Known from the client's source to fail in era 1.
                ev.push(Evidence::Kb {
                    key: format!("ntp-client:{}", c.key),
                    source: format!("{}: {}", c.note, c.source),
                });
                fi.confidence = Some(rollover_model::Confidence::Medium);
            }
            fi.evidence = ev;
            out.push(fi);
        }
    }
    for c in &kb.time_consumers {
        let by_path = paths
            .iter()
            .find(|p| c.paths.iter().any(|q| q.as_bytes() == p.as_slice()));
        let by_string = f
            .strings
            .iter()
            .find(|s| c.strings.iter().any(|q| s.text.starts_with(q.as_str())));
        if by_path.is_none() && by_string.is_none() {
            continue;
        }
        let mut ev = Vec::new();
        if let Some(p) = by_path {
            ev.push(Evidence::File {
                path: rollover_model::PathText::from_bytes(p),
                detail: c.note.clone(),
            });
        }
        if let Some(s) = by_string {
            ev.push(Evidence::StringRef {
                text: s.text.clone(),
                offset: s.offset,
            });
        }
        ev.push(Evidence::Kb {
            key: format!("time-consumer:{}", c.key),
            source: c.source.clone(),
        });
        out.push(finding("RO-GPS-001", ev));
        break;
    }
    out
}
