//! Interface to the heuristic stage (docs/ARCHITECTURE.md section 14).
//!
//! The analysis crate does not link the disassembler: the caller passes an
//! implementation of [`Heuristics`] (the command line uses `rollover-heur`), and
//! [`request`] decides per object what it should look at.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use rollover_model::{ElfFacts, ElfKind, HeurFacts, HeurRequest, LibcFamily, Linkage};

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
