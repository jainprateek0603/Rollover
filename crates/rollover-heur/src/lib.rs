//! Disassembly heuristics (docs/ARCHITECTURE.md section 14, milestone M5).
//!
//! Capstone, a C library, is used only here (decision D9). The analysis crate does not
//! depend on this crate: the command line passes an [`Engine`] to it through the
//! `Heuristics` trait, so a build without heuristics needs no C compiler.
//!
//! Every result is a heuristic and is reported with Low or Medium confidence; where a
//! shape is not recognised the result is "unknown", never a guess.
#![forbid(unsafe_code)]

pub mod calls;
pub mod consts;
pub mod decode;
pub mod difftime;
pub mod image;
pub mod syscalls;
pub mod trunc;

use std::collections::{BTreeMap, HashMap};

use rollover_model::{
    ConstantHit, HeurFacts, HeurRequest, LibcFamily, SyscallAbi, SyscallSite, TruncationHit,
};

use image::Image;

/// A time-related system call of one ABI (data/syscalls.toml).
#[derive(Clone, Debug)]
pub struct SyscallDef {
    pub nr: u32,
    pub name: String,
    pub abi: SyscallAbi,
}

/// What the engine needs from the knowledge base.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// ABI id (data/abi.toml) -> time-related system calls.
    pub syscalls: HashMap<String, Vec<SyscallDef>>,
    /// glibc legacy (32-bit `time_t`) function names.
    pub legacy_names: Vec<String>,
    /// glibc time64 function names.
    pub time64_names: Vec<String>,
    /// Constants: (knowledge-base key, bit pattern, width in bytes).
    pub constants: Vec<(String, u64, u8)>,
}

/// C library markers in static binaries (checked on the corpus, docs/RESEARCH.md 2.5).
const MARKERS: [(LibcFamily, &str); 6] = [
    (LibcFamily::Glibc, "GLIBC_TUNABLES"),
    (LibcFamily::Glibc, "Fatal glibc error"),
    (LibcFamily::Musl, "-0X+0X 0X-0x+0x 0x"),
    (LibcFamily::Musl, "musl libc"),
    (LibcFamily::UclibcNg, "npxXoudifFeEgGaACScs"),
    (LibcFamily::UclibcNg, "uClibc-ng release"),
];

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The heuristic engine; cheap to share between threads.
#[derive(Clone, Debug)]
pub struct Engine {
    cfg: Config,
    tables: HashMap<String, BTreeMap<u32, (String, SyscallAbi)>>,
}

impl Engine {
    pub fn new(cfg: Config) -> Engine {
        let tables = cfg
            .syscalls
            .iter()
            .map(|(abi, defs)| {
                (
                    abi.clone(),
                    defs.iter()
                        .map(|d| (d.nr, (d.name.clone(), d.abi)))
                        .collect(),
                )
            })
            .collect();
        Engine { cfg, tables }
    }

    /// Runs the requested heuristics on one ELF file. Never panics on purpose; callers
    /// still isolate it (hostile input).
    pub fn analyse(&self, data: &[u8], req: &HeurRequest) -> HeurFacts {
        let mut out = HeurFacts::default();
        let Some(img) = Image::parse(data) else {
            out.notes
                .push("ELF machine not supported by the heuristics".into());
            return out;
        };
        if req.fingerprint {
            let mut fams = Vec::new();
            for (fam, m) in MARKERS {
                if contains(data, m.as_bytes()) {
                    out.libc_markers.push(m.to_owned());
                    if !fams.contains(&fam) {
                        fams.push(fam);
                    }
                }
            }
            if fams.len() == 1 {
                out.libc = Some(fams[0]);
            } else if fams.len() > 1 {
                out.notes.push("markers of several C libraries".into());
            }
        }
        if req.syscalls {
            let (sites, truncated) = syscalls::scan(&img);
            if truncated {
                out.notes.push(format!(
                    "more than {} system-call sites; rest not examined",
                    syscalls::MAX_SITES
                ));
            }
            out.syscall_sites = sites.len() as u64;
            let table = self.tables.get(img.arch.table_id());
            let mut counts: BTreeMap<u32, u64> = BTreeMap::new();
            for s in &sites {
                match s.number {
                    Some(n) => *counts.entry(n).or_default() += 1,
                    None => out.syscall_unresolved += 1,
                }
            }
            if let Some(table) = table {
                for (n, c) in counts {
                    if let Some((name, abi)) = table.get(&n) {
                        out.syscalls.push(SyscallSite {
                            name: name.clone(),
                            number: n,
                            abi: *abi,
                            count: c,
                        });
                    }
                }
            }
        }
        if req.symbol_calls {
            out.symbol_table = img.has_symtab && img.symbols.iter().any(|s| s.func);
            if out.symbol_table {
                let c = calls::scan(&img, &self.cfg.legacy_names, &self.cfg.time64_names);
                out.legacy_calls = c.legacy;
                out.time64_calls = c.time64;
                out.legacy_library_calls = c.legacy_library;
            }
        }
        if req.difftime {
            out.difftime_bits = difftime::bits(&img);
        }
        if req.constants {
            let wanted: Vec<consts::Wanted> = self
                .cfg
                .constants
                .iter()
                .map(|(n, v, w)| consts::Wanted {
                    name: n.clone(),
                    value: *v,
                    width: *w,
                })
                .collect();
            out.constants = consts::scan(&img, &wanted)
                .into_iter()
                .map(|h| ConstantHit {
                    name: h.name,
                    value: h.value,
                    offset: h.offset,
                    how: h.how.to_owned(),
                    count: h.count,
                })
                .collect();
        }
        if req.truncation {
            out.truncations = trunc::scan(&img)
                .into_iter()
                .map(|h| TruncationHit {
                    callee: h.callee,
                    address: h.address,
                    instruction: h.instruction,
                })
                .collect();
            out.truncations.sort();
            out.truncations.dedup();
        }
        out
    }
}

#[cfg(test)]
mod tests;
