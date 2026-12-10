//! Direct calls to legacy and time64 C library functions in a static binary with a
//! symbol table: on glibc both wrappers are linked in, and only the call sites show
//! which `time_t` the program was compiled with.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::decode::{Engines, Ins, decode, imm, operands, reg};
use crate::image::{Arch, Image};

/// Largest function body decoded.
const MAX_FUNC: u64 = 1 << 20;
/// Instruction budget per object.
const MAX_INSNS: usize = 4_000_000;

/// The immediate target of a direct call or branch, if any.
fn direct_target(arch: Arch, ins: &Ins) -> Option<u64> {
    let m = ins.mnem.as_str();
    let is_call = match arch {
        Arch::Arm => {
            let m = m.trim_end_matches(".w");
            matches!(m, "b" | "bl" | "blx")
        }
        Arch::Aarch64 => matches!(m, "b" | "bl"),
        Arch::Mips { .. } => matches!(m, "jal" | "bal" | "j" | "b"),
        Arch::X86 | Arch::X86_64 => matches!(m, "call" | "jmp"),
        Arch::Ppc32 | Arch::Ppc64 => matches!(m, "bl" | "b"),
        Arch::Riscv32 | Arch::Riscv64 => {
            matches!(m, "jal" | "j" | "c.j" | "c.jal" | "call" | "tail")
        }
    };
    if !is_call {
        return None;
    }
    let last = operands(&ins.ops).pop()?;
    imm(&last).map(|v| v as u64)
}

/// Legacy and time64 functions called directly from code outside those functions.
/// Legacy calls count from any caller outside the wrappers; time64 calls only from
/// global functions without a leading underscore (the C library calls them internally).
pub struct Calls {
    pub legacy: Vec<String>,
    pub time64: Vec<String>,
    /// Legacy functions called only from C++ standard library code linked into the
    /// binary (for example `std::chrono::system_clock::now` of a libstdc++ built with
    /// 32-bit `time_t`).
    pub legacy_library: Vec<String>,
}

/// C++ standard library code (mangled names).
fn library_code(name: &str) -> bool {
    ["_ZNSt", "_ZNKSt", "_ZSt", "_ZN9__gnu_cxx", "_ZNK9__gnu_cxx"]
        .iter()
        .any(|p| name.starts_with(p))
}

pub fn scan(img: &Image<'_>, legacy: &[String], time64: &[String]) -> Calls {
    let funcs: Vec<_> = img
        .symbols
        .iter()
        .filter(|s| s.func && s.size > 0)
        .collect();
    let mut by_addr: HashMap<u64, Vec<&str>> = HashMap::new();
    for f in &funcs {
        by_addr.entry(f.addr).or_default().push(&f.name);
    }
    let legacy_set: HashSet<&str> = legacy.iter().map(String::as_str).collect();
    let time64_set: HashSet<&str> = time64.iter().map(String::as_str).collect();
    let addr_of = |set: &HashSet<&str>| -> HashMap<u64, String> {
        let mut m = HashMap::new();
        for f in &funcs {
            if set.contains(f.name.as_str()) {
                m.entry(f.addr).or_insert_with(|| f.name.clone());
            }
        }
        m
    };
    let time64_addrs = addr_of(&time64_set);
    // A legacy name that aliases a time64 function (64-bit ABIs) is not legacy.
    let legacy_addrs: HashMap<u64, String> = addr_of(&legacy_set)
        .into_iter()
        .filter(|(a, _)| !time64_addrs.contains_key(a))
        .collect();
    let wrapper = |addr: u64| -> bool {
        by_addr.get(&addr).is_some_and(|names| {
            names
                .iter()
                .any(|n| legacy_set.contains(n) || time64_set.contains(n) || n.starts_with("__"))
        })
    };
    let gp = img.symbol("_gp").map(|s| s.addr);
    let mut out_legacy = BTreeSet::new();
    let mut out_legacy_lib = BTreeSet::new();
    let mut out_time64 = BTreeSet::new();
    let mut seen = HashSet::new();
    let mut budget = MAX_INSNS;
    let mut engines = Engines::new(img.arch, img.little);
    for f in &funcs {
        if !seen.insert(f.addr) || wrapper(f.addr) || f.size > MAX_FUNC {
            continue;
        }
        let Some(code) = img.bytes_at(f.addr, f.size) else {
            continue;
        };
        let Some(cs) = engines.get(f.thumb) else {
            continue;
        };
        let ins = decode(cs, code, f.addr, budget);
        budget = budget.saturating_sub(ins.len());
        let mut t9: Option<u64> = None;
        let mut auipc: HashMap<String, u64> = HashMap::new();
        for i in &ins {
            let mut target = direct_target(img.arch, i);
            if let Arch::Mips { .. } = img.arch {
                // PIC code calls through the GOT: lw $t9, off($gp); jalr $t9.
                let ops = operands(&i.ops);
                if i.mnem == "lw"
                    && ops.len() == 2
                    && reg(img.arch, &ops[0]).as_deref() == Some("t9")
                {
                    t9 = ops[1]
                        .strip_suffix("($gp)")
                        .and_then(imm)
                        .zip(gp)
                        .and_then(|(off, gp)| img.read_u32(gp.wrapping_add(off as u64)))
                        .map(u64::from);
                } else if i.mnem == "jalr" && i.ops.contains("$t9") {
                    target = t9;
                }
            }
            if matches!(img.arch, Arch::Riscv32 | Arch::Riscv64) {
                let ops = operands(&i.ops);
                if i.mnem == "auipc" && ops.len() == 2 {
                    if let (Some(r), Some(v)) = (reg(img.arch, &ops[0]), imm(&ops[1])) {
                        auipc.insert(r, i.addr.wrapping_add((v as u64) << 12));
                    }
                } else if i.mnem == "jalr" {
                    // jalr ra, off(ra)
                    if let Some(last) = ops.last() {
                        if let Some((off, r)) = last.split_once('(') {
                            let r = r.trim_end_matches(')');
                            if let (Some(base), Some(off)) = (auipc.get(r), imm(off)) {
                                target = Some(base.wrapping_add(off as u64));
                            }
                        }
                    }
                }
            }
            let Some(t) = target else { continue };
            if let Some(n) = legacy_addrs.get(&t) {
                if library_code(&f.name) {
                    out_legacy_lib.insert(n.clone());
                } else {
                    out_legacy.insert(n.clone());
                }
            } else if let Some(n) = time64_addrs.get(&t) {
                // C library code calls the time64 functions too (from local functions
                // and `_`-prefixed internals); only global, unprefixed callers count.
                if f.global && !f.name.starts_with('_') && !library_code(&f.name) {
                    out_time64.insert(n.clone());
                }
            }
        }
        if budget == 0 {
            break;
        }
    }
    let legacy_library = out_legacy_lib.difference(&out_legacy).cloned().collect();
    Calls {
        legacy: out_legacy.into_iter().collect(),
        time64: out_time64.into_iter().collect(),
        legacy_library,
    }
}
