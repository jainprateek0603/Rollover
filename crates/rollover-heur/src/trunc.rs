//! Truncation heuristic for 64-bit code (x86-64, AArch64): the 64-bit result of `time()`
//! is first used as a 32-bit value (stored with a 32-bit store, copied into a 32-bit
//! register or sign-extended from its low half). Low confidence by design: the
//! compiler may narrow a value the program only uses for a short interval.

use std::collections::HashMap;

use crate::decode::{Ins, engine, imm, is_branch, operands, sweep};
use crate::image::{Arch, Image};

/// Functions whose 64-bit return value is a `time_t`.
const RESULT_FUNCS: [&str; 2] = ["time", "mktime"];
/// Seeding a random generator with the time narrows it on purpose.
const SEED_FUNCS: [&str; 4] = ["srand", "srandom", "srand48", "srandom_r"];
const MAX_INSNS: usize = 4_000_000;
const LOOKAHEAD: usize = 8;

#[derive(Clone, Debug)]
pub struct Hit {
    pub callee: String,
    pub address: u64,
    pub instruction: String,
}

/// Call targets (PLT entries, GOT slots, direct addresses) of the result functions.
fn targets(img: &Image<'_>) -> (HashMap<u64, String>, HashMap<u64, String>) {
    let mut direct = HashMap::new();
    let mut got = HashMap::new();
    for s in img.symbols.iter().chain(img.dynsyms.iter()) {
        if s.func
            && (RESULT_FUNCS.contains(&s.name.as_str()) || SEED_FUNCS.contains(&s.name.as_str()))
        {
            direct.insert(s.addr, s.name.clone());
        }
    }
    let (entry0, step) = match img.arch {
        Arch::X86_64 => match img.section(".plt.sec") {
            Some((a, _, _)) => (a, 16),
            None => (img.section(".plt").map_or(0, |p| p.0 + 16), 16),
        },
        Arch::Aarch64 => (img.section(".plt").map_or(0, |p| p.0 + 32), 16),
        _ => (0, 0),
    };
    for (i, (slot, name)) in img.plt_relocs.iter().enumerate() {
        if RESULT_FUNCS.contains(&name.as_str()) || SEED_FUNCS.contains(&name.as_str()) {
            if entry0 != 0 {
                direct.insert(entry0 + step * i as u64, name.clone());
            }
            got.insert(*slot, name.clone());
        }
    }
    for (slot, name) in &img.dyn_relocs {
        if RESULT_FUNCS.contains(&name.as_str()) || SEED_FUNCS.contains(&name.as_str()) {
            got.insert(*slot, name.clone());
        }
    }
    (direct, got)
}

fn call_target(img: &Image<'_>, i: &Ins) -> Option<(Option<u64>, Option<u64>)> {
    match img.arch {
        Arch::X86_64 if i.mnem == "call" => {
            if let Some(v) = imm(&i.ops) {
                return Some((Some(v as u64), None));
            }
            // call qword ptr [rip + disp]
            let inner = i.ops.split_once('[')?.1.trim_end_matches(']');
            let disp = inner.strip_prefix("rip + ").and_then(imm)?;
            Some((None, Some((i.addr + i.size).wrapping_add(disp as u64))))
        }
        Arch::Aarch64 if i.mnem == "bl" => Some((imm(&i.ops).map(|v| v as u64), None)),
        _ => None,
    }
}

/// What the first use of the result register says: `Some(true)` truncation,
/// `Some(false)` a 64-bit use, `None` no decision yet.
fn first_use(arch: Arch, i: &Ins) -> Option<bool> {
    let ops = operands(&i.ops);
    let m = i.mnem.as_str();
    match arch {
        Arch::X86_64 => {
            if m == "cdqe" {
                return Some(true);
            }
            if m == "movsxd" && ops.get(1).map(String::as_str) == Some("eax") {
                return Some(true);
            }
            if m == "mov" && ops.len() == 2 {
                if ops[1] == "eax" {
                    return Some(true);
                }
                if ops[1] == "rax" {
                    return Some(false);
                }
                if ops[0] == "rax" || ops[0] == "eax" {
                    return Some(false);
                }
            }
            if ops.iter().any(|o| o == "rax" || o.contains("rax")) {
                return Some(false);
            }
            if ops
                .iter()
                .any(|o| o == "ax" || o == "al" || o == "ah" || o == "eax")
            {
                // A 32-bit comparison or arithmetic, byte extraction (hashing the time)
                // or a write: not a store of the time (only stores, copies and sign
                // extensions count, see RO-HEU-004).
                return Some(false);
            }
            None
        }
        Arch::Aarch64 => {
            if (m.starts_with("str") || m.starts_with("stur"))
                && ops.first().map(String::as_str) == Some("w0")
            {
                return Some(true);
            }
            if m == "sxtw" && ops.get(1).map(String::as_str) == Some("w0") {
                return Some(true);
            }
            if m == "mov" && ops.len() == 2 && ops[1] == "w0" {
                return Some(true);
            }
            if ops.first().is_some_and(|o| o == "x0" || o == "w0")
                && !m.starts_with("st")
                && !m.starts_with("cmp")
                && !m.starts_with("tst")
            {
                return Some(false);
            }
            if ops.iter().any(|o| o == "x0" || o.starts_with("[x0")) {
                return Some(false);
            }
            if ops.iter().any(|o| o == "w0") {
                // A 32-bit comparison or arithmetic, not a store.
                return Some(false);
            }
            None
        }
        _ => Some(false),
    }
}

pub fn scan(img: &Image<'_>) -> Vec<Hit> {
    if !matches!(img.arch, Arch::X86_64 | Arch::Aarch64) {
        return Vec::new();
    }
    let (direct, got) = targets(img);
    if direct.is_empty() && got.is_empty() {
        return Vec::new();
    }
    let Some(cs) = engine(img.arch, img.little, false) else {
        return Vec::new();
    };
    let step = if img.arch == Arch::X86_64 { 1 } else { 4 };
    let mut out = Vec::new();
    let mut budget = MAX_INSNS;
    for (base, code) in img.exec_ranges() {
        let ins = sweep(&cs, code, base, step, budget);
        budget = budget.saturating_sub(ins.len());
        for (k, i) in ins.iter().enumerate() {
            let Some((d, g)) = call_target(img, i) else {
                continue;
            };
            let callee = d
                .and_then(|a| direct.get(&a))
                .or_else(|| g.and_then(|a| got.get(&a)));
            let Some(callee) = callee.filter(|c| RESULT_FUNCS.contains(&c.as_str())) else {
                continue;
            };
            let seeds = |from: usize| {
                ins.iter().skip(from).take(3).any(|n| {
                    call_target(img, n).is_some_and(|(d, g)| {
                        d.and_then(|a| direct.get(&a))
                            .or_else(|| g.and_then(|a| got.get(&a)))
                            .is_some_and(|c| SEED_FUNCS.contains(&c.as_str()))
                    })
                })
            };
            for (j, next) in ins.iter().enumerate().skip(k + 1).take(LOOKAHEAD) {
                if is_branch(img.arch, next) {
                    break;
                }
                match first_use(img.arch, next) {
                    Some(true) if seeds(j + 1) => break,
                    Some(true) => {
                        out.push(Hit {
                            callee: callee.clone(),
                            address: next.addr,
                            instruction: format!("{} {}", next.mnem, next.ops),
                        });
                        break;
                    }
                    Some(false) => break,
                    None => {}
                }
            }
        }
        if budget == 0 {
            break;
        }
    }
    out
}
