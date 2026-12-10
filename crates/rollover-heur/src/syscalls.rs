//! Syscall-number scan (docs/ARCHITECTURE.md section 14): find system-call instructions
//! by their encoding, decode a short window before each, and track the constant loaded
//! into the number register.

use std::collections::BTreeMap;

use crate::decode::{Tracker, decode, engine};
use crate::image::{Arch, Image, Mapping};

/// At most this many call sites are examined per object.
pub const MAX_SITES: usize = 20_000;

/// Bytes decoded before a site.
const WINDOW: u64 = 48;

/// One system-call instruction and its number, if resolved.
#[derive(Clone, Debug)]
pub struct Site {
    pub addr: u64,
    pub number: Option<u32>,
}

/// The register holding the system-call number.
fn number_reg(arch: Arch) -> &'static str {
    match arch {
        Arch::Arm => "r7",
        Arch::Aarch64 => "x8",
        Arch::Mips { .. } => "v0",
        Arch::X86 | Arch::X86_64 => "a",
        Arch::Ppc32 | Arch::Ppc64 => "r0",
        Arch::Riscv32 | Arch::Riscv64 => "a7",
    }
}

/// Candidate sites: (virtual address, instruction length, ARM Thumb).
fn candidates(img: &Image<'_>) -> Vec<(u64, u64, bool)> {
    let mut out = Vec::new();
    let word = |b: &[u8]| -> u32 {
        let a: [u8; 4] = b.try_into().unwrap_or([0; 4]);
        if img.little {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    };
    for (base, code) in img.exec_ranges() {
        match img.arch {
            Arch::Arm => {
                let has_map = !img.mapping.is_empty();
                for (i, c) in code.chunks_exact(4).enumerate() {
                    let addr = base + 4 * i as u64;
                    if word(c) == 0xef00_0000
                        && (!has_map || img.mapping_at(addr) == Some(Mapping::Arm))
                    {
                        out.push((addr, 4, false));
                    }
                }
                for (i, c) in code.chunks_exact(2).enumerate() {
                    let addr = base + 2 * i as u64;
                    let h = if img.little {
                        u16::from_le_bytes([c[0], c[1]])
                    } else {
                        u16::from_be_bytes([c[0], c[1]])
                    };
                    if h == 0xdf00 && (!has_map || img.mapping_at(addr) == Some(Mapping::Thumb)) {
                        out.push((addr, 2, true));
                    }
                }
            }
            Arch::Aarch64 => {
                for (i, c) in code.chunks_exact(4).enumerate() {
                    if word(c) == 0xd400_0001 {
                        out.push((base + 4 * i as u64, 4, false));
                    }
                }
            }
            Arch::Mips { .. } => {
                for (i, c) in code.chunks_exact(4).enumerate() {
                    if word(c) == 0x0000_000c {
                        out.push((base + 4 * i as u64, 4, false));
                    }
                }
            }
            Arch::Ppc32 | Arch::Ppc64 => {
                for (i, c) in code.chunks_exact(4).enumerate() {
                    if word(c) == 0x4400_0002 {
                        out.push((base + 4 * i as u64, 4, false));
                    }
                }
            }
            Arch::Riscv32 | Arch::Riscv64 => {
                for i in (0..code.len().saturating_sub(3)).step_by(2) {
                    if word(&code[i..i + 4]) == 0x0000_0073 {
                        out.push((base + i as u64, 4, false));
                    }
                }
            }
            Arch::X86 => {
                for i in 0..code.len().saturating_sub(1) {
                    let rest = &code[i..];
                    if rest.starts_with(&[0xcd, 0x80]) {
                        out.push((base + i as u64, 2, false));
                    } else if rest.starts_with(&[0x65, 0xff, 0x15, 0x10, 0, 0, 0]) {
                        // call *%gs:0x10 (glibc: the vDSO system-call entry)
                        out.push((base + i as u64, 7, false));
                    } else if rest.starts_with(&[0x0f, 0x34]) {
                        out.push((base + i as u64, 2, false));
                    }
                }
            }
            Arch::X86_64 => {
                for i in 0..code.len().saturating_sub(1) {
                    if code[i] == 0x0f && code[i + 1] == 0x05 {
                        out.push((base + i as u64, 2, false));
                    }
                }
            }
        }
        if out.len() > MAX_SITES {
            out.truncate(MAX_SITES);
            break;
        }
    }
    out
}

/// Decodes the window before `site` so that the last decoded instruction ends exactly
/// at the site; for variable-length code every start is tried and the longest
/// consistent run wins.
fn window(
    img: &Image<'_>,
    cs: &capstone::Capstone,
    site: u64,
    thumb: bool,
) -> Option<Vec<crate::decode::Ins>> {
    let fixed = match img.arch {
        Arch::X86 | Arch::X86_64 => None,
        Arch::Arm if thumb => Some(2),
        Arch::Riscv32 | Arch::Riscv64 => Some(2),
        _ => Some(4),
    };
    let mut best: Option<Vec<crate::decode::Ins>> = None;
    let starts: Vec<u64> = match fixed {
        Some(4) => vec![site.saturating_sub(WINDOW)],
        Some(step) => (1..=WINDOW / step)
            .map(|k| site.saturating_sub(k * step))
            .collect(),
        _ => (1..=WINDOW).map(|k| site.saturating_sub(k)).collect(),
    };
    for start in starts {
        let len = site - start;
        let Some(code) = img.bytes_at(start, len) else {
            continue;
        };
        if (code.len() as u64) < len {
            continue;
        }
        let ins = decode(cs, code, start, 64);
        let Some(last) = ins.last() else { continue };
        if last.addr + last.size != site {
            continue;
        }
        if best.as_ref().is_none_or(|b| ins.len() > b.len()) {
            best = Some(ins);
        }
    }
    best
}

/// ARM: the register `r7` was copied from at the end of a window, and the address the
/// helper starts at (`push` before the copy, else the copy itself). glibc's Thumb code
/// calls `__libc_do_syscall`, which does `push {r7, lr}; mov r7, ip; svc 0`.
fn trampoline(ins: &[crate::decode::Ins]) -> Option<(u64, String)> {
    let last_write = ins.iter().rposition(|i| {
        crate::decode::operands(&i.ops)
            .first()
            .is_some_and(|o| o == "r7")
            && !i.mnem.starts_with("str")
            && !i.mnem.starts_with("cmp")
    })?;
    let w = &ins[last_write];
    let ops = crate::decode::operands(&w.ops);
    if !w.mnem.starts_with("mov") || ops.len() != 2 {
        return None;
    }
    let src = crate::decode::reg(Arch::Arm, &ops[1])?;
    if !src.starts_with('r') {
        return None;
    }
    let start = ins[..last_write]
        .iter()
        .rev()
        .take(3)
        .find(|i| i.mnem.starts_with("push"))
        .map_or(w.addr, |i| i.addr);
    Some((start, src))
}

/// Direct ARM/Thumb calls (`bl`, `blx`) to `target`: (call address, Thumb state).
fn arm_callers(img: &Image<'_>, target: u64) -> Vec<(u64, bool)> {
    let mut out = Vec::new();
    for (base, code) in img.exec_ranges() {
        let hw = |i: usize| -> u32 {
            let (a, b) = (code[i], code[i + 1]);
            u32::from(if img.little {
                u16::from_le_bytes([a, b])
            } else {
                u16::from_be_bytes([a, b])
            })
        };
        let mut i = 0;
        while i + 4 <= code.len() {
            let addr = base + i as u64;
            // Thumb-2 BL/BLX: 11110 S imm10 | 11 J1 1 J2 imm11 (BL) or 11 J1 0 J2 (BLX).
            let (h1, h2) = (hw(i), hw(i + 2));
            if h1 & 0xf800 == 0xf000 && h2 & 0xc000 == 0xc000 {
                let s = (h1 >> 10) & 1;
                let j1 = (h2 >> 13) & 1;
                let j2 = (h2 >> 11) & 1;
                let i1 = !(j1 ^ s) & 1;
                let i2 = !(j2 ^ s) & 1;
                let imm = (s << 24)
                    | (i1 << 23)
                    | (i2 << 22)
                    | ((h1 & 0x3ff) << 12)
                    | ((h2 & 0x7ff) << 1);
                let off = ((imm << 7) as i32 >> 7) as i64;
                let mut t = (addr as i64 + 4 + off) as u64;
                if h2 & 0x1000 == 0 {
                    t &= !3;
                }
                if t == target {
                    out.push((addr, true));
                }
            }
            // ARM BL: cond 1011 imm24 (word aligned).
            if i % 4 == 0 {
                let w = if img.little {
                    u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]])
                } else {
                    u32::from_be_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]])
                };
                if w & 0x0f00_0000 == 0x0b00_0000 && w >> 28 != 0xf {
                    let off = (((w & 0x00ff_ffff) << 8) as i32 >> 6) as i64;
                    if (addr as i64 + 8 + off) as u64 == target {
                        out.push((addr, false));
                    }
                }
            }
            i += 2;
        }
        if out.len() > MAX_SITES {
            break;
        }
    }
    out
}

/// Finds the system-call sites of an image and resolves their numbers.
pub fn scan(img: &Image<'_>) -> (Vec<Site>, bool) {
    let cands = candidates(img);
    let truncated = cands.len() >= MAX_SITES;
    let reg = number_reg(img.arch);
    let mut engines: BTreeMap<bool, capstone::Capstone> = BTreeMap::new();
    let mut out = Vec::new();
    let mut helpers: Vec<(u64, String)> = Vec::new();
    for (addr, _len, thumb) in cands {
        if let std::collections::btree_map::Entry::Vacant(e) = engines.entry(thumb) {
            match engine(img.arch, img.little, thumb) {
                Some(cs) => {
                    e.insert(cs);
                }
                None => continue,
            }
        }
        let cs = &engines[&thumb];
        // A Thumb candidate must decode as `svc #0` in Thumb state.
        if thumb {
            let Some(b) = img.bytes_at(addr, 2) else {
                continue;
            };
            let one = decode(cs, b, addr, 1);
            if one.first().is_none_or(|i| i.mnem != "svc") {
                continue;
            }
        }
        let mut t = Tracker::default();
        let number = match window(img, cs, addr, thumb) {
            Some(ins) => {
                for i in &ins {
                    t.step(img, i, thumb);
                }
                let n = t.get(reg).and_then(|v| u32::try_from(v).ok());
                if n.is_none() && img.arch == Arch::Arm {
                    if let Some((start, src)) = trampoline(&ins) {
                        helpers.push((start, src));
                        continue;
                    }
                }
                n
            }
            None => {
                // Without a consistent window a Thumb or x86 match is likely data.
                if thumb
                    || matches!(
                        img.arch,
                        Arch::X86 | Arch::X86_64 | Arch::Riscv32 | Arch::Riscv64
                    )
                {
                    continue;
                }
                None
            }
        };
        out.push(Site { addr, number });
    }
    // Calls to system-call helpers count as sites, with the number from the caller.
    helpers.sort();
    helpers.dedup();
    for (start, src) in helpers {
        for (call, thumb) in arm_callers(img, start) {
            if out.len() >= MAX_SITES {
                break;
            }
            if !engines.contains_key(&thumb) {
                match engine(img.arch, img.little, thumb) {
                    Some(cs) => {
                        engines.insert(thumb, cs);
                    }
                    None => continue,
                }
            }
            let mut t = Tracker::default();
            let number = window(img, &engines[&thumb], call, thumb).and_then(|ins| {
                for i in &ins {
                    t.step(img, i, thumb);
                }
                t.get(&src).and_then(|v| u32::try_from(v).ok())
            });
            out.push(Site { addr: call, number });
        }
    }
    (out, truncated)
}
