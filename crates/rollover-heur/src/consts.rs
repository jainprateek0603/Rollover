//! NTP and GPS constants: stored as 32-bit words (data, ARM literal pools, x86
//! immediates) or built by instruction pairs on RISC architectures (`lui`/`ori`,
//! `movw`/`movt`, `mov`/`movk`, `lis`/`ori`).

use std::collections::BTreeMap;

use crate::image::{Arch, Image};

/// A constant to look for.
#[derive(Clone, Debug)]
pub struct Wanted {
    pub name: String,
    /// The bit pattern looked for.
    pub value: u64,
    /// 4 (also looked for as code-built immediates) or 8 (stored data only).
    pub width: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub name: String,
    pub value: u64,
    pub offset: u64,
    pub how: &'static str,
    pub count: u64,
}

fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        match hay[i..hay.len() - needle.len() + 1]
            .iter()
            .position(|&b| b == first)
        {
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    out.push(i);
                }
                i += 1;
            }
            None => break,
        }
    }
    out
}

/// Values built from two instructions in the executable segments: (file offset, value).
fn built(img: &Image<'_>) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    for s in img.segments.iter().filter(|s| s.exec) {
        let Some(code) = img
            .data
            .get(s.offset as usize..(s.offset + s.filesz) as usize)
        else {
            continue;
        };
        let words: Vec<u32> = code
            .chunks_exact(4)
            .map(|c| {
                let a: [u8; 4] = c.try_into().unwrap_or([0; 4]);
                if img.little {
                    u32::from_le_bytes(a)
                } else {
                    u32::from_be_bytes(a)
                }
            })
            .collect();
        let off = |i: usize| s.offset + 4 * i as u64;
        for (i, &w) in words.iter().enumerate() {
            let next = &words[i + 1..words.len().min(i + 6)];
            match img.arch {
                Arch::Mips { .. } => {
                    // lui rt, hi ; ... ; ori rt', rt, lo | addiu rt', rt, lo
                    if w >> 26 == 0x0f {
                        let rt = (w >> 16) & 31;
                        let hi = (w & 0xffff) << 16;
                        for &n in next {
                            let op = n >> 26;
                            if (op == 0x0d || op == 0x09) && (n >> 21) & 31 == rt {
                                let lo = n & 0xffff;
                                let v = if op == 0x0d {
                                    hi | lo
                                } else {
                                    hi.wrapping_add(lo as u16 as i16 as i32 as u32)
                                };
                                out.push((off(i), v));
                                break;
                            }
                        }
                    }
                }
                Arch::Ppc32 | Arch::Ppc64 => {
                    // lis rD, hi (addis rD, 0, hi) ; ori rA, rS, lo | addi rD, rA, lo
                    if w >> 26 == 15 && (w >> 16) & 31 == 0 {
                        let rd = (w >> 21) & 31;
                        let hi = (w & 0xffff) << 16;
                        for &n in next {
                            let op = n >> 26;
                            if op == 24 && (n >> 21) & 31 == rd {
                                out.push((off(i), hi | (n & 0xffff)));
                                break;
                            }
                            if op == 14 && (n >> 16) & 31 == rd {
                                out.push((off(i), hi.wrapping_add(n as u16 as i16 as i32 as u32)));
                                break;
                            }
                        }
                    }
                }
                Arch::Arm => {
                    // ARM-state movw rd, #lo ; movt rd, #hi
                    let movw = |x: u32| x & 0x0ff0_0000 == 0x0300_0000;
                    let movt = |x: u32| x & 0x0ff0_0000 == 0x0340_0000;
                    let imm16 = |x: u32| ((x >> 4) & 0xf000) | (x & 0xfff);
                    if movw(w) {
                        let rd = (w >> 12) & 15;
                        for &n in next {
                            if movt(n) && (n >> 12) & 15 == rd {
                                out.push((off(i), imm16(w) | (imm16(n) << 16)));
                                break;
                            }
                        }
                    }
                }
                Arch::Aarch64 => {
                    // movz wd, #lo ; movk wd, #hi, lsl #16
                    if w & 0x7f80_0000 == 0x5280_0000 && (w >> 21) & 3 == 0 {
                        let rd = w & 31;
                        for &n in next {
                            if n & 0x7f80_0000 == 0x7280_0000 && (n >> 21) & 3 == 1 && n & 31 == rd
                            {
                                out.push((
                                    off(i),
                                    ((w >> 5) & 0xffff) | (((n >> 5) & 0xffff) << 16),
                                ));
                                break;
                            }
                        }
                    }
                }
                Arch::Riscv32 | Arch::Riscv64 => {
                    // lui rd, hi ; addi(w) rd, rd, lo
                    if w & 0x7f == 0x37 {
                        let rd = (w >> 7) & 31;
                        let hi = w & 0xffff_f000;
                        for &n in next {
                            if (n & 0x7f == 0x13 || n & 0x7f == 0x1b)
                                && (n >> 12) & 7 == 0
                                && (n >> 15) & 31 == rd
                            {
                                let lo = ((n as i32) >> 20) as u32;
                                out.push((off(i), hi.wrapping_add(lo)));
                                break;
                            }
                        }
                    }
                }
                Arch::X86 | Arch::X86_64 => {}
            }
        }
        // Thumb-2 movw/movt (16-bit aligned, two halfwords each).
        if img.arch == Arch::Arm {
            let hw: Vec<u16> = code
                .chunks_exact(2)
                .map(|c| {
                    if img.little {
                        u16::from_le_bytes([c[0], c[1]])
                    } else {
                        u16::from_be_bytes([c[0], c[1]])
                    }
                })
                .collect();
            let t32 = |i: usize| -> Option<(u32, u32, u32)> {
                let (a, b) = (*hw.get(i)? as u32, *hw.get(i + 1)? as u32);
                // movw: 11110 i 10 0 1 0 0 imm4 | 0 imm3 rd imm8 ; movt: ... 1 0 1 1 0 0 ...
                let kind = if a & 0xfbf0 == 0xf240 {
                    0
                } else if a & 0xfbf0 == 0xf2c0 {
                    1
                } else {
                    return None;
                };
                if b & 0x8000 != 0 {
                    return None;
                }
                let imm = ((a & 0xf) << 12)
                    | (((a >> 10) & 1) << 11)
                    | (((b >> 12) & 7) << 8)
                    | (b & 0xff);
                Some((kind, (b >> 8) & 15, imm))
            };
            for i in 0..hw.len() {
                if let Some((0, rd, lo)) = t32(i) {
                    for j in (i + 2..(i + 12).min(hw.len())).step_by(1) {
                        if let Some((1, rd2, hi)) = t32(j) {
                            if rd2 == rd {
                                out.push((s.offset + 2 * i as u64, lo | (hi << 16)));
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn scan(img: &Image<'_>, wanted: &[Wanted]) -> Vec<Hit> {
    let mut hits: BTreeMap<(String, &'static str), Hit> = BTreeMap::new();
    let mut add = |name: &str, value: u64, offset: u64, how: &'static str| {
        hits.entry((name.to_owned(), how))
            .and_modify(|h| h.count += 1)
            .or_insert(Hit {
                name: name.to_owned(),
                value,
                offset,
                how,
                count: 1,
            });
    };
    for w in wanted {
        let bytes: Vec<u8> = match (w.width, img.little) {
            (8, true) => w.value.to_le_bytes().to_vec(),
            (8, false) => w.value.to_be_bytes().to_vec(),
            (_, true) => (w.value as u32).to_le_bytes().to_vec(),
            (_, false) => (w.value as u32).to_be_bytes().to_vec(),
        };
        for off in find_all(img.data, &bytes) {
            // Only bytes the program loads count (not section headers or padding).
            if img.addr_of(off as u64).is_some() {
                add(&w.name, w.value, off as u64, "data");
            }
        }
    }
    let built = built(img);
    for (off, v) in built {
        for w in wanted
            .iter()
            .filter(|w| w.width == 4 && w.value == u64::from(v))
        {
            add(&w.name, w.value, off, "code");
        }
    }
    hits.into_values().collect()
}
