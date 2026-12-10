//! Capstone wrapper and a small constant tracker over decoded instructions.
//!
//! The tracker follows constants loaded into registers within straight-line code: an
//! immediate move, a two-part build (`movw`/`movt`, `lui`/`ori`, `mov`/`movk`), a few
//! arithmetic forms with an immediate, register copies and ARM literal-pool loads. Any
//! other write to a register forgets it, and any branch forgets everything: the
//! heuristics prefer "unresolved" over a guess.

use std::collections::HashMap;

use capstone::arch::{self, BuildsCapstone, BuildsCapstoneEndian, BuildsCapstoneExtraMode};
use capstone::{Capstone, Endian};

use crate::image::{Arch, Image};

/// One decoded instruction (text form; the heuristics only need a few shapes).
#[derive(Clone, Debug)]
pub struct Ins {
    pub addr: u64,
    pub size: u64,
    pub mnem: String,
    pub ops: String,
}

/// A Capstone handle for an architecture and (ARM only) instruction set.
pub fn engine(arch: Arch, little: bool, thumb: bool) -> Option<Capstone> {
    let endian = if little { Endian::Little } else { Endian::Big };
    let cs = match arch {
        Arch::Arm => Capstone::new()
            .arm()
            .mode(if thumb {
                arch::arm::ArchMode::Thumb
            } else {
                arch::arm::ArchMode::Arm
            })
            .endian(endian)
            .build(),
        Arch::Aarch64 => Capstone::new()
            .arm64()
            .mode(arch::arm64::ArchMode::Arm)
            .endian(endian)
            .build(),
        Arch::Mips { base } => Capstone::new()
            .mips()
            .mode(if base != 4000 {
                arch::mips::ArchMode::Mips64
            } else {
                arch::mips::ArchMode::Mips32
            })
            .endian(endian)
            .build(),
        Arch::X86 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .build(),
        Arch::X86_64 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .build(),
        Arch::Ppc32 | Arch::Ppc64 => Capstone::new()
            .ppc()
            .mode(if arch == Arch::Ppc64 {
                arch::ppc::ArchMode::Mode64
            } else {
                arch::ppc::ArchMode::Mode32
            })
            .endian(endian)
            .build(),
        Arch::Riscv32 | Arch::Riscv64 => Capstone::new()
            .riscv()
            .mode(if arch == Arch::Riscv64 {
                arch::riscv::ArchMode::RiscV64
            } else {
                arch::riscv::ArchMode::RiscV32
            })
            .extra_mode([arch::riscv::ArchExtraMode::RiscVC].into_iter())
            .build(),
    };
    cs.ok()
}

/// Capstone handles created on first use, one per instruction set (ARM and Thumb).
pub struct Engines {
    arch: Arch,
    little: bool,
    slots: [Option<Option<Capstone>>; 2],
}

impl Engines {
    pub fn new(arch: Arch, little: bool) -> Engines {
        Engines {
            arch,
            little,
            slots: [None, None],
        }
    }

    pub fn get(&mut self, thumb: bool) -> Option<&Capstone> {
        let (arch, little) = (self.arch, self.little);
        self.slots[usize::from(thumb)]
            .get_or_insert_with(|| engine(arch, little, thumb))
            .as_ref()
    }
}

/// Decodes `code` at `addr` until the first invalid instruction or `max` instructions.
pub fn decode(cs: &Capstone, code: &[u8], addr: u64, max: usize) -> Vec<Ins> {
    let Ok(insns) = cs.disasm_count(code, addr, max) else {
        return Vec::new();
    };
    insns
        .iter()
        .map(|i| Ins {
            addr: i.address(),
            size: i.len() as u64,
            mnem: i.mnemonic().unwrap_or("").to_ascii_lowercase(),
            ops: i.op_str().unwrap_or("").to_ascii_lowercase(),
        })
        .collect()
}

/// Decodes a whole range, skipping undecodable bytes (`step` at a time), up to `max`
/// instructions.
pub fn sweep(cs: &Capstone, code: &[u8], addr: u64, step: usize, max: usize) -> Vec<Ins> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < code.len() && out.len() < max {
        let chunk = decode(cs, &code[off..], addr + off as u64, max - out.len());
        if let Some(last) = chunk.last() {
            off = (last.addr + last.size - addr) as usize;
            out.extend(chunk);
        } else {
            off += step;
        }
    }
    out
}

/// Operands split at top-level commas.
pub fn operands(ops: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in ops.chars() {
        match c {
            '[' | '(' | '{' => depth += 1,
            ']' | ')' | '}' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            out.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_owned());
    }
    out
}

/// An immediate operand: `#0x107`, `#263`, `0x107`, `-4`.
pub fn imm(s: &str) -> Option<i64> {
    let s = s.trim().trim_start_matches('#').trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()?
    } else {
        s.parse::<i64>().ok()?
    };
    Some(if neg { -v } else { v })
}

/// Canonical register name, or `None` when the operand is not a plain register.
pub fn reg(arch: Arch, s: &str) -> Option<String> {
    let s = s.trim().trim_start_matches('$');
    if s.is_empty() || s.contains(['[', '(', '#', ' ']) {
        return None;
    }
    if s.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
        // PowerPC may print bare register numbers; elsewhere it is an immediate.
        return (matches!(arch, Arch::Ppc32 | Arch::Ppc64) && s.parse::<u8>().is_ok())
            .then(|| format!("r{s}"));
    }
    Some(match arch {
        Arch::Aarch64 => match s.strip_prefix('w') {
            Some(n) if n.parse::<u8>().is_ok() => format!("x{n}"),
            _ => s.to_owned(),
        },
        Arch::X86 | Arch::X86_64 => match s {
            "rax" | "eax" | "ax" | "al" | "ah" => "a".into(),
            "rbx" | "ebx" | "bx" | "bl" | "bh" => "b".into(),
            "rcx" | "ecx" | "cx" | "cl" | "ch" => "c".into(),
            "rdx" | "edx" | "dx" | "dl" | "dh" => "d".into(),
            "rsi" | "esi" | "si" | "sil" => "si".into(),
            "rdi" | "edi" | "di" | "dil" => "di".into(),
            other => {
                // r8d, r8w, r8b -> r8
                let t = other.trim_end_matches(['d', 'w', 'b']);
                if t.len() > 1 && t.starts_with('r') && t[1..].parse::<u8>().is_ok() {
                    t.to_owned()
                } else {
                    other.to_owned()
                }
            }
        },
        Arch::Mips { .. } => match s {
            "2" => "v0".into(),
            other => other.to_owned(),
        },
        Arch::Arm => match s {
            "sb" => "r9".into(),
            "sl" => "r10".into(),
            "fp" => "r11".into(),
            "ip" => "r12".into(),
            other => other.to_owned(),
        },
        _ => s.to_owned(),
    })
}

const ARM_CONDS: [&str; 16] = [
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

/// ARM mnemonic without `.w`/`.n` and without a trailing condition code; the flag says
/// whether a condition was present.
fn arm_base(m: &str) -> (&str, bool) {
    let m = m.trim_end_matches(".w").trim_end_matches(".n");
    for base in [
        "movw", "movt", "movs", "mov", "mvn", "adds", "add", "subs", "sub", "orr", "eor", "ldr",
        "lsl", "lsls",
    ] {
        if let Some(rest) = m.strip_prefix(base) {
            if rest.is_empty() {
                return (base, false);
            }
            if ARM_CONDS.contains(&rest) {
                return (base, true);
            }
        }
    }
    (m, false)
}

/// True when the instruction can transfer control (any branch, call, return).
pub fn is_branch(arch: Arch, ins: &Ins) -> bool {
    let m = ins.mnem.as_str();
    match arch {
        Arch::Arm => {
            let m = m.trim_end_matches(".w").trim_end_matches(".n");
            (m.starts_with('b') && !m.starts_with("bic") && !m.starts_with("bf"))
                || m.starts_with("cbz")
                || m.starts_with("cbnz")
                || m.starts_with("tbb")
                || m.starts_with("tbh")
                || ((m.starts_with("pop") || m.starts_with("ldm")) && ins.ops.contains("pc"))
                || (m.starts_with("ldr") || m.starts_with("mov") || m.starts_with("add"))
                    && ins.ops.starts_with("pc")
        }
        Arch::Aarch64 => {
            m == "b"
                || m.starts_with("b.")
                || m == "bl"
                || m == "blr"
                || m == "br"
                || m == "ret"
                || m.starts_with("cb")
                || m.starts_with("tb")
        }
        Arch::Mips { .. } => {
            (m.starts_with('b') && m != "break") || m.starts_with('j') || m == "eret"
        }
        Arch::X86 | Arch::X86_64 => {
            m.starts_with('j') || m.starts_with("call") || m.starts_with("ret") || m == "int3"
        }
        Arch::Ppc32 | Arch::Ppc64 => m.starts_with('b') || m == "rfi",
        Arch::Riscv32 | Arch::Riscv64 => {
            m.starts_with('j')
                || m.starts_with("c.j")
                || m.starts_with('b')
                || m.starts_with("c.b")
                || m == "ret"
                || m == "mret"
        }
    }
}

/// True when the instruction writes no register named by its first operand.
fn no_dest(arch: Arch, m: &str) -> bool {
    match arch {
        Arch::Arm => {
            m.starts_with("str")
                || m.starts_with("stm")
                || m.starts_with("push")
                || m.starts_with("cmp")
                || m.starts_with("cmn")
                || m.starts_with("tst")
                || m.starts_with("teq")
                || m.starts_with("it")
                || m.starts_with("vst")
                || m.starts_with("svc")
                || m.starts_with("pld")
                || m.starts_with("dmb")
                || m.starts_with("dsb")
                || m.starts_with("nop")
        }
        Arch::Aarch64 => {
            m.starts_with("st")
                || m.starts_with("cmp")
                || m.starts_with("cmn")
                || m.starts_with("tst")
                || m.starts_with("ccmp")
                || m == "svc"
                || m == "nop"
                || m.starts_with("prfm")
        }
        Arch::Mips { .. } => {
            matches!(
                m,
                "sw" | "sh"
                    | "sb"
                    | "sd"
                    | "swl"
                    | "swr"
                    | "sdc1"
                    | "swc1"
                    | "syscall"
                    | "nop"
                    | "sync"
                    | "teq"
                    | "tne"
                    | "break"
                    | "ssnop"
                    | "ehb"
                    | "pref"
            )
        }
        Arch::X86 | Arch::X86_64 => {
            m.starts_with("push")
                || m.starts_with("cmp")
                || m.starts_with("test")
                || m == "nop"
                || m.starts_with("int")
                || m == "syscall"
                || m == "sysenter"
        }
        Arch::Ppc32 | Arch::Ppc64 => {
            m.starts_with("st") || m.starts_with("cmp") || m == "sc" || m == "nop"
        }
        Arch::Riscv32 | Arch::Riscv64 => {
            matches!(
                m,
                "sw" | "sd"
                    | "sb"
                    | "sh"
                    | "c.sw"
                    | "c.sd"
                    | "c.swsp"
                    | "c.sdsp"
                    | "fsw"
                    | "fsd"
                    | "ecall"
                    | "nop"
                    | "c.nop"
                    | "fence"
            )
        }
    }
}

/// Constants known per register in straight-line code.
#[derive(Default, Clone, Debug)]
pub struct Tracker {
    regs: HashMap<String, u64>,
}

impl Tracker {
    pub fn get(&self, r: &str) -> Option<u64> {
        self.regs.get(r).copied()
    }

    pub fn clear(&mut self) {
        self.regs.clear();
    }

    fn set(&mut self, r: String, v: Option<u64>, mask: u64) {
        match v {
            Some(v) => {
                self.regs.insert(r, v & mask);
            }
            None => {
                self.regs.remove(&r);
            }
        }
    }

    /// Applies one instruction. `thumb` matters for ARM literal loads.
    pub fn step(&mut self, img: &Image<'_>, ins: &Ins, thumb: bool) {
        let arch = img.arch;
        if is_branch(arch, ins) {
            // The delay slot of a MIPS branch still runs, but where execution continues
            // is not known here: forget everything.
            self.clear();
            return;
        }
        let ops = operands(&ins.ops);
        let mask: u64 = if arch.bits64() { u64::MAX } else { 0xffff_ffff };
        let Some(dst) = ops.first().and_then(|o| reg(arch, o)) else {
            return;
        };
        let src_val = |i: usize| -> Option<u64> {
            let o = ops.get(i)?;
            match reg(arch, o) {
                Some(r) if r == "zero" || r == "xzr" || r == "wzr" || r == "x0zr" => Some(0),
                Some(r) => self.get(&r),
                None => None,
            }
        };
        let imm_at = |i: usize| ops.get(i).and_then(|o| imm(o));
        let m = ins.mnem.as_str();
        let v: Option<u64> = (|| match arch {
            Arch::Arm => {
                let (base, cond) = arm_base(m);
                if cond {
                    None
                } else {
                    match (base, ops.len()) {
                        ("mov" | "movs" | "movw", 2) => {
                            imm_at(1).map(|v| v as u64).or_else(|| src_val(1))
                        }
                        ("mvn", 2) => imm_at(1).map(|v| !(v as u64)),
                        ("movt", 2) => match (self.get(&dst), imm_at(1)) {
                            (Some(old), Some(hi)) => Some((old & 0xffff) | ((hi as u64) << 16)),
                            _ => None,
                        },
                        ("add" | "adds", 3) => Some(src_val(1)?.wrapping_add(imm_at(2)? as u64)),
                        ("add" | "adds", 2) => {
                            Some(self.get(&dst)?.wrapping_add(imm_at(1)? as u64))
                        }
                        ("sub" | "subs", 3) => Some(src_val(1)?.wrapping_sub(imm_at(2)? as u64)),
                        ("sub" | "subs", 2) => {
                            Some(self.get(&dst)?.wrapping_sub(imm_at(1)? as u64))
                        }
                        ("orr", 3) => Some(src_val(1)? | imm_at(2)? as u64),
                        ("orr", 2) => Some(self.get(&dst)? | imm_at(1)? as u64),
                        ("eor", 3) => Some(src_val(1)? ^ imm_at(2)? as u64),
                        ("lsl" | "lsls", 3) => Some(src_val(1)? << (imm_at(2)? as u64 & 31)),
                        ("ldr", 2) => {
                            let mem = ops[1].trim_matches(['[', ']']);
                            let parts = operands(mem);
                            if parts.first().map(String::as_str) == Some("pc") {
                                let off = parts.get(1).and_then(|p| imm(p)).unwrap_or(0);
                                let pc = if thumb {
                                    (ins.addr + 4) & !3
                                } else {
                                    ins.addr + 8
                                };
                                img.read_u32(pc.wrapping_add(off as u64)).map(u64::from)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    }
                }
            }
            Arch::Aarch64 => match (m, ops.len()) {
                ("mov" | "movz", 2) => imm_at(1).map(|v| v as u64).or_else(|| src_val(1)),
                ("movz", 3) => {
                    let sh = ops[2].trim_start_matches("lsl").trim();
                    Some((imm_at(1)? as u64) << (imm(sh)? as u64))
                }
                ("movk", 2) => Some((self.get(&dst)? & !0xffff) | (imm_at(1)? as u64 & 0xffff)),
                ("movk", 3) => {
                    let sh = imm(ops[2].trim_start_matches("lsl").trim())? as u64;
                    let old = self.get(&dst)?;
                    Some((old & !(0xffff << sh)) | ((imm_at(1)? as u64 & 0xffff) << sh))
                }
                ("orr", 3) => Some(src_val(1)? | imm_at(2)? as u64),
                ("add", 3) => Some(src_val(1)?.wrapping_add(imm_at(2)? as u64)),
                ("sub", 3) => Some(src_val(1)?.wrapping_sub(imm_at(2)? as u64)),
                _ => None,
            },
            Arch::Mips { .. } => match (m, ops.len()) {
                ("li", 2) => imm_at(1).map(|v| v as u64),
                ("lui", 2) => imm_at(1).map(|v| (v as u64) << 16),
                ("move", 2) => src_val(1),
                ("addiu" | "addi" | "daddiu", 3) => {
                    Some(src_val(1)?.wrapping_add(imm_at(2)? as u64))
                }
                ("addiu" | "addi" | "daddiu", 2) => {
                    Some(self.get(&dst)?.wrapping_add(imm_at(1)? as u64))
                }
                ("ori", 3) => Some(src_val(1)? | imm_at(2)? as u64),
                ("ori", 2) => Some(self.get(&dst)? | imm_at(1)? as u64),
                ("addu" | "or" | "daddu", 3) => {
                    if ops[2] == "$zero" || ops[2] == "zero" {
                        src_val(1)
                    } else if ops[1] == "$zero" || ops[1] == "zero" {
                        src_val(2)
                    } else {
                        None
                    }
                }
                _ => None,
            },
            Arch::X86 | Arch::X86_64 => match (m, ops.len()) {
                ("mov", 2) => imm_at(1).map(|v| v as u64).or_else(|| src_val(1)),
                ("xor", 2) if ops[0] == ops[1] => Some(0),
                _ => None,
            },
            Arch::Ppc32 | Arch::Ppc64 => match (m, ops.len()) {
                ("li", 2) => imm_at(1).map(|v| v as u64),
                ("lis", 2) => imm_at(1).map(|v| (v as u64) << 16),
                ("mr", 2) => src_val(1),
                ("addi", 3) => Some(src_val(1)?.wrapping_add(imm_at(2)? as u64)),
                ("ori", 3) => Some(src_val(1)? | imm_at(2)? as u64),
                _ => None,
            },
            Arch::Riscv32 | Arch::Riscv64 => match (m, ops.len()) {
                ("li" | "c.li", 2) => imm_at(1).map(|v| v as u64),
                ("lui" | "c.lui", 2) => imm_at(1).map(|v| (v as u64) << 12),
                ("mv" | "c.mv", 2) => src_val(1),
                ("addi" | "addiw" | "c.addi" | "c.addiw", 3) => {
                    Some(src_val(1)?.wrapping_add(imm_at(2)? as u64))
                }
                ("addi" | "addiw" | "c.addi" | "c.addiw", 2) => {
                    Some(self.get(&dst)?.wrapping_add(imm_at(1)? as u64))
                }
                _ => None,
            },
        })();
        if v.is_none() && no_dest(arch, m) {
            return;
        }
        // x86 32-bit writes zero the upper half; values are kept as written.
        let mask = if matches!(arch, Arch::X86_64) && ops[0].starts_with('e') {
            0xffff_ffff
        } else {
            mask
        };
        self.set(dst, v, mask);
    }
}
