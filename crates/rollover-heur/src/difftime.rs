//! Width of `time_t` from the code of `difftime(time_t, time_t)` (research item 2).
//!
//! uClibc-ng renames nothing when `UCLIBC_USE_TIME64` is set, but `difftime` converts
//! its arguments to `double`: a 32-bit `time_t` converts with an int-to-double
//! instruction (`vcvt.f64.s32`, `cvt.d.w`, `fild dword`), a 64-bit one needs a long-long
//! conversion (`fild qword`, or a call to `__aeabi_l2d`/`__floatdidf` where the FPU has no
//! such instruction). Only shapes that are unambiguous count.

use crate::decode::{decode, engine, imm, operands};
use crate::image::{Arch, Image};

pub fn bits(img: &Image<'_>) -> Option<u8> {
    let f = img
        .symbols
        .iter()
        .chain(img.dynsyms.iter())
        .find(|s| s.name == "difftime" && s.func && s.size > 0 && s.size < 4096)?;
    let code = img.bytes_at(f.addr, f.size)?;
    let cs = engine(img.arch, img.little, f.thumb)?;
    let ins = decode(&cs, code, f.addr, 1024);
    let name_at = |t: u64| -> Option<&str> {
        img.symbols
            .iter()
            .find(|s| s.addr == t && s.func)
            .map(|s| s.name.as_str())
    };
    let mut int32 = false;
    let mut int64 = false;
    for i in &ins {
        let m = i.mnem.as_str();
        match img.arch {
            Arch::Arm => {
                if m.starts_with("vcvt.f64.s32") {
                    int32 = true;
                }
                if m.starts_with("bl") {
                    if let Some(n) = operands(&i.ops)
                        .last()
                        .and_then(|o| imm(o))
                        .and_then(|t| name_at(t as u64))
                    {
                        if n.contains("l2d") || n.contains("floatdidf") {
                            int64 = true;
                        }
                        if n.contains("i2d") || n.contains("floatsidf") {
                            int32 = true;
                        }
                    }
                }
            }
            Arch::Mips { .. } => {
                if m == "cvt.d.w" {
                    int32 = true;
                }
                if m == "cvt.d.l" {
                    int64 = true;
                }
            }
            Arch::X86 => {
                if m == "fild" && i.ops.starts_with("dword") {
                    int32 = true;
                }
                if m == "fild" && i.ops.starts_with("qword") {
                    int64 = true;
                }
            }
            _ => return None,
        }
    }
    // MIPS and ARM soft-float call a helper for 64-bit conversions; without symbol
    // names the call alone is not evidence. A body that only calls helpers and was not
    // matched stays unknown.
    match (int32, int64) {
        (true, false) => Some(32),
        (false, true) => Some(64),
        _ => {
            // Hard-float ARM and MIPS: no int-to-double instruction but helper calls means
            // the 64-bit helper (the 32-bit conversion is a single instruction there).
            let hard_float_helper = ins.iter().any(|i| {
                matches!(img.arch, Arch::Arm)
                    && (i.mnem.starts_with("vsub.f64") || i.mnem.starts_with("vmov"))
                    || matches!(img.arch, Arch::Mips { .. }) && i.mnem == "sub.d"
            }) && ins.iter().any(|i| {
                (matches!(img.arch, Arch::Arm) && i.mnem.starts_with("bl"))
                    || (matches!(img.arch, Arch::Mips { .. })
                        && (i.mnem == "jalr" || i.mnem == "jal" || i.mnem == "bal"))
            });
            hard_float_helper.then_some(64)
        }
    }
}
