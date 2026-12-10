//! Unit tests on tiny hand-built ELF files (one executable PT_LOAD segment).

use rollover_model::{HeurRequest, LibcFamily, SyscallAbi};

use crate::decode::{imm, operands};
use crate::{Config, Engine, SyscallDef};

/// An ELF executable with one R+X PT_LOAD segment holding `code` at `vaddr`.
fn elf(is64: bool, little: bool, machine: u16, flags: u32, vaddr: u64, code: &[u8]) -> Vec<u8> {
    let (ehsize, phsize) = if is64 { (64usize, 56usize) } else { (52, 32) };
    let off = (ehsize + phsize) as u64;
    let mut v = Vec::new();
    let u16b = |v: &mut Vec<u8>, x: u16| {
        if little {
            v.extend(x.to_le_bytes())
        } else {
            v.extend(x.to_be_bytes())
        }
    };
    let u32b = |v: &mut Vec<u8>, x: u32| {
        if little {
            v.extend(x.to_le_bytes())
        } else {
            v.extend(x.to_be_bytes())
        }
    };
    let u64b = |v: &mut Vec<u8>, x: u64| {
        if little {
            v.extend(x.to_le_bytes())
        } else {
            v.extend(x.to_be_bytes())
        }
    };
    v.extend(b"\x7fELF");
    v.push(if is64 { 2 } else { 1 });
    v.push(if little { 1 } else { 2 });
    v.push(1);
    v.extend([0u8; 9]);
    u16b(&mut v, 2); // ET_EXEC
    u16b(&mut v, machine);
    u32b(&mut v, 1);
    if is64 {
        u64b(&mut v, vaddr + off);
        u64b(&mut v, ehsize as u64);
        u64b(&mut v, 0);
    } else {
        u32b(&mut v, (vaddr + off) as u32);
        u32b(&mut v, ehsize as u32);
        u32b(&mut v, 0);
    }
    u32b(&mut v, flags);
    u16b(&mut v, ehsize as u16);
    u16b(&mut v, phsize as u16);
    u16b(&mut v, 1);
    u16b(&mut v, if is64 { 64 } else { 40 });
    u16b(&mut v, 0);
    u16b(&mut v, 0);
    let size = off + code.len() as u64;
    if is64 {
        u32b(&mut v, 1); // PT_LOAD
        u32b(&mut v, 5); // R+X
        u64b(&mut v, 0);
        u64b(&mut v, vaddr);
        u64b(&mut v, vaddr);
        u64b(&mut v, size);
        u64b(&mut v, size);
        u64b(&mut v, 0x1000);
    } else {
        u32b(&mut v, 1);
        u32b(&mut v, 0);
        u32b(&mut v, vaddr as u32);
        u32b(&mut v, vaddr as u32);
        u32b(&mut v, size as u32);
        u32b(&mut v, size as u32);
        u32b(&mut v, 5);
        u32b(&mut v, 0x1000);
    }
    assert_eq!(v.len() as u64, off);
    v.extend(code);
    v
}

fn engine() -> Engine {
    let d = |nr, name: &str, abi| SyscallDef {
        nr,
        name: name.into(),
        abi,
    };
    let mut syscalls = std::collections::HashMap::new();
    syscalls.insert(
        "arm".to_owned(),
        vec![
            d(263, "clock_gettime", SyscallAbi::Time32),
            d(403, "clock_gettime64", SyscallAbi::Time64),
        ],
    );
    syscalls.insert(
        "mips-o32".to_owned(),
        vec![
            d(4263, "clock_gettime", SyscallAbi::Time32),
            d(4403, "clock_gettime64", SyscallAbi::Time64),
        ],
    );
    syscalls.insert(
        "x86_64".to_owned(),
        vec![d(228, "clock_gettime", SyscallAbi::Native)],
    );
    syscalls.insert(
        "i386".to_owned(),
        vec![
            d(265, "clock_gettime", SyscallAbi::Time32),
            d(403, "clock_gettime64", SyscallAbi::Time64),
        ],
    );
    Engine::new(Config {
        syscalls,
        legacy_names: vec!["clock_gettime".into()],
        time64_names: vec!["__clock_gettime64".into()],
        constants: vec![("ntp-unix-offset".into(), 2_208_988_800, 4)],
    })
}

fn req() -> HeurRequest {
    HeurRequest {
        syscalls: true,
        fingerprint: true,
        constants: true,
        ..HeurRequest::default()
    }
}

#[test]
fn arm_movw_svc_and_literal_pool() {
    // movw r7, #263; svc #0; mov r7, #400; add r7, r7, #3; svc #0;
    // ldr r7, [pc, #0]; svc #0; .word 403 (pc + 8 is two words after the ldr)
    let words: [u32; 8] = [
        0xe300_7107,
        0xef00_0000,
        0xe3a0_7e19,
        0xe287_7003,
        0xef00_0000,
        0xe59f_7000,
        0xef00_0000,
        403,
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let f = engine().analyse(&elf(false, true, 40, 0x0500_0400, 0x10000, &code), &req());
    assert_eq!(f.syscall_sites, 3, "{f:?}");
    assert_eq!(f.syscall_unresolved, 0, "{f:?}");
    let names: Vec<(&str, u64)> = f
        .syscalls
        .iter()
        .map(|s| (s.name.as_str(), s.count))
        .collect();
    assert_eq!(names, [("clock_gettime", 1), ("clock_gettime64", 2)]);
    assert!(f.has_syscall(SyscallAbi::Time64));
}

#[test]
fn thumb_svc_with_mov_w() {
    // mov.w r7, #263 is not encodable; use movw r7, #263 (Thumb-2: f240 1707); svc #0 (df00)
    let code = [0x40, 0xf2, 0x07, 0x17, 0x00, 0xdf, 0x00, 0xbf];
    let f = engine().analyse(&elf(false, true, 40, 0x0500_0400, 0x10000, &code), &req());
    assert_eq!(f.syscalls.len(), 1, "{f:?}");
    assert_eq!(f.syscalls[0].name, "clock_gettime");
}

#[test]
fn mips_big_endian_li_syscall() {
    // li v0, 4403 (addiu v0, zero, 0x1133); syscall; li v0, 4263 after a branch: unknown
    let words: [u32; 6] = [
        0x2402_1133,
        0x0000_000c,
        0x1000_0002, // b +2
        0x0000_0000, // nop
        0x0000_000c, // syscall with v0 unknown
        0x0000_0000,
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    let f = engine().analyse(&elf(false, false, 8, 0x5000_1007, 0x40_0000, &code), &req());
    assert_eq!(f.syscall_sites, 2, "{f:?}");
    assert_eq!(f.syscall_unresolved, 1, "{f:?}");
    assert_eq!(f.syscalls[0].name, "clock_gettime64");
}

#[test]
fn x86_64_and_i386_numbers() {
    // mov eax, 228; syscall
    let code = [0xb8, 0xe4, 0, 0, 0, 0x0f, 0x05, 0xc3];
    let f = engine().analyse(&elf(true, true, 62, 0, 0x40_0000, &code), &req());
    assert_eq!(f.syscalls.len(), 1, "{f:?}");
    assert_eq!(f.syscalls[0].abi, SyscallAbi::Native);
    // mov eax, 403; int 0x80 ; mov eax, 265; call *%gs:0x10
    let code = [
        0xb8, 0x93, 0x01, 0, 0, 0xcd, 0x80, 0xb8, 0x09, 0x01, 0, 0, 0x65, 0xff, 0x15, 0x10, 0, 0,
        0, 0xc3,
    ];
    let f = engine().analyse(&elf(false, true, 3, 0, 0x804_8000, &code), &req());
    let names: Vec<&str> = f.syscalls.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["clock_gettime", "clock_gettime64"], "{f:?}");
}

#[test]
fn constants_as_data_and_built_by_mips_lui_ori() {
    // lui t0, 0x83aa; ori t0, t0, 0x7e80 ; and the word itself as data
    let words: [u32; 3] = [0x3c08_83aa, 0x3508_7e80, 0x83aa_7e80];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    let f = engine().analyse(&elf(false, false, 8, 0x5000_1007, 0x40_0000, &code), &req());
    let hows: Vec<&str> = f.constants.iter().map(|c| c.how.as_str()).collect();
    assert_eq!(hows, ["code", "data"], "{f:?}");
}

#[test]
fn libc_markers() {
    let mut code = vec![0u8; 16];
    code.extend(b"-0X+0X 0X-0x+0x 0x\0");
    let f = engine().analyse(&elf(true, true, 62, 0, 0x40_0000, &code), &req());
    assert_eq!(f.libc, Some(LibcFamily::Musl));
    code.extend(b"GLIBC_TUNABLES\0");
    let f = engine().analyse(&elf(true, true, 62, 0, 0x40_0000, &code), &req());
    assert_eq!(f.libc, None, "two families: undecided");
}

#[test]
fn hostile_input_does_not_panic() {
    let e = engine();
    let all = HeurRequest {
        syscalls: true,
        fingerprint: true,
        symbol_calls: true,
        difftime: true,
        constants: true,
        truncation: true,
    };
    let base = elf(false, true, 40, 0, 0x10000, &[0xef, 0, 0, 0xef, 0, 0xdf]);
    for cut in 0..base.len() {
        let _ = e.analyse(&base[..cut], &all);
    }
    let mut odd = base.clone();
    odd[0x2c] = 0xff; // e_phnum
    let _ = e.analyse(&odd, &all);
    assert!(e.analyse(b"not an elf", &all).notes.len() == 1);
}

#[test]
fn operand_parsing() {
    assert_eq!(operands("r7, [pc, #0x10]"), ["r7", "[pc, #0x10]"]);
    assert_eq!(imm("#0x107"), Some(263));
    assert_eq!(imm("-4"), Some(-4));
    assert_eq!(imm("r7"), None);
}
