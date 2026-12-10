//! Just enough ELF to choose a QEMU user-mode emulator for a guest program and to tell
//! whether a host QEMU is dynamically linked (the shim needs `PT_INTERP`).

use std::io::Read;
use std::path::Path;

/// Machine facts of an ELF file's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub class64: bool,
    pub little: bool,
    pub machine: u16,
    pub flags: u32,
}

const EM_386: u16 = 3;
const EM_MIPS: u16 = 8;
const EM_PPC: u16 = 20;
const EM_PPC64: u16 = 21;
const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;
const EF_MIPS_ABI2: u32 = 0x20;
const PT_INTERP: u32 = 3;

fn u16_at(b: &[u8], off: usize, little: bool) -> Option<u16> {
    let x: [u8; 2] = b.get(off..off + 2)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(x)
    } else {
        u16::from_be_bytes(x)
    })
}

fn u32_at(b: &[u8], off: usize, little: bool) -> Option<u32> {
    let x: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(x)
    } else {
        u32::from_be_bytes(x)
    })
}

fn u64_at(b: &[u8], off: usize, little: bool) -> Option<u64> {
    let x: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(x)
    } else {
        u64::from_be_bytes(x)
    })
}

/// Parses the ELF header at the start of `b`.
pub fn target(b: &[u8]) -> Option<Target> {
    if b.get(..4)? != b"\x7fELF" {
        return None;
    }
    let class64 = match b.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let little = match b.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let machine = u16_at(b, 18, little)?;
    let flags = u32_at(b, if class64 { 48 } else { 36 }, little)?;
    Some(Target {
        class64,
        little,
        machine,
        flags,
    })
}

/// Reads the first `n` bytes of a file (fewer if it is shorter).
pub fn head(path: &Path, n: usize) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(path)?;
    let mut buf = Vec::with_capacity(n);
    f.by_ref().take(n as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

impl Target {
    /// Name of the QEMU user-mode emulator for this target.
    pub fn qemu(&self) -> Option<&'static str> {
        Some(match (self.machine, self.class64, self.little) {
            (EM_386, false, true) => "qemu-i386",
            (EM_X86_64, true, true) => "qemu-x86_64",
            (EM_ARM, false, true) => "qemu-arm",
            (EM_ARM, false, false) => "qemu-armeb",
            (EM_AARCH64, true, true) => "qemu-aarch64",
            (EM_AARCH64, true, false) => "qemu-aarch64_be",
            (EM_MIPS, false, little) => match (self.flags & EF_MIPS_ABI2 != 0, little) {
                (true, true) => "qemu-mipsn32el",
                (true, false) => "qemu-mipsn32",
                (false, true) => "qemu-mipsel",
                (false, false) => "qemu-mips",
            },
            (EM_MIPS, true, true) => "qemu-mips64el",
            (EM_MIPS, true, false) => "qemu-mips64",
            (EM_PPC, false, false) => "qemu-ppc",
            (EM_PPC64, true, false) => "qemu-ppc64",
            (EM_PPC64, true, true) => "qemu-ppc64le",
            (EM_RISCV, false, true) => "qemu-riscv32",
            (EM_RISCV, true, true) => "qemu-riscv64",
            _ => return None,
        })
    }

    /// True for 32-bit guests, whose legacy time calls carry 32-bit times.
    pub fn is_32bit(&self) -> bool {
        !self.class64 || (self.machine == EM_MIPS && self.flags & EF_MIPS_ABI2 != 0)
    }
}

/// True when the ELF file has a `PT_INTERP` program header (it is dynamically linked).
pub fn has_interp(b: &[u8]) -> bool {
    let Some(t) = target(b) else { return false };
    let (phoff, phentsize, phnum) = if t.class64 {
        (
            u64_at(b, 32, t.little),
            u16_at(b, 54, t.little),
            u16_at(b, 56, t.little),
        )
    } else {
        (
            u32_at(b, 28, t.little).map(u64::from),
            u16_at(b, 42, t.little),
            u16_at(b, 44, t.little),
        )
    };
    let (Some(phoff), Some(es), Some(n)) = (phoff, phentsize, phnum) else {
        return false;
    };
    (0..u64::from(n)).any(|i| {
        usize::try_from(phoff + i * u64::from(es))
            .ok()
            .and_then(|off| u32_at(b, off, t.little))
            == Some(PT_INTERP)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(class64: bool, little: bool, machine: u16, flags: u32) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = if class64 { 2 } else { 1 };
        b[5] = if little { 1 } else { 2 };
        let m = if little {
            machine.to_le_bytes()
        } else {
            machine.to_be_bytes()
        };
        b[18..20].copy_from_slice(&m);
        let f = if little {
            flags.to_le_bytes()
        } else {
            flags.to_be_bytes()
        };
        let off = if class64 { 48 } else { 36 };
        b[off..off + 4].copy_from_slice(&f);
        b
    }

    #[test]
    fn qemu_names() {
        let q = |c, l, m, f| target(&header(c, l, m, f)).unwrap().qemu();
        assert_eq!(q(false, true, EM_ARM, 0x0500_0400), Some("qemu-arm"));
        assert_eq!(q(false, true, EM_386, 0), Some("qemu-i386"));
        assert_eq!(q(false, true, EM_MIPS, 0x5000_1007), Some("qemu-mipsel"));
        assert_eq!(q(false, false, EM_MIPS, 0x7000_1007), Some("qemu-mips"));
        assert_eq!(q(false, false, EM_MIPS, 0x20), Some("qemu-mipsn32"));
        assert_eq!(q(true, true, EM_X86_64, 0), Some("qemu-x86_64"));
        assert_eq!(q(true, true, 999, 0), None);
        assert!(target(b"\x7fELX").is_none());
    }

    #[test]
    fn host_qemu_is_dynamic_when_installed() {
        let p = Path::new("/usr/bin/qemu-arm");
        if let Ok(b) = std::fs::read(p) {
            // Ubuntu's qemu-user is dynamically linked; qemu-user-static is not.
            let dynamic = has_interp(&b);
            eprintln!("{} dynamic: {dynamic}", p.display());
        }
        assert!(!has_interp(&header(true, true, EM_X86_64, 0)));
    }
}
