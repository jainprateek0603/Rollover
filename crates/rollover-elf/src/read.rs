//! Bounds-checked readers for ELF data and the virtual-address-to-file-offset mapping.
//!
//! Every read returns `None` instead of panicking when it would leave the buffer.

/// Class and byte order of the file being read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ctx {
    pub is64: bool,
    pub le: bool,
}

impl Ctx {
    /// Size of an address / `Elf_Word`-sized dynamic value: 4 or 8 bytes.
    pub fn word_size(self) -> usize {
        if self.is64 { 8 } else { 4 }
    }

    pub fn u16(self, data: &[u8], off: usize) -> Option<u16> {
        let b: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if self.le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }

    pub fn u32(self, data: &[u8], off: usize) -> Option<u32> {
        let b: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if self.le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }

    pub fn u64(self, data: &[u8], off: usize) -> Option<u64> {
        let b: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if self.le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }

    /// Reads a class-sized word (4 bytes for ELFCLASS32, 8 for ELFCLASS64).
    pub fn word(self, data: &[u8], off: usize) -> Option<u64> {
        if self.is64 {
            self.u64(data, off)
        } else {
            self.u32(data, off).map(u64::from)
        }
    }
}

/// A NUL-terminated string at `off`, at most `max` bytes long (without the NUL).
pub fn cstr(data: &[u8], off: usize, max: usize) -> Option<&[u8]> {
    let rest = data.get(off..)?;
    let rest = &rest[..rest.len().min(max.saturating_add(1))];
    let end = rest.iter().position(|&b| b == 0)?;
    Some(&rest[..end])
}

/// One `PT_LOAD` segment.
#[derive(Clone, Copy, Debug)]
pub struct Load {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub writable: bool,
}

/// Maps virtual addresses to file offsets through the `PT_LOAD` segments.
#[derive(Clone, Debug, Default)]
pub struct Mapper {
    pub loads: Vec<Load>,
}

impl Mapper {
    /// File offset of virtual address `addr`, if it lies in the file part of a segment.
    pub fn offset(&self, addr: u64) -> Option<usize> {
        self.loads.iter().find_map(|l| {
            let delta = addr.checked_sub(l.vaddr)?;
            if delta < l.filesz {
                usize::try_from(l.offset.checked_add(delta)?).ok()
            } else {
                None
            }
        })
    }

    /// Bytes available in the file from `addr` to the end of its segment.
    pub fn available(&self, addr: u64) -> Option<u64> {
        self.loads.iter().find_map(|l| {
            let delta = addr.checked_sub(l.vaddr)?;
            if delta < l.filesz {
                Some(l.filesz - delta)
            } else {
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounds_checked() {
        let le = Ctx {
            is64: false,
            le: true,
        };
        let be = Ctx {
            is64: true,
            le: false,
        };
        let d = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(le.u32(&d, 0), Some(0x0403_0201));
        assert_eq!(be.u16(&d, 6), Some(0x0708));
        assert_eq!(le.u32(&d, 6), None);
        assert_eq!(be.u64(&d, usize::MAX), None);
        assert_eq!(be.word(&d, 0), Some(0x0102_0304_0506_0708));
        assert_eq!(cstr(b"abc\0def", 0, 10), Some(&b"abc"[..]));
        assert_eq!(cstr(b"abcdef", 0, 10), None);
        assert_eq!(cstr(b"abcdef\0", 0, 3), None);
    }

    #[test]
    fn mapper_uses_file_size_only() {
        let m = Mapper {
            loads: vec![Load {
                vaddr: 0x1000,
                offset: 0x200,
                filesz: 0x100,
                writable: false,
            }],
        };
        assert_eq!(m.offset(0x1010), Some(0x210));
        assert_eq!(m.offset(0x1100), None);
        assert_eq!(m.offset(0xfff), None);
        assert_eq!(m.available(0x10f0), Some(0x10));
    }
}
