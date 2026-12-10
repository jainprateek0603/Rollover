//! The parts of an ELF file the heuristics need: loadable segments (virtual address to
//! file offset), executable ranges, function symbols and ARM mapping symbols.
//!
//! Everything is bounds-checked: a hostile file can make the heuristics see less, never
//! read outside the input.

use goblin::elf::{Elf, program_header::PT_LOAD, sym::STT_FUNC};

/// Upper limit on symbols read (a hostile file can claim millions).
const MAX_SYMBOLS: usize = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    Arm,
    Aarch64,
    /// MIPS with the number base of its ABI (4000 o32, 6000 n32, 5000 n64).
    Mips {
        base: u32,
    },
    X86,
    X86_64,
    Ppc32,
    Ppc64,
    Riscv32,
    Riscv64,
}

impl Arch {
    /// The data/syscalls.toml ABI id.
    pub fn table_id(self) -> &'static str {
        match self {
            Arch::Arm => "arm",
            Arch::Aarch64 => "aarch64",
            Arch::Mips { base: 4000 } => "mips-o32",
            Arch::Mips { base: 6000 } => "mips-n32",
            Arch::Mips { .. } => "mips64-n64",
            Arch::X86 => "i386",
            Arch::X86_64 => "x86_64",
            Arch::Ppc32 => "ppc32",
            Arch::Ppc64 => "ppc64",
            Arch::Riscv32 => "riscv32",
            Arch::Riscv64 => "riscv64",
        }
    }

    pub fn bits64(self) -> bool {
        matches!(
            self,
            Arch::Aarch64 | Arch::X86_64 | Arch::Ppc64 | Arch::Riscv64 | Arch::Mips { base: 5000 }
        )
    }
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub exec: bool,
}

#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    /// Address with the ARM Thumb bit cleared.
    pub addr: u64,
    pub size: u64,
    pub thumb: bool,
    pub func: bool,
    /// Global or weak binding (not `STB_LOCAL`).
    pub global: bool,
}

/// ARM mapping symbol kinds (`$a`, `$t`, `$d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    Arm,
    Thumb,
    Data,
}

pub struct Image<'a> {
    pub data: &'a [u8],
    pub arch: Arch,
    pub little: bool,
    pub entry: u64,
    pub segments: Vec<Segment>,
    /// Function and object symbols from `.symtab` (empty when stripped).
    pub symbols: Vec<Symbol>,
    /// Defined dynamic symbols (exports).
    pub dynsyms: Vec<Symbol>,
    /// ARM mapping symbols sorted by address.
    pub mapping: Vec<(u64, Mapping)>,
    /// `.symtab` was present.
    pub has_symtab: bool,
    /// Section headers by name: (address, offset, size).
    pub sections: Vec<(String, u64, u64, u64)>,
    /// Executable sections (`SHF_EXECINSTR`): (address, offset, size). Empty when the
    /// file has no section headers (`sstrip`); segments are used then.
    pub exec_sections: Vec<(u64, u64, u64)>,
    /// PLT relocations: (GOT slot address, symbol name).
    pub plt_relocs: Vec<(u64, String)>,
    /// Other dynamic relocations with a symbol: (address, symbol name).
    pub dyn_relocs: Vec<(u64, String)>,
}

fn arch_of(machine: u16, is64: bool, flags: u32) -> Option<Arch> {
    Some(match (machine, is64) {
        (40, false) => Arch::Arm,
        (183, true) => Arch::Aarch64,
        (8, false) if flags & 0x20 != 0 => Arch::Mips { base: 6000 },
        (8, false) => Arch::Mips { base: 4000 },
        (8, true) => Arch::Mips { base: 5000 },
        (3, false) => Arch::X86,
        (62, true) => Arch::X86_64,
        (20, false) => Arch::Ppc32,
        (21, true) => Arch::Ppc64,
        (243, false) => Arch::Riscv32,
        (243, true) => Arch::Riscv64,
        _ => return None,
    })
}

impl<'a> Image<'a> {
    /// Parses `data`; `None` for files that are not ELF or have an unsupported machine.
    pub fn parse(data: &'a [u8]) -> Option<Image<'a>> {
        let elf = Elf::parse(data).ok()?;
        let arch = arch_of(elf.header.e_machine, elf.is_64, elf.header.e_flags)?;
        let segments = elf
            .program_headers
            .iter()
            .filter(|p| p.p_type == PT_LOAD)
            .filter(|p| p.p_offset.checked_add(p.p_filesz).is_some())
            .map(|p| Segment {
                vaddr: p.p_vaddr,
                offset: p.p_offset,
                filesz: p
                    .p_filesz
                    .min((data.len() as u64).saturating_sub(p.p_offset)),
                exec: p.is_executable(),
            })
            .collect();
        let thumb_capable = arch == Arch::Arm;
        let mut symbols = Vec::new();
        let mut mapping = Vec::new();
        for s in elf.syms.iter().take(MAX_SYMBOLS) {
            let Some(name) = elf.strtab.get_at(s.st_name) else {
                continue;
            };
            if s.st_shndx == 0 {
                continue;
            }
            if thumb_capable && name.starts_with('$') {
                let kind = match name.as_bytes().get(1) {
                    Some(b'a') => Mapping::Arm,
                    Some(b't') => Mapping::Thumb,
                    Some(b'd') => Mapping::Data,
                    _ => continue,
                };
                mapping.push((s.st_value, kind));
                continue;
            }
            if name.is_empty() {
                continue;
            }
            let func = s.st_type() == STT_FUNC;
            let thumb = thumb_capable && func && s.st_value & 1 == 1;
            symbols.push(Symbol {
                name: name.to_owned(),
                addr: if thumb { s.st_value & !1 } else { s.st_value },
                size: s.st_size,
                thumb,
                func,
                global: s.st_bind() != goblin::elf::sym::STB_LOCAL,
            });
        }
        mapping.sort_by_key(|m| m.0);
        let mut dynsyms = Vec::new();
        for s in elf.dynsyms.iter().take(MAX_SYMBOLS) {
            if s.st_shndx == 0 || s.st_value == 0 {
                continue;
            }
            let Some(name) = elf.dynstrtab.get_at(s.st_name) else {
                continue;
            };
            let func = s.st_type() == STT_FUNC;
            let thumb = thumb_capable && func && s.st_value & 1 == 1;
            dynsyms.push(Symbol {
                name: name.to_owned(),
                addr: if thumb { s.st_value & !1 } else { s.st_value },
                size: s.st_size,
                thumb,
                func,
                global: true,
            });
        }
        let sections = elf
            .section_headers
            .iter()
            .filter_map(|h| {
                let n = elf.shdr_strtab.get_at(h.sh_name)?;
                Some((n.to_owned(), h.sh_addr, h.sh_offset, h.sh_size))
            })
            .collect();
        let exec_sections = elf
            .section_headers
            .iter()
            .filter(|h| h.sh_flags & u64::from(goblin::elf::section_header::SHF_EXECINSTR) != 0)
            .filter(|h| h.sh_type == goblin::elf::section_header::SHT_PROGBITS && h.sh_size > 0)
            .map(|h| (h.sh_addr, h.sh_offset, h.sh_size))
            .collect();
        let name_of = |idx: usize| -> Option<String> {
            let s = elf.dynsyms.get(idx)?;
            elf.dynstrtab.get_at(s.st_name).map(str::to_owned)
        };
        let plt_relocs = elf
            .pltrelocs
            .iter()
            .take(MAX_SYMBOLS)
            .filter_map(|r| Some((r.r_offset, name_of(r.r_sym)?)))
            .collect();
        let dyn_relocs = elf
            .dynrelas
            .iter()
            .chain(elf.dynrels.iter())
            .take(MAX_SYMBOLS)
            .filter(|r| r.r_sym != 0)
            .filter_map(|r| Some((r.r_offset, name_of(r.r_sym)?)))
            .collect();
        Some(Image {
            data,
            arch,
            little: elf.little_endian,
            entry: elf.entry,
            segments,
            has_symtab: !elf.syms.is_empty(),
            symbols,
            dynsyms,
            mapping,
            sections,
            exec_sections,
            plt_relocs,
            dyn_relocs,
        })
    }

    /// File offset of a virtual address inside a loaded segment.
    pub fn offset_of(&self, addr: u64) -> Option<usize> {
        self.segments.iter().find_map(|s| {
            let rel = addr.checked_sub(s.vaddr)?;
            (rel < s.filesz).then(|| (s.offset + rel) as usize)
        })
    }

    /// Virtual address of a file offset inside a loaded segment.
    pub fn addr_of(&self, offset: u64) -> Option<u64> {
        self.segments.iter().find_map(|s| {
            let rel = offset.checked_sub(s.offset)?;
            (rel < s.filesz).then(|| s.vaddr + rel)
        })
    }

    /// `len` bytes at a virtual address, clipped to the segment.
    pub fn bytes_at(&self, addr: u64, len: u64) -> Option<&'a [u8]> {
        self.segments.iter().find_map(|s| {
            let rel = addr.checked_sub(s.vaddr)?;
            if rel >= s.filesz {
                return None;
            }
            let n = len.min(s.filesz - rel);
            let start = usize::try_from(s.offset + rel).ok()?;
            self.data.get(start..start + usize::try_from(n).ok()?)
        })
    }

    pub fn read_u32(&self, addr: u64) -> Option<u32> {
        let b: [u8; 4] = self.bytes_at(addr, 4)?.try_into().ok()?;
        Some(if self.little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }

    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        let b: [u8; 8] = self.bytes_at(addr, 8)?.try_into().ok()?;
        Some(if self.little {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }

    /// Executable ranges as (virtual address, bytes): executable sections when the file
    /// has section headers, else executable segments (which may include read-only data).
    pub fn exec_ranges(&self) -> Vec<(u64, &'a [u8])> {
        if !self.exec_sections.is_empty() {
            return self
                .exec_sections
                .iter()
                .filter_map(|&(addr, off, size)| {
                    let start = usize::try_from(off).ok()?;
                    let end = start.checked_add(usize::try_from(size).ok()?)?;
                    Some((addr, self.data.get(start..end)?))
                })
                .collect();
        }
        self.segments
            .iter()
            .filter(|s| s.exec)
            .filter_map(|s| {
                let start = usize::try_from(s.offset).ok()?;
                let end = start.checked_add(usize::try_from(s.filesz).ok()?)?;
                Some((s.vaddr, self.data.get(start..end)?))
            })
            .collect()
    }

    /// ARM mapping state at `addr` from mapping symbols, if there are any.
    pub fn mapping_at(&self, addr: u64) -> Option<Mapping> {
        let i = self.mapping.partition_point(|m| m.0 <= addr);
        i.checked_sub(1).map(|i| self.mapping[i].1)
    }

    /// First defined symbol (`.symtab`, then dynamic) with this name.
    pub fn symbol(&self, name: &str) -> Option<&Symbol> {
        self.symbols
            .iter()
            .chain(self.dynsyms.iter())
            .find(|s| s.name == name)
    }

    pub fn section(&self, name: &str) -> Option<(u64, u64, u64)> {
        self.sections
            .iter()
            .find(|s| s.0 == name)
            .map(|s| (s.1, s.2, s.3))
    }
}
