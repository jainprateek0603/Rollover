//! ELF facts: header and ABI fields, `PT_INTERP`, dynamic section, imports and exports,
//! symbol versions, `.comment`, module `vermagic`, Go build information, Rust markers and
//! strings of interest.
//!
//! `goblin` parses the ELF, program and section headers; the dynamic segment, symbol
//! versions and everything else are read by this crate from `PT_DYNAMIC` and `PT_LOAD`
//! (see [`dynamic`]), so stripped and `sstrip`ped files give the same facts. The parser
//! extracts and never judges (docs/ARCHITECTURE.md section 3).
//!
//! Input is hostile: every offset and count is checked against the file size, and
//! problems that do not prevent reading the rest become warnings in the facts.
#![forbid(unsafe_code)]

pub mod dwarf;
pub mod dynamic;
pub mod gobuild;
pub mod read;
pub mod strings;
pub mod synth;

use std::collections::HashSet;
use std::fmt;

use goblin::container::{Container, Ctx as GCtx};
use goblin::elf::{Elf, ProgramHeader, SectionHeader};
use rollover_model::{
    ByteStr, ElfClass, ElfFacts, ElfKind, Endian, Linkage, Runtime, SectionState,
};

pub use strings::Needles;

use read::{Ctx, Load, Mapper, cstr};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const SHT_SYMTAB: u32 = 2;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const SHF_WRITE: u64 = 1;

/// Cap on the bytes of read-only data scanned for strings per file.
pub const MAX_STRING_SCAN: usize = 64 << 20;
/// Cap on the bytes searched for Go build information per region.
const MAX_GO_SCAN: usize = 1 << 20;

/// Options for [`parse`].
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Strings of interest (see [`strings`]).
    pub needles: Needles,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElfError {
    NotElf,
    /// The ELF header itself is unusable.
    BadHeader(String),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ElfError::NotElf => f.write_str("not an ELF file"),
            ElfError::BadHeader(e) => write!(f, "bad ELF header: {e}"),
        }
    }
}

impl std::error::Error for ElfError {}

struct Section<'a> {
    name: &'a [u8],
    sh_type: u32,
    flags: u64,
    offset: usize,
    size: usize,
}

/// Extracts the facts of one ELF file.
pub fn parse(data: &[u8], opts: &Options) -> Result<ElfFacts, ElfError> {
    if !data.starts_with(b"\x7fELF") {
        return Err(ElfError::NotElf);
    }
    let header = Elf::parse_header(data).map_err(|e| ElfError::BadHeader(e.to_string()))?;
    let container = header
        .container()
        .map_err(|e| ElfError::BadHeader(e.to_string()))?;
    let le = header
        .endianness()
        .map_err(|e| ElfError::BadHeader(e.to_string()))?;
    let gctx = GCtx::new(container, le);
    let ctx = Ctx {
        is64: container == Container::Big,
        le: le.is_little(),
    };
    let mut warnings = Vec::new();

    // Program headers.
    let phdrs = if header.e_phnum == 0 {
        Vec::new()
    } else {
        match usize::try_from(header.e_phoff)
            .map_err(|e| e.to_string())
            .and_then(|off| {
                ProgramHeader::parse(data, off, header.e_phnum as usize, gctx)
                    .map_err(|e| e.to_string())
            }) {
            Ok(p) => p,
            Err(e) => {
                warnings.push(format!("program headers unreadable: {e}"));
                Vec::new()
            }
        }
    };
    let mapper = Mapper {
        loads: phdrs
            .iter()
            .filter(|p| p.p_type == PT_LOAD)
            .map(|p| Load {
                vaddr: p.p_vaddr,
                offset: p.p_offset,
                filesz: p
                    .p_filesz
                    .min((data.len() as u64).saturating_sub(p.p_offset)),
                writable: p.is_write(),
            })
            .collect(),
    };

    // Section headers (absent after sstrip).
    let shdrs = if header.e_shoff == 0 {
        Vec::new()
    } else {
        match usize::try_from(header.e_shoff)
            .map_err(|e| e.to_string())
            .and_then(|off| {
                SectionHeader::parse(data, off, header.e_shnum as usize, gctx)
                    .map_err(|e| e.to_string())
            }) {
            Ok(s) => s,
            Err(e) => {
                warnings.push(format!("section headers unreadable: {e}"));
                Vec::new()
            }
        }
    };
    let shstr = shdrs
        .get(header.e_shstrndx as usize)
        .and_then(|s| file_slice(data, s.sh_offset, s.sh_size))
        .unwrap_or(&[]);
    let sections: Vec<Section<'_>> = shdrs
        .iter()
        .filter_map(|s| {
            Some(Section {
                name: cstr(shstr, s.sh_name, 256).unwrap_or(b""),
                sh_type: s.sh_type,
                flags: s.sh_flags,
                offset: usize::try_from(s.sh_offset).ok()?,
                size: usize::try_from(s.sh_size).ok()?,
            })
        })
        .collect();
    let section_state = if sections.is_empty() {
        SectionState::Missing
    } else if sections.iter().any(|s| s.sh_type == SHT_SYMTAB) {
        SectionState::Present
    } else {
        SectionState::Stripped
    };
    let section_data = |name: &[u8]| -> Option<&[u8]> {
        let s = sections
            .iter()
            .find(|s| s.name == name && s.sh_type != SHT_NOBITS)?;
        file_slice(data, s.offset as u64, s.size as u64)
    };

    // PT_INTERP.
    let interp = phdrs.iter().find(|p| p.p_type == PT_INTERP).and_then(|p| {
        let bytes = file_slice(data, p.p_offset, p.p_filesz)?;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Some(ByteStr::from(&bytes[..end.min(4096)]))
    });

    // Dynamic segment.
    let (dynamic, dyn_present) = match phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) {
        Some(p) => match usize::try_from(p.p_offset) {
            Ok(off) if off < data.len() => {
                let size = usize::try_from(p.p_filesz)
                    .unwrap_or(usize::MAX)
                    .min(data.len() - off);
                let dynsym_hint = sections
                    .iter()
                    .find(|s| s.sh_type == SHT_DYNSYM)
                    .map(|s| s.size / if ctx.is64 { 24 } else { 16 });
                let (d, w) =
                    dynamic::read(data, ctx, header.e_machine, off, size, &mapper, dynsym_hint);
                warnings.extend(w);
                (d, true)
            }
            _ => {
                warnings.push("PT_DYNAMIC outside the file".into());
                (dynamic::Dynamic::default(), true)
            }
        },
        None => (dynamic::Dynamic::default(), false),
    };

    // Kind and linkage.
    let modinfo = section_data(b".modinfo");
    let is_pie = dynamic.flags_1 & dynamic::DF_1_PIE != 0;
    let kind = match header.e_type {
        1 if modinfo.is_some() => ElfKind::KernelModule,
        1 => ElfKind::Relocatable,
        2 => ElfKind::Executable,
        3 if interp.is_some() || is_pie => ElfKind::PieExecutable,
        3 => ElfKind::SharedLibrary,
        4 => ElfKind::Core,
        _ => ElfKind::Other,
    };
    let linkage =
        if interp.is_some() || !dynamic.needed.is_empty() || kind == ElfKind::SharedLibrary {
            Linkage::Dynamic
        } else if dyn_present && kind == ElfKind::PieExecutable {
            Linkage::StaticPie
        } else {
            Linkage::Static
        };

    // .comment and .modinfo.
    let comment: Vec<String> = section_data(b".comment")
        .map(|c| {
            c.split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .take(16)
                .map(|s| String::from_utf8_lossy(&s[..s.len().min(200)]).into_owned())
                .collect()
        })
        .unwrap_or_default();
    let modinfo_vermagic = modinfo.and_then(|m| {
        m.split(|&b| b == 0)
            .find_map(|kv| kv.strip_prefix(b"vermagic="))
            .map(|v| {
                String::from_utf8_lossy(&v[..v.len().min(200)])
                    .trim()
                    .to_owned()
            })
    });

    // Strings of interest: .rodata* sections, or the read-only PT_LOAD segments when the
    // file has no section headers (minus the dynamic string table, whose names are
    // imports and exports, not string constants).
    let mut hits = Vec::new();
    let mut seen = HashSet::new();
    let mut budget = MAX_STRING_SCAN;
    let mut scan = |off: usize, bytes: &[u8], exclude: &[(usize, usize)]| {
        let bytes = &bytes[..bytes.len().min(budget)];
        budget -= bytes.len();
        strings::scan(bytes, off, exclude, &opts.needles, &mut hits, &mut seen);
    };
    if !sections.is_empty() {
        for s in sections.iter().filter(|s| {
            s.name.starts_with(b".rodata") && s.sh_type != SHT_NOBITS && s.flags & SHF_WRITE == 0
        }) {
            if let Some(bytes) = file_slice(data, s.offset as u64, s.size as u64) {
                scan(s.offset, bytes, &[]);
            }
        }
    } else {
        let exclude: Vec<(usize, usize)> = dynamic.strtab_range.into_iter().collect();
        for l in mapper.loads.iter().filter(|l| !l.writable) {
            if let (Some(bytes), Ok(off)) = (
                file_slice(data, l.offset, l.filesz),
                usize::try_from(l.offset),
            ) {
                scan(off, bytes, &exclude);
            }
        }
    }

    // Runtimes.
    let runtime = go_info(data, &sections, &mapper)
        .map(|g| Runtime::Go {
            version: g.version,
            goarch: g.goarch,
        })
        .or_else(|| rust_marker(&dynamic, &hits).then_some(Runtime::Rust));

    // DWARF interfaces (RO-LIB-002 assist); compressed debug sections are not read.
    let dwarf = if sections
        .iter()
        .any(|s| s.name == b".debug_info" && s.flags & 0x800 == 0)
    {
        dwarf::summary(ctx.le, |name| {
            sections
                .iter()
                .find(|s| s.name == name.as_bytes() && s.flags & 0x800 == 0)
                .and_then(|s| data.get(s.offset..s.offset.checked_add(s.size)?))
        })
    } else {
        None
    };

    Ok(ElfFacts {
        class: if ctx.is64 {
            ElfClass::Elf64
        } else {
            ElfClass::Elf32
        },
        endian: if ctx.le { Endian::Little } else { Endian::Big },
        machine: header.e_machine,
        flags: header.e_flags,
        elf_type: header.e_type,
        kind,
        interp,
        needed: dynamic.needed,
        soname: dynamic.soname,
        rpath: dynamic.rpath,
        runpath: dynamic.runpath,
        imports: dynamic.imports,
        exports: dynamic.exports,
        verdefs: dynamic.verdefs,
        linkage,
        sections: section_state,
        runtime,
        strings: hits,
        comment,
        modinfo_vermagic,
        dwarf,
        warnings,
    })
}

fn file_slice(data: &[u8], off: u64, size: u64) -> Option<&[u8]> {
    let off = usize::try_from(off).ok()?;
    let end = off.checked_add(usize::try_from(size).ok()?)?;
    data.get(off..end.min(data.len()))
        .filter(|_| off <= data.len())
}

fn go_info(data: &[u8], sections: &[Section<'_>], mapper: &Mapper) -> Option<gobuild::GoInfo> {
    if let Some(s) = sections.iter().find(|s| s.name == b".go.buildinfo") {
        let bytes = file_slice(data, s.offset as u64, s.size.min(MAX_GO_SCAN) as u64)?;
        return gobuild::find(data, s.offset, bytes, mapper);
    }
    // Without sections: the Go linker puts the build information at the start of the
    // writable data segment. Look for the magic before scanning further.
    if !sections.is_empty() {
        return None;
    }
    mapper.loads.iter().filter(|l| l.writable).find_map(|l| {
        let bytes = file_slice(data, l.offset, l.filesz.min(MAX_GO_SCAN as u64))?;
        gobuild::find(data, usize::try_from(l.offset).ok()?, bytes, mapper)
    })
}

/// Rust standard-library markers: panic locations under `/rustc/<hash>/` in read-only
/// data, or legacy-mangled Rust symbols (`_ZN...17h<16 hex digits>E`) in the dynamic
/// symbol table.
fn rust_marker(dynamic: &dynamic::Dynamic, hits: &[rollover_model::StringHit]) -> bool {
    if hits.iter().any(|h| h.text.starts_with("/rustc/")) {
        return true;
    }
    let mangled = |n: &[u8]| {
        n.starts_with(b"_ZN")
            && n.len() > 21
            && n.ends_with(b"E")
            && n[n.len() - 20..n.len() - 17] == *b"17h"
            && n[n.len() - 17..n.len() - 1]
                .iter()
                .all(u8::is_ascii_hexdigit)
    };
    dynamic
        .exports
        .iter()
        .map(|e| &e.name)
        .chain(dynamic.imports.iter().map(|i| &i.name))
        .any(|n| mangled(&n.0))
}

#[cfg(test)]
mod tests;
