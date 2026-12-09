//! Reader for the dynamic segment: `DT_NEEDED`, `DT_SONAME`, run paths, the dynamic symbol
//! table and symbol versions (`DT_VERSYM`, `DT_VERNEED`, `DT_VERDEF`).
//!
//! Works from `PT_DYNAMIC` and `PT_LOAD` alone, so files without section headers
//! (`sstrip`) are read like any other (docs/ARCHITECTURE.md D2). The number of dynamic
//! symbols comes from `DT_HASH` or `DT_MIPS_SYMTABNO`, else from `DT_GNU_HASH` when it
//! hashes any symbol, else from the `.dynsym` section header, else from the layout: the
//! table ends at the next dynamic table above it (`DT_GNU_HASH` alone cannot give the count
//! when it hashes no symbol, because it covers defined symbols only). Every count and
//! offset is checked against the file size before use.

use std::collections::HashMap;

use crate::read::{Ctx, Load, Mapper, cstr};
use rollover_model::{ByteStr, Export, Import};

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_SONAME: u64 = 14;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const DT_VERSYM: u64 = 0x6fff_fff0;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DT_VERDEF: u64 = 0x6fff_fffc;
const DT_VERDEFNUM: u64 = 0x6fff_fffd;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_VERNEEDNUM: u64 = 0x6fff_ffff;
const DT_MIPS_SYMTABNO: u64 = 0x7000_0011;
const EM_MIPS: u16 = 8;

/// Tags whose value is an address of a table or code: DT_PLTGOT, DT_HASH, DT_STRTAB,
/// DT_SYMTAB, DT_RELA, DT_INIT, DT_FINI, DT_REL, DT_JMPREL, DT_INIT_ARRAY,
/// DT_FINI_ARRAY, DT_PREINIT_ARRAY.
const ADDR_TAGS: [u64; 12] = [3, 4, 5, 6, 7, 12, 13, 17, 23, 25, 26, 32];

/// `DF_1_PIE`: the object is a position-independent executable.
pub const DF_1_PIE: u64 = 0x0800_0000;

const MAX_DYN_ENTRIES: usize = 1 << 16;
const MAX_SYMBOLS: usize = 1 << 20;
const MAX_LIST: usize = 4096;
const MAX_NAME: usize = 4096;
const MAX_VERSIONS: usize = 1 << 14;

/// What the dynamic segment says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dynamic {
    pub needed: Vec<ByteStr>,
    pub soname: Option<ByteStr>,
    pub rpath: Vec<ByteStr>,
    pub runpath: Vec<ByteStr>,
    pub flags_1: u64,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub verdefs: Vec<ByteStr>,
    /// Number of dynamic symbols read (including index 0).
    pub symbol_count: usize,
    /// File range of the dynamic string table.
    pub strtab_range: Option<(usize, usize)>,
}

#[derive(Default)]
struct Tags {
    needed: Vec<u64>,
    strtab: Option<u64>,
    strsz: Option<u64>,
    symtab: Option<u64>,
    syment: Option<u64>,
    hash: Option<u64>,
    gnu_hash: Option<u64>,
    mips_symtabno: Option<u64>,
    soname: Option<u64>,
    /// Addresses of all tables named by the dynamic section (for the layout bound).
    addrs: Vec<u64>,
    rpath: Vec<u64>,
    runpath: Vec<u64>,
    versym: Option<u64>,
    verneed: Option<u64>,
    verneednum: Option<u64>,
    verdef: Option<u64>,
    verdefnum: Option<u64>,
    flags_1: u64,
}

/// Reads the dynamic table at file range `dyn_off..dyn_off + dyn_size`. `dynsym_hint` is
/// the symbol count from the `.dynsym` section header, when there is one.
/// Problems are reported as warnings; whatever could be read is returned.
pub fn read(
    data: &[u8],
    ctx: Ctx,
    machine: u16,
    dyn_off: usize,
    dyn_size: usize,
    mapper: &Mapper,
    dynsym_hint: Option<usize>,
) -> (Dynamic, Vec<String>) {
    let mut warn = Vec::new();
    let mut out = Dynamic::default();
    let tags = read_tags(data, ctx, machine, dyn_off, dyn_size, &mut warn);
    out.flags_1 = tags.flags_1;

    let strtab = match (tags.strtab.and_then(|a| mapper.offset(a)), tags.strtab) {
        (Some(off), Some(addr)) => {
            let avail = mapper.available(addr).unwrap_or(0);
            let size = tags.strsz.unwrap_or(avail).min(avail);
            let end = off
                .saturating_add(usize::try_from(size).unwrap_or(usize::MAX))
                .min(data.len());
            out.strtab_range = Some((off.min(end), end));
            &data[off.min(end)..end]
        }
        (None, Some(_)) => {
            warn.push("DT_STRTAB does not map into the file".into());
            &[][..]
        }
        _ => &[][..],
    };
    let name = |off: u64| -> Option<ByteStr> {
        let s = cstr(strtab, usize::try_from(off).ok()?, MAX_NAME)?;
        Some(ByteStr::from(s))
    };
    let list = |offs: &[u64], warn: &mut Vec<String>, what: &str| -> Vec<ByteStr> {
        let mut v = Vec::new();
        for &o in offs.iter().take(MAX_LIST) {
            match name(o) {
                Some(n) => v.push(n),
                None => warn.push(format!("{what} name outside the string table")),
            }
        }
        v
    };
    out.needed = list(&tags.needed, &mut warn, "DT_NEEDED");
    out.soname = tags.soname.and_then(name);
    // DT_RPATH / DT_RUNPATH hold colon-separated lists.
    let split = |v: Vec<ByteStr>| -> Vec<ByteStr> {
        v.iter()
            .flat_map(|s| {
                s.0.split(|&b| b == b':')
                    .map(ByteStr::from)
                    .collect::<Vec<_>>()
            })
            .filter(|s| !s.0.is_empty())
            .take(MAX_LIST)
            .collect()
    };
    out.rpath = split(list(&tags.rpath, &mut warn, "DT_RPATH"));
    out.runpath = split(list(&tags.runpath, &mut warn, "DT_RUNPATH"));

    let needs = read_verneed(data, ctx, mapper, &tags, strtab, &mut warn);
    let (defs, verdefs) = read_verdef(data, ctx, mapper, &tags, strtab, &mut warn);
    out.verdefs = verdefs;

    let Some(symtab_addr) = tags.symtab else {
        return (out, warn);
    };
    let Some(symtab) = mapper.offset(symtab_addr) else {
        warn.push("DT_SYMTAB does not map into the file".into());
        return (out, warn);
    };
    let entsize = tags
        .syment
        .map_or(if ctx.is64 { 24 } else { 16 }, |e| e as usize);
    if entsize < if ctx.is64 { 24 } else { 16 } || entsize > 64 {
        warn.push(format!("unusual DT_SYMENT {entsize}"));
        return (out, warn);
    }
    let (count, estimated) = match symbol_count(data, ctx, machine, mapper, &tags)
        .map(|n| (n, false))
        .or(dynsym_hint.map(|n| (n, false)))
        .or_else(|| {
            layout_bound(&tags, symtab_addr, mapper).map(|b| ((b / entsize as u64) as usize, true))
        }) {
        Some(n) => n,
        None => {
            warn.push("dynamic symbol count unknown".into());
            return (out, warn);
        }
    };
    let fit = (data.len().saturating_sub(symtab)) / entsize;
    if count > fit {
        warn.push(format!(
            "dynamic symbol table truncated: {count} symbols, {fit} in file"
        ));
    }
    let count = count.min(fit).min(MAX_SYMBOLS);
    out.symbol_count = count;
    let versym = tags.versym.and_then(|a| mapper.offset(a));

    for i in 1..count {
        let off = symtab + i * entsize;
        let Some(sym) = read_sym(data, ctx, off) else {
            break;
        };
        if estimated && sym.name as usize >= strtab.len() {
            break; // ran past the end of an estimated table
        }
        let Some(sym_name) = name(u64::from(sym.name)) else {
            continue;
        };
        if sym_name.0.is_empty() {
            continue;
        }
        let bind = sym.info >> 4;
        let typ = sym.info & 0xf;
        if typ == 3 || typ == 4 {
            continue; // STT_SECTION, STT_FILE
        }
        let ver = versym.and_then(|v| ctx.u16(data, v.checked_add(i * 2)?));
        if sym.shndx == 0 {
            let (version, version_file) = match ver.map(|v| v & 0x7fff) {
                Some(idx) if idx >= 2 => match needs.get(&idx) {
                    Some((n, f)) => (Some(n.clone()), Some(f.clone())),
                    None => (None, None),
                },
                _ => (None, None),
            };
            out.imports.push(Import {
                name: sym_name,
                version,
                version_file,
                weak: bind == 2,
            });
        } else if matches!(bind, 1 | 2 | 10) {
            let version = match ver.map(|v| v & 0x7fff) {
                Some(idx) if idx >= 2 => defs.get(&idx).cloned(),
                _ => None,
            };
            let hidden = ver.is_some_and(|v| v & 0x8000 != 0);
            out.exports.push(Export {
                name: sym_name,
                version,
                hidden,
            });
        }
    }
    (out, warn)
}

fn read_tags(
    data: &[u8],
    ctx: Ctx,
    machine: u16,
    dyn_off: usize,
    dyn_size: usize,
    warn: &mut Vec<String>,
) -> Tags {
    let mut t = Tags::default();
    let w = ctx.word_size();
    let n = (dyn_size / (2 * w)).min(MAX_DYN_ENTRIES);
    let mut terminated = false;
    for i in 0..n {
        let off = dyn_off + i * 2 * w;
        let (Some(tag), Some(val)) = (ctx.word(data, off), ctx.word(data, off + w)) else {
            warn.push("dynamic table runs past the end of the file".into());
            return t;
        };
        if ADDR_TAGS.contains(&tag)
            || matches!(tag, DT_GNU_HASH | DT_VERSYM | DT_VERDEF | DT_VERNEED)
        {
            t.addrs.push(val);
        }
        match tag {
            DT_NULL => {
                terminated = true;
                break;
            }
            DT_NEEDED => t.needed.push(val),
            DT_HASH => t.hash = Some(val),
            DT_STRTAB => t.strtab = Some(val),
            DT_SYMTAB => t.symtab = Some(val),
            DT_STRSZ => t.strsz = Some(val),
            DT_SYMENT => t.syment = Some(val),
            DT_SONAME => t.soname = Some(val),
            DT_RPATH => t.rpath.push(val),
            DT_RUNPATH => t.runpath.push(val),
            DT_GNU_HASH => t.gnu_hash = Some(val),
            DT_VERSYM => t.versym = Some(val),
            DT_FLAGS_1 => t.flags_1 = val,
            DT_VERDEF => t.verdef = Some(val),
            DT_VERDEFNUM => t.verdefnum = Some(val),
            DT_VERNEED => t.verneed = Some(val),
            DT_VERNEEDNUM => t.verneednum = Some(val),
            DT_MIPS_SYMTABNO if machine == EM_MIPS => t.mips_symtabno = Some(val),
            _ => {}
        }
    }
    if !terminated && n > 0 {
        warn.push("dynamic table has no DT_NULL terminator".into());
    }
    t
}

struct Sym {
    name: u32,
    info: u8,
    shndx: u16,
}

fn read_sym(data: &[u8], ctx: Ctx, off: usize) -> Option<Sym> {
    if ctx.is64 {
        // Elf64_Sym: st_name u32, st_info u8, st_other u8, st_shndx u16, value, size
        Some(Sym {
            name: ctx.u32(data, off)?,
            info: *data.get(off + 4)?,
            shndx: ctx.u16(data, off + 6)?,
        })
    } else {
        // Elf32_Sym: st_name u32, value u32, size u32, st_info u8, st_other u8, st_shndx u16
        Some(Sym {
            name: ctx.u32(data, off)?,
            info: *data.get(off + 12)?,
            shndx: ctx.u16(data, off + 14)?,
        })
    }
}

/// Number of entries in the dynamic symbol table, from the hash tables.
fn symbol_count(data: &[u8], ctx: Ctx, machine: u16, mapper: &Mapper, t: &Tags) -> Option<usize> {
    if let Some(n) = t.mips_symtabno.filter(|_| machine == EM_MIPS) {
        return usize::try_from(n).ok();
    }
    if let Some(off) = t.hash.and_then(|a| mapper.offset(a)) {
        // DT_HASH: nbucket, nchain; nchain equals the number of symbols. The entries are
        // 32-bit on every ABI Rollover targets (s390x and Alpha use 64-bit entries).
        return ctx.u32(data, off + 4).map(|n| n as usize);
    }
    let off = t.gnu_hash.and_then(|a| mapper.offset(a))?;
    let nbuckets = ctx.u32(data, off)? as usize;
    let symoffset = ctx.u32(data, off + 4)? as usize;
    let bloom_size = ctx.u32(data, off + 8)? as usize;
    let buckets = off
        .checked_add(16)?
        .checked_add(bloom_size.checked_mul(ctx.word_size())?)?;
    if nbuckets > data.len() / 4 {
        return None;
    }
    let mut max = 0usize;
    for i in 0..nbuckets {
        max = max.max(ctx.u32(data, buckets + i * 4)? as usize);
    }
    if max < symoffset {
        // No symbol is hashed: only the symbols below symoffset exist, and the table
        // does not say how many there are.
        return None;
    }
    let chains = buckets.checked_add(nbuckets * 4)?;
    for idx in (max..).take(MAX_SYMBOLS) {
        let h = ctx.u32(data, chains.checked_add((idx - symoffset).checked_mul(4)?)?)?;
        if h & 1 == 1 {
            return Some(idx + 1);
        }
    }
    None
}

/// Bytes from `symtab` to the nearest table above it (or the end of its segment).
fn layout_bound(t: &Tags, symtab: u64, mapper: &Mapper) -> Option<u64> {
    let seg_end = mapper.available(symtab)?;
    let next = t
        .addrs
        .iter()
        .filter(|&&a| a > symtab)
        .map(|&a| a - symtab)
        .min();
    Some(next.map_or(seg_end, |n| n.min(seg_end)))
}

type NeedMap = HashMap<u16, (ByteStr, ByteStr)>;

fn read_verneed(
    data: &[u8],
    ctx: Ctx,
    mapper: &Mapper,
    t: &Tags,
    strtab: &[u8],
    warn: &mut Vec<String>,
) -> NeedMap {
    let mut map = NeedMap::new();
    let Some(mut off) = t.verneed.and_then(|a| mapper.offset(a)) else {
        return map;
    };
    let count = t
        .verneednum
        .map_or(MAX_LIST, |n| (n as usize).min(MAX_LIST));
    let mut total = 0usize;
    for _ in 0..count {
        // Elf_Verneed: vn_version u16, vn_cnt u16, vn_file u32, vn_aux u32, vn_next u32
        let (Some(cnt), Some(file), Some(aux), Some(next)) = (
            ctx.u16(data, off + 2),
            ctx.u32(data, off + 4),
            ctx.u32(data, off + 8),
            ctx.u32(data, off + 12),
        ) else {
            warn.push("DT_VERNEED entry outside the file".into());
            break;
        };
        let file = cstr(strtab, file as usize, MAX_NAME)
            .map(ByteStr::from)
            .unwrap_or_default();
        let mut a = off.saturating_add(aux as usize);
        for _ in 0..cnt {
            total += 1;
            if total > MAX_VERSIONS {
                warn.push("too many version requirements".into());
                return map;
            }
            // Elf_Vernaux: vna_hash u32, vna_flags u16, vna_other u16, vna_name u32, vna_next u32
            let (Some(other), Some(name), Some(anext)) = (
                ctx.u16(data, a + 6),
                ctx.u32(data, a + 8),
                ctx.u32(data, a + 12),
            ) else {
                warn.push("DT_VERNEED auxiliary entry outside the file".into());
                break;
            };
            if let Some(n) = cstr(strtab, name as usize, MAX_NAME) {
                map.insert(other & 0x7fff, (ByteStr::from(n), file.clone()));
            }
            if anext == 0 {
                break;
            }
            a = a.saturating_add(anext as usize);
        }
        if next == 0 {
            break;
        }
        off = off.saturating_add(next as usize);
    }
    map
}

fn read_verdef(
    data: &[u8],
    ctx: Ctx,
    mapper: &Mapper,
    t: &Tags,
    strtab: &[u8],
    warn: &mut Vec<String>,
) -> (HashMap<u16, ByteStr>, Vec<ByteStr>) {
    let mut map = HashMap::new();
    let mut names = Vec::new();
    let Some(mut off) = t.verdef.and_then(|a| mapper.offset(a)) else {
        return (map, names);
    };
    let count = t.verdefnum.map_or(MAX_LIST, |n| (n as usize).min(MAX_LIST));
    for _ in 0..count {
        // Elf_Verdef: vd_version u16, vd_flags u16, vd_ndx u16, vd_cnt u16, vd_hash u32,
        //             vd_aux u32, vd_next u32
        let (Some(flags), Some(ndx), Some(aux), Some(next)) = (
            ctx.u16(data, off + 2),
            ctx.u16(data, off + 4),
            ctx.u32(data, off + 12),
            ctx.u32(data, off + 16),
        ) else {
            warn.push("DT_VERDEF entry outside the file".into());
            break;
        };
        // First Elf_Verdaux: vda_name u32, vda_next u32
        let name = ctx
            .u32(data, off.saturating_add(aux as usize))
            .and_then(|n| cstr(strtab, n as usize, MAX_NAME))
            .map(ByteStr::from);
        if let Some(name) = name {
            map.insert(ndx & 0x7fff, name.clone());
            if flags & 1 == 0 {
                names.push(name); // VER_FLG_BASE names the file itself
            }
        }
        if next == 0 {
            break;
        }
        off = off.saturating_add(next as usize);
    }
    (map, names)
}

/// Fuzzing entry point: interprets `input` as `[class/endian byte][u32 LE table offset]`
/// followed by file contents mapped at virtual address 0, and runs [`read`] on it.
#[doc(hidden)]
pub fn fuzz_read(input: &[u8]) {
    let Some((&mode, rest)) = input.split_first() else {
        return;
    };
    let Some((off, data)) = rest.split_at_checked(4) else {
        return;
    };
    let dyn_off = u32::from_le_bytes([off[0], off[1], off[2], off[3]]) as usize;
    let ctx = Ctx {
        is64: mode & 1 == 1,
        le: mode & 2 == 2,
    };
    let machine = if mode & 4 == 4 { EM_MIPS } else { 0 };
    let mapper = Mapper {
        loads: vec![Load {
            vaddr: 0,
            offset: 0,
            filesz: data.len() as u64,
            writable: false,
        }],
    };
    let _ = read(
        data,
        ctx,
        machine,
        dyn_off,
        data.len().saturating_sub(dyn_off),
        &mapper,
        None,
    );
}
