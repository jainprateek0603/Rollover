//! Builder for small synthetic ELF files with a dynamic segment.
//!
//! Used by unit tests, by the analysis tests and by the synthetic tree for performance
//! measurements. The files are not runnable: they carry exactly the structures Rollover
//! reads (ELF header, `PT_LOAD`, `PT_INTERP`, `PT_DYNAMIC`, dynamic symbols, hash table,
//! symbol versions, optional section headers with `.rodata`).

use std::collections::BTreeMap;

/// An undefined symbol with an optional (version, file) requirement.
pub type SynthImport = (Vec<u8>, Option<(Vec<u8>, Vec<u8>)>);

/// Description of a synthetic ELF file.
#[derive(Clone, Debug)]
pub struct SynthElf {
    pub is64: bool,
    pub le: bool,
    pub machine: u16,
    pub flags: u32,
    /// `e_type`: 2 = `ET_EXEC`, 3 = `ET_DYN`.
    pub e_type: u16,
    pub interp: Option<Vec<u8>>,
    pub needed: Vec<Vec<u8>>,
    pub soname: Option<Vec<u8>>,
    /// `DT_RPATH` and `DT_RUNPATH` strings (colon-separated lists), if any.
    pub rpath: Option<Vec<u8>>,
    pub runpath: Option<Vec<u8>>,
    /// Undefined symbols with an optional (version, file) requirement.
    pub imports: Vec<SynthImport>,
    /// Defined symbols with an optional version definition.
    pub exports: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pub flags_1: u64,
    /// Contents of `.rodata` (or of the read-only segment without sections).
    pub rodata: Vec<u8>,
    /// Use `DT_GNU_HASH` instead of `DT_HASH`.
    pub gnu_hash: bool,
    /// Emit section headers (`.rodata`, `.shstrtab`, and `.symtab` when `symtab`).
    pub sections: bool,
    pub symtab: bool,
    /// Omit `PT_DYNAMIC` (a static executable).
    pub no_dynamic: bool,
    /// Contents of a `.modinfo` section (kernel modules); needs `sections`.
    pub modinfo: Option<Vec<u8>>,
    /// Bytes appended at the end (to make otherwise equal files differ).
    pub trailer: Vec<u8>,
}

impl Default for SynthElf {
    fn default() -> Self {
        Self {
            is64: false,
            le: true,
            machine: 40, // EM_ARM
            flags: 0x0500_0400,
            e_type: 3,
            interp: Some(b"/lib/ld-linux-armhf.so.3".to_vec()),
            needed: vec![b"libc.so.6".to_vec()],
            soname: None,
            rpath: None,
            runpath: None,
            imports: Vec::new(),
            exports: Vec::new(),
            flags_1: 0x0800_0000,
            rodata: Vec::new(),
            gnu_hash: false,
            sections: true,
            symtab: false,
            no_dynamic: false,
            modinfo: None,
            trailer: Vec::new(),
        }
    }
}

const BASE: u64 = 0x10000;

struct W {
    is64: bool,
    le: bool,
    buf: Vec<u8>,
}

impl W {
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    }
    fn word(&mut self, v: u64) {
        if self.is64 {
            self.u64(v)
        } else {
            self.u32(v as u32)
        }
    }
    fn align(&mut self, a: usize) {
        while self.buf.len() % a != 0 {
            self.buf.push(0);
        }
    }
}

struct StrTab(Vec<u8>);

impl StrTab {
    fn add(&mut self, s: &[u8]) -> u32 {
        let off = self.0.len() as u32;
        self.0.extend_from_slice(s);
        self.0.push(0);
        off
    }
}

impl SynthElf {
    /// Serialises the description into ELF bytes.
    pub fn build(&self) -> Vec<u8> {
        let mut w = W {
            is64: self.is64,
            le: self.le,
            buf: Vec::new(),
        };
        let ehsize = if self.is64 { 64 } else { 52 };
        let phentsize = if self.is64 { 56 } else { 32 };
        let nph = 1 + usize::from(self.interp.is_some()) + usize::from(!self.no_dynamic);

        // Header placeholder, fixed up at the end.
        w.buf.resize(ehsize + nph * phentsize, 0);

        let interp_off = w.buf.len();
        if let Some(i) = &self.interp {
            w.buf.extend_from_slice(i);
            w.u8(0);
        }

        // Dynamic string table.
        let mut strtab = StrTab(vec![0]);
        let needed: Vec<u32> = self.needed.iter().map(|n| strtab.add(n)).collect();
        let soname = self.soname.as_ref().map(|s| strtab.add(s));
        let rpath = self.rpath.as_ref().map(|s| strtab.add(s));
        let runpath = self.runpath.as_ref().map(|s| strtab.add(s));
        // Version indices: 1 = base/global, then definitions, then requirements.
        let mut def_idx: BTreeMap<Vec<u8>, u16> = BTreeMap::new();
        for (_, v) in &self.exports {
            if let Some(v) = v {
                let n = def_idx.len() as u16 + 2;
                def_idx.entry(v.clone()).or_insert(n);
            }
        }
        let mut need_idx: BTreeMap<(Vec<u8>, Vec<u8>), u16> = BTreeMap::new();
        for (_, r) in &self.imports {
            if let Some((v, f)) = r {
                let n = (def_idx.len() + need_idx.len()) as u16 + 2;
                need_idx.entry((f.clone(), v.clone())).or_insert(n);
            }
        }
        struct Sym {
            name: u32,
            defined: bool,
            ver: u16,
        }
        let mut syms = Vec::new();
        for (n, r) in &self.imports {
            let ver = r
                .as_ref()
                .map_or(1, |(v, f)| need_idx[&(f.clone(), v.clone())]);
            syms.push(Sym {
                name: strtab.add(n),
                defined: false,
                ver,
            });
        }
        for (n, v) in &self.exports {
            let ver = v.as_ref().map_or(1, |v| def_idx[v]);
            syms.push(Sym {
                name: strtab.add(n),
                defined: true,
                ver,
            });
        }
        let base_name = strtab.add(self.soname.as_deref().unwrap_or(b"synthetic"));
        let def_names: BTreeMap<u16, u32> =
            def_idx.iter().map(|(v, &i)| (i, strtab.add(v))).collect();
        let mut files: BTreeMap<Vec<u8>, Vec<u16>> = BTreeMap::new();
        for ((f, _), &i) in &need_idx {
            files.entry(f.clone()).or_default().push(i);
        }
        let file_names: BTreeMap<Vec<u8>, u32> =
            files.keys().map(|f| (f.clone(), strtab.add(f))).collect();
        let need_names: BTreeMap<u16, u32> = need_idx
            .iter()
            .map(|((_, v), &i)| (i, strtab.add(v)))
            .collect();

        let strtab_off = w.buf.len();
        w.buf.extend_from_slice(&strtab.0);
        w.align(8);

        // Dynamic symbol table (index 0 is the null symbol).
        let symtab_off = w.buf.len();
        let nsyms = syms.len() + 1;
        let sym = |w: &mut W, name: u32, defined: bool| {
            let shndx: u16 = if defined { 1 } else { 0 };
            let info: u8 = if name == 0 { 0 } else { (1 << 4) | 2 }; // GLOBAL FUNC
            if w.is64 {
                w.u32(name);
                w.u8(info);
                w.u8(0);
                w.u16(shndx);
                w.u64(if defined { BASE } else { 0 });
                w.u64(0);
            } else {
                w.u32(name);
                w.u32(if defined { BASE as u32 } else { 0 });
                w.u32(0);
                w.u8(info);
                w.u8(0);
                w.u16(shndx);
            }
        };
        sym(&mut w, 0, false);
        for s in &syms {
            sym(&mut w, s.name, s.defined);
        }
        w.align(8);

        // Hash table.
        let hash_off = w.buf.len();
        if self.gnu_hash {
            // Like GNU ld: undefined symbols first, only defined symbols are hashed.
            let symoffset = 1 + self.imports.len();
            w.u32(1); // nbuckets
            w.u32(symoffset as u32);
            w.u32(1); // bloom_size
            w.u32(0); // bloom_shift
            w.word(u64::MAX); // bloom
            w.u32(if self.exports.is_empty() {
                0
            } else {
                symoffset as u32
            }); // bucket[0]
            for i in symoffset..nsyms {
                w.u32(if i + 1 == nsyms { 1 } else { 0 }); // chain; bit 0 ends it
            }
        } else {
            w.u32(1); // nbucket
            w.u32(nsyms as u32); // nchain
            w.u32(0);
            for _ in 0..nsyms {
                w.u32(0);
            }
        }
        w.align(8);

        // Version symbol table.
        let versym_off = w.buf.len();
        w.u16(0);
        for s in &syms {
            w.u16(s.ver);
        }
        w.align(8);

        // Version definitions: base entry plus one per version.
        let verdef_off = w.buf.len();
        let ndefs = def_names.len() + 1;
        let defs: Vec<(u16, u16, u32)> = std::iter::once((1u16, 1u16, base_name))
            .chain(def_names.iter().map(|(&i, &n)| (0u16, i, n)))
            .collect();
        for (k, (flags, ndx, name)) in defs.iter().enumerate() {
            w.u16(1); // vd_version
            w.u16(*flags);
            w.u16(*ndx);
            w.u16(1); // vd_cnt
            w.u32(0); // vd_hash
            w.u32(20); // vd_aux
            w.u32(if k + 1 == ndefs { 0 } else { 28 }); // vd_next
            w.u32(*name); // vda_name
            w.u32(0); // vda_next
        }
        w.align(8);

        // Version requirements.
        let verneed_off = w.buf.len();
        let nfiles = files.len();
        for (k, (f, vers)) in files.iter().enumerate() {
            let cnt = vers.len();
            w.u16(1); // vn_version
            w.u16(cnt as u16);
            w.u32(file_names[f]);
            w.u32(16); // vn_aux
            w.u32(if k + 1 == nfiles {
                0
            } else {
                (16 + 16 * cnt) as u32
            });
            for (j, idx) in vers.iter().enumerate() {
                w.u32(0); // vna_hash
                w.u16(0); // vna_flags
                w.u16(*idx); // vna_other
                w.u32(need_names[idx]);
                w.u32(if j + 1 == cnt { 0 } else { 16 });
            }
        }
        w.align(8);

        // Dynamic table.
        let dyn_off = w.buf.len();
        let mut tags: Vec<(u64, u64)> = needed.iter().map(|&n| (1, u64::from(n))).collect();
        if let Some(s) = soname {
            tags.push((14, u64::from(s)));
        }
        if let Some(s) = rpath {
            tags.push((15, u64::from(s)));
        }
        if let Some(s) = runpath {
            tags.push((29, u64::from(s)));
        }
        tags.push((
            if self.gnu_hash { 0x6fff_fef5 } else { 4 },
            BASE + hash_off as u64,
        ));
        tags.push((5, BASE + strtab_off as u64));
        tags.push((6, BASE + symtab_off as u64));
        tags.push((10, strtab.0.len() as u64));
        tags.push((11, if self.is64 { 24 } else { 16 }));
        tags.push((0x6fff_fff0, BASE + versym_off as u64));
        tags.push((0x6fff_fffc, BASE + verdef_off as u64));
        tags.push((0x6fff_fffd, ndefs as u64));
        if nfiles > 0 {
            tags.push((0x6fff_fffe, BASE + verneed_off as u64));
            tags.push((0x6fff_ffff, nfiles as u64));
        }
        if self.flags_1 != 0 {
            tags.push((0x6fff_fffb, self.flags_1));
        }
        tags.push((0, 0));
        for (t, v) in &tags {
            w.word(*t);
            w.word(*v);
        }
        let dyn_size = w.buf.len() - dyn_off;

        let rodata_off = w.buf.len();
        w.buf.extend_from_slice(&self.rodata);
        w.u8(0);
        let load_end = w.buf.len();

        // Section headers: null, .rodata, .shstrtab, optionally .symtab.
        let (mut shoff, mut shnum, mut shstrndx) = (0usize, 0u16, 0u16);
        if self.sections {
            let mut shstr = StrTab(vec![0]);
            let n_rodata = shstr.add(b".rodata");
            let n_shstr = shstr.add(b".shstrtab");
            let n_symtab = shstr.add(b".symtab");
            let n_modinfo = shstr.add(b".modinfo");
            let modinfo_off = w.buf.len();
            if let Some(m) = &self.modinfo {
                w.buf.extend_from_slice(m);
            }
            let shstr_off = w.buf.len();
            w.buf.extend_from_slice(&shstr.0);
            w.align(8);
            shoff = w.buf.len();
            let sh = |w: &mut W, name: u32, typ: u32, off: usize, size: usize| {
                w.u32(name);
                w.u32(typ);
                w.word(if typ == 1 { 2 } else { 0 }); // SHF_ALLOC for .rodata
                w.word(if typ == 1 { BASE + off as u64 } else { 0 });
                w.word(off as u64);
                w.word(size as u64);
                w.u32(0);
                w.u32(0);
                w.word(1);
                w.word(0);
            };
            sh(&mut w, 0, 0, 0, 0);
            sh(&mut w, n_rodata, 1, rodata_off, self.rodata.len() + 1);
            sh(&mut w, n_shstr, 3, shstr_off, shstr.0.len());
            shnum = 3;
            shstrndx = 2;
            if self.symtab {
                sh(&mut w, n_symtab, 2, 0, 0);
                shnum += 1;
            }
            if let Some(m) = &self.modinfo {
                sh(&mut w, n_modinfo, 1, modinfo_off, m.len());
                shnum += 1;
            }
        }
        w.buf.extend_from_slice(&self.trailer);

        // ELF header.
        let mut h = W {
            is64: self.is64,
            le: self.le,
            buf: Vec::new(),
        };
        h.buf.extend_from_slice(b"\x7fELF");
        h.u8(if self.is64 { 2 } else { 1 });
        h.u8(if self.le { 1 } else { 2 });
        h.u8(1);
        h.buf.resize(16, 0);
        h.u16(self.e_type);
        h.u16(self.machine);
        h.u32(1);
        h.word(BASE); // e_entry
        h.word(ehsize as u64); // e_phoff
        h.word(shoff as u64);
        h.u32(self.flags);
        h.u16(ehsize as u16);
        h.u16(phentsize as u16);
        h.u16(nph as u16);
        h.u16(if self.is64 { 64 } else { 40 });
        h.u16(shnum);
        h.u16(shstrndx);
        // Program headers.
        let ph = |h: &mut W, typ: u32, off: usize, size: usize| {
            if h.is64 {
                h.u32(typ);
                h.u32(4); // PF_R
                h.u64(off as u64);
                h.u64(BASE + off as u64);
                h.u64(BASE + off as u64);
                h.u64(size as u64);
                h.u64(size as u64);
                h.u64(if typ == 1 { 0x1000 } else { 8 });
            } else {
                h.u32(typ);
                h.u32(off as u32);
                h.u32((BASE + off as u64) as u32);
                h.u32((BASE + off as u64) as u32);
                h.u32(size as u32);
                h.u32(size as u32);
                h.u32(4);
                h.u32(if typ == 1 { 0x1000 } else { 8 });
            }
        };
        ph(&mut h, 1, 0, load_end);
        if let Some(i) = &self.interp {
            ph(&mut h, 3, interp_off, i.len() + 1);
        }
        if !self.no_dynamic {
            ph(&mut h, 2, dyn_off, dyn_size);
        }
        w.buf[..h.buf.len()].copy_from_slice(&h.buf);
        w.buf
    }
}
