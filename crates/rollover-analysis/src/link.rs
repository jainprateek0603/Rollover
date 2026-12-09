//! Linking model (docs/ARCHITECTURE.md 8.5): the loader's library search inside the root,
//! the load scope of each object and version-aware symbol binding.
//!
//! Every dynamically linked user-space object is loaded on its own, the way `ldd` would
//! load it: the object first, then its `DT_NEEDED` libraries breadth-first, each found
//! through the search rules of the C library the object uses. All path lookups go through
//! the walk snapshot ([`TreeIndex`]), which resolves links inside the root only.
//! A shared library is therefore bound in its own scope, not in the scope of each program
//! that loads it; `dlopen()` and `LD_PRELOAD` stay invisible (RO-META-002).

use std::collections::{BTreeMap, HashMap};

use rollover_fs::{SafeRoot, TreeIndex};
use rollover_model::{ElfFacts, ElfKind, LibcFamily, LinkSource, Linkage};

use crate::glob::glob_match;
use crate::inventory::Object;

/// Longest configuration file read (`ld.so.conf`, includes, musl path files).
const MAX_CONF_SIZE: u64 = 1 << 20;
/// Most `ld.so.conf` files read, counting includes; each file is read once.
const MAX_CONF_FILES: usize = 256;
/// Most objects in one load scope.
const MAX_SCOPE: usize = 4096;

/// Configuration files of the root that steer the search.
#[derive(Clone, Debug, Default)]
pub struct SearchConfig {
    /// Directories from `/etc/ld.so.conf` and its includes, in order, without duplicates.
    pub ld_so_conf: Vec<Vec<u8>>,
    /// Directories per musl path file: arch (`armhf` from `ld-musl-armhf.path`) to the
    /// directories listed in `/etc/ld-musl-<arch>.path`.
    pub musl_paths: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
}

/// Splits `ld.so.conf` text into directory entries and `include` patterns.
///
/// Comments start with `#`. A line `include PATTERN...` names further files; other
/// lines list directories separated by white space, `:` or `,` (as ldconfig accepts).
/// `hwcap` lines are ignored. Exposed for fuzzing.
pub fn parse_ld_so_conf(text: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut dirs = Vec::new();
    let mut includes = Vec::new();
    for line in text.split(|&b| b == b'\n') {
        let line = match line.iter().position(|&b| b == b'#') {
            Some(i) => &line[..i],
            None => line,
        };
        let mut words = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|w| !w.is_empty());
        match words.next() {
            None => {}
            Some(b"include") => includes.extend(words.map(<[u8]>::to_vec)),
            Some(b"hwcap") => {}
            Some(first) => {
                for w in std::iter::once(first).chain(words) {
                    dirs.extend(
                        w.split(|&b| b == b':' || b == b',')
                            .filter(|d| !d.is_empty())
                            .map(<[u8]>::to_vec),
                    );
                }
            }
        }
    }
    (dirs, includes)
}

/// Splits a musl path file: entries separated by newlines or colons. Exposed for fuzzing.
pub fn parse_musl_path(text: &[u8]) -> Vec<Vec<u8>> {
    text.split(|&b| b == b'\n' || b == b':')
        .map(|d| d.trim_ascii())
        .filter(|d| !d.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

impl SearchConfig {
    /// Reads `/etc/ld.so.conf` (with includes) and `/etc/ld-musl-*.path` from the root.
    pub fn read(root: &SafeRoot, tree: &TreeIndex) -> Self {
        let mut cfg = SearchConfig::default();
        let read = |path: &[u8]| -> Option<Vec<u8>> {
            let rel = tree.resolve(path).ok()?;
            root.read_regular(&rel, MAX_CONF_SIZE).ok()
        };
        // ld.so.conf: depth-first through includes, in file order.
        let mut stack: Vec<Vec<u8>> = vec![b"etc/ld.so.conf".to_vec()];
        let mut visited: Vec<Vec<u8>> = Vec::new();
        while let Some(file) = stack.pop() {
            let Ok(rel) = tree.resolve(&file) else {
                continue;
            };
            if visited.contains(&rel) {
                continue;
            }
            if visited.len() >= MAX_CONF_FILES {
                break;
            }
            visited.push(rel.clone());
            let Some(text) = read(&rel) else { continue };
            let (dirs, includes) = parse_ld_so_conf(&text);
            for d in dirs {
                let d = normalise_dir(&d);
                if !cfg.ld_so_conf.contains(&d) {
                    cfg.ld_so_conf.push(d);
                }
            }
            let base = parent(&rel);
            let mut files = Vec::new();
            for inc in includes {
                // Relative include patterns are relative to the including file.
                let pat = if inc.first() == Some(&b'/') {
                    inc
                } else {
                    join(&base, &inc)
                };
                files.extend(expand_glob(tree, &pat));
            }
            for f in files.into_iter().rev() {
                stack.push(f);
            }
        }
        // musl: one path file per architecture.
        if let Ok(etc) = tree.resolve(b"etc") {
            for name in tree.children(&etc) {
                let Some(arch) = name
                    .strip_prefix(b"ld-musl-")
                    .and_then(|r| r.strip_suffix(b".path"))
                else {
                    continue;
                };
                if let Some(text) = read(&join(&etc, name)) {
                    let dirs = parse_musl_path(&text)
                        .iter()
                        .map(|d| normalise_dir(d))
                        .collect();
                    cfg.musl_paths.insert(arch.to_vec(), dirs);
                }
            }
        }
        cfg
    }
}

/// Files matching an absolute or root-relative pattern whose last component may contain
/// `*` and `?`, sorted (glibc's ldconfig sorts glob results too).
fn expand_glob(tree: &TreeIndex, pat: &[u8]) -> Vec<Vec<u8>> {
    let pat = normalise_dir(pat);
    let (dir, last) = match pat.iter().rposition(|&b| b == b'/') {
        Some(i) => (&pat[..i], &pat[i + 1..]),
        None => (&b""[..], &pat[..]),
    };
    if !last.contains(&b'*') && !last.contains(&b'?') {
        return vec![pat.clone()];
    }
    let Ok(rdir) = tree.resolve(dir) else {
        return Vec::new();
    };
    tree.children(&rdir)
        .into_iter()
        .filter(|n| glob_match(last, n, true))
        .map(|n| join(&rdir, n))
        .collect()
}

/// Strips leading and trailing slashes: directories are kept relative to the root.
fn normalise_dir(d: &[u8]) -> Vec<u8> {
    let start = d.iter().position(|&b| b != b'/').unwrap_or(d.len());
    let end = d.iter().rposition(|&b| b != b'/').map_or(start, |i| i + 1);
    d[start..end.max(start)].to_vec()
}

fn parent(p: &[u8]) -> Vec<u8> {
    match p.iter().rposition(|&b| b == b'/') {
        Some(i) => p[..i].to_vec(),
        None => Vec::new(),
    }
}

fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = dir.to_vec();
    if !out.is_empty() && !name.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

/// One object of a load scope.
#[derive(Clone, Debug)]
pub struct Loaded {
    pub object: usize,
    /// Path the loader opened (before following links), relative to the root; `$ORIGIN`
    /// of this object is its directory.
    pub load_path: Vec<u8>,
    /// Index (in the scope) of the object whose `DT_NEEDED` entry loaded this one.
    pub parent: Option<usize>,
}

/// Result of resolving one `DT_NEEDED` entry.
#[derive(Clone, Debug)]
pub struct Resolved {
    pub object: usize,
    pub source: LinkSource,
}

/// The linking result for one object.
#[derive(Clone, Debug, Default)]
pub struct Linked {
    /// Load scope in breadth-first order; element 0 is the object itself.
    pub scope: Vec<Loaded>,
    /// For each `DT_NEEDED` entry of the object, what it resolved to.
    pub needed: Vec<Option<Resolved>>,
    /// For each import of the object, the object that defines it.
    pub providers: Vec<Option<usize>>,
    /// Versions required from a named file that the resolved file does not define.
    pub missing_versions: Vec<String>,
}

/// Exports of one object by name: (version, hidden) per definition.
type ExportMap<'a> = HashMap<&'a [u8], Vec<(Option<&'a [u8]>, bool)>>;

/// Everything the linker needs about the input.
pub struct Linker<'a> {
    objects: &'a [Object],
    abi_ids: &'a [Option<String>],
    families: &'a [Option<LibcFamily>],
    tree: &'a TreeIndex,
    config: &'a SearchConfig,
    by_path: HashMap<&'a [u8], usize>,
    exports: Vec<ExportMap<'a>>,
}

/// True if `f` can take part in dynamic linking.
pub fn is_linkable(f: &ElfFacts) -> bool {
    matches!(
        f.kind,
        ElfKind::Executable | ElfKind::PieExecutable | ElfKind::SharedLibrary
    ) && f.linkage == Linkage::Dynamic
}

impl<'a> Linker<'a> {
    pub fn new(
        objects: &'a [Object],
        abi_ids: &'a [Option<String>],
        families: &'a [Option<LibcFamily>],
        tree: &'a TreeIndex,
        config: &'a SearchConfig,
    ) -> Self {
        let mut by_path = HashMap::new();
        for (i, o) in objects.iter().enumerate() {
            for p in &o.paths {
                by_path.insert(p.as_slice(), i);
            }
        }
        let exports = objects
            .iter()
            .map(|o| {
                let mut m: ExportMap<'a> = HashMap::new();
                for e in &o.facts.exports {
                    m.entry(e.name.as_bytes())
                        .or_default()
                        .push((e.version.as_ref().map(|v| v.as_bytes()), e.hidden));
                }
                m
            })
            .collect();
        Self {
            objects,
            abi_ids,
            families,
            tree,
            config,
            by_path,
            exports,
        }
    }

    /// Whether `cand` can be loaded into a process of `root`: same ELF class and machine
    /// and the same ABI. Loaders skip incompatible files and keep searching.
    fn compatible(&self, root: usize, cand: usize) -> bool {
        let (a, b) = (&self.objects[root].facts, &self.objects[cand].facts);
        a.class == b.class
            && a.machine == b.machine
            && a.endian == b.endian
            && self.abi_ids[root] == self.abi_ids[cand]
            && is_linkable(b)
    }

    /// Expands `$ORIGIN` and, except for musl (which knows only `$ORIGIN`), `$LIB` (and
    /// the `${...}` forms) in one search-path entry. Entries with `$PLATFORM` or other
    /// tokens are skipped (`None`).
    fn expand(&self, entry: &[u8], origin: &[u8], is64: bool, musl: bool) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(entry.len());
        let mut i = 0;
        while i < entry.len() {
            if entry[i] != b'$' {
                out.push(entry[i]);
                i += 1;
                continue;
            }
            let rest = &entry[i + 1..];
            let (name, used) = if let Some(r) = rest.strip_prefix(b"{") {
                let end = r.iter().position(|&b| b == b'}')?;
                (&r[..end], end + 2)
            } else {
                let end = rest
                    .iter()
                    .position(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
                    .unwrap_or(rest.len());
                (&rest[..end], end)
            };
            match name {
                b"ORIGIN" => {
                    out.push(b'/');
                    out.extend_from_slice(origin);
                }
                b"LIB" if !musl => out.extend_from_slice(if is64 { b"lib64" } else { b"lib" }),
                _ => return None,
            }
            i += 1 + used;
        }
        // Relative entries (no leading slash) are relative to the process's working
        // directory, which a static analysis cannot know.
        (out.first() == Some(&b'/')).then(|| normalise_dir(&out))
    }

    /// Directories the C library of `root` searches by default.
    fn default_dirs(&self, root: usize, family: Option<LibcFamily>) -> Vec<Vec<u8>> {
        let f = &self.objects[root].facts;
        let is64 = f.class.bits() == 64;
        let mut dirs: Vec<Vec<u8>> = Vec::new();
        match family {
            Some(LibcFamily::Musl) => {
                for d in [&b"lib"[..], b"usr/local/lib", b"usr/lib"] {
                    dirs.push(d.to_vec());
                }
            }
            Some(LibcFamily::Bionic) => {
                let l: &[u8] = if is64 { b"lib64" } else { b"lib" };
                dirs.push(join(b"system", l));
                dirs.push(join(b"vendor", l));
            }
            Some(LibcFamily::UclibcNg) => {
                dirs.push(b"lib".to_vec());
                dirs.push(b"usr/lib".to_vec());
            }
            Some(LibcFamily::Glibc) | None => {
                // Multiarch directories (Debian and derivatives build glibc with them as
                // system directories), then lib64 on 64-bit ABIs, then lib and usr/lib.
                for base in [&b"lib"[..], b"usr/lib"] {
                    if let Ok(r) = self.tree.resolve(base) {
                        for n in self.tree.children(&r) {
                            if n.windows(7).any(|w| w == b"-linux-") {
                                dirs.push(join(base, n));
                            }
                        }
                    }
                }
                if is64 {
                    dirs.push(b"lib64".to_vec());
                    dirs.push(b"usr/lib64".to_vec());
                }
                dirs.push(b"lib".to_vec());
                dirs.push(b"usr/lib".to_vec());
            }
        }
        dirs
    }

    /// Looks for `name` in `dirs`; returns the first compatible object.
    fn find_in(&self, root: usize, dirs: &[Vec<u8>], name: &[u8]) -> Option<(usize, Vec<u8>)> {
        for d in dirs {
            let cand = join(d, name);
            let Ok(rel) = self.tree.resolve(&cand) else {
                continue;
            };
            if let Some(&idx) = self.by_path.get(rel.as_slice()) {
                if self.compatible(root, idx) {
                    return Some((idx, cand));
                }
            }
        }
        None
    }

    /// Search of one `DT_NEEDED` name requested by `scope[req]`.
    fn search(
        &self,
        root: usize,
        family: Option<LibcFamily>,
        scope: &[Loaded],
        req: usize,
        name: &[u8],
    ) -> Option<(usize, Vec<u8>, LinkSource)> {
        let is64 = self.objects[root].facts.class.bits() == 64;
        let musl = family == Some(LibcFamily::Musl);
        if name.contains(&b'/') {
            let rel = self.tree.resolve(name).ok()?;
            let idx = *self.by_path.get(rel.as_slice())?;
            return self
                .compatible(root, idx)
                .then(|| (idx, normalise_dir(name), LinkSource::Path));
        }
        let entries = |i: usize, list: &dyn Fn(&ElfFacts) -> &Vec<rollover_model::ByteStr>| {
            let l = &scope[i];
            let origin = parent(&l.load_path);
            list(&self.objects[l.object].facts)
                .iter()
                .filter_map(|e| self.expand(e.as_bytes(), &origin, is64, musl))
                .collect::<Vec<_>>()
        };
        let chain = |start: usize| {
            let mut v = vec![start];
            let mut cur = start;
            while let Some(p) = scope[cur].parent {
                v.push(p);
                cur = p;
            }
            v
        };
        let req_facts = &self.objects[scope[req].object].facts;
        let has_runpath = !req_facts.runpath.is_empty();
        let mut steps: Vec<(LinkSource, Vec<Vec<u8>>)> = Vec::new();
        match family {
            Some(LibcFamily::Musl) => {
                // musl: DT_RUNPATH replaces DT_RPATH; the requesting object and then each
                // object that loaded it are searched.
                for i in chain(req) {
                    let f = &self.objects[scope[i].object].facts;
                    if !f.runpath.is_empty() {
                        steps.push((LinkSource::Runpath, entries(i, &|f| &f.runpath)));
                    } else {
                        steps.push((LinkSource::Rpath, entries(i, &|f| &f.rpath)));
                    }
                }
                let arch = self.objects[root]
                    .facts
                    .interp
                    .as_ref()
                    .and_then(|i| {
                        let b = i.as_bytes();
                        let base = &b[b.iter().rposition(|&c| c == b'/').map_or(0, |p| p + 1)..];
                        base.strip_prefix(b"ld-musl-")
                            .and_then(|r| r.strip_suffix(b".so.1"))
                            .map(<[u8]>::to_vec)
                    })
                    .or_else(|| {
                        // A library without a loader: use the path file if exactly one
                        // exists.
                        (self.config.musl_paths.len() == 1)
                            .then(|| self.config.musl_paths.keys().next().cloned())
                            .flatten()
                    });
                match arch.and_then(|a| self.config.musl_paths.get(&a)) {
                    Some(dirs) => steps.push((LinkSource::MuslPathFile, dirs.clone())),
                    None => steps.push((LinkSource::Default, self.default_dirs(root, family))),
                }
            }
            Some(LibcFamily::Bionic) => {
                steps.push((LinkSource::Runpath, entries(req, &|f| &f.runpath)));
                steps.push((LinkSource::Default, self.default_dirs(root, family)));
            }
            Some(LibcFamily::UclibcNg) => {
                if !has_runpath {
                    steps.push((LinkSource::Rpath, entries(req, &|f| &f.rpath)));
                }
                steps.push((LinkSource::Runpath, entries(req, &|f| &f.runpath)));
                steps.push((LinkSource::LdSoConf, self.config.ld_so_conf.clone()));
                steps.push((LinkSource::Default, self.default_dirs(root, family)));
            }
            Some(LibcFamily::Glibc) | None => {
                // glibc: without DT_RUNPATH on the requester, DT_RPATH of the requester
                // and of each object up the loading chain (those without DT_RUNPATH).
                if !has_runpath {
                    for i in chain(req) {
                        let f = &self.objects[scope[i].object].facts;
                        if f.runpath.is_empty() {
                            steps.push((LinkSource::Rpath, entries(i, &|f| &f.rpath)));
                        }
                    }
                }
                steps.push((LinkSource::Runpath, entries(req, &|f| &f.runpath)));
                steps.push((LinkSource::LdSoConf, self.config.ld_so_conf.clone()));
                steps.push((LinkSource::Default, self.default_dirs(root, family)));
            }
        }
        for (source, dirs) in steps {
            if let Some((idx, path)) = self.find_in(root, &dirs, name) {
                return Some((idx, path, source));
            }
        }
        None
    }

    /// Loads `root` and its dependencies and binds its imports.
    pub fn link(&self, root: usize) -> Linked {
        let o = &self.objects[root];
        let family = self.families[root];
        let mut scope = vec![Loaded {
            object: root,
            load_path: o.paths[0].clone(),
            parent: None,
        }];
        let mut needed_of_root = Vec::new();
        let mut i = 0;
        while i < scope.len() {
            let obj = scope[i].object;
            for name in &self.objects[obj].facts.needed {
                let name = name.as_bytes();
                // An object already loaded under this soname satisfies the entry.
                let by_soname = scope.iter().position(|l| {
                    self.objects[l.object]
                        .facts
                        .soname
                        .as_ref()
                        .is_some_and(|s| s.as_bytes() == name)
                });
                let found = match by_soname {
                    Some(p) => Some((scope[p].object, LinkSource::Loaded)),
                    None => {
                        self.search(root, family, &scope, i, name)
                            .map(|(idx, path, source)| {
                                if !scope.iter().any(|l| l.object == idx) && scope.len() < MAX_SCOPE
                                {
                                    scope.push(Loaded {
                                        object: idx,
                                        load_path: path,
                                        parent: Some(i),
                                    });
                                }
                                (idx, source)
                            })
                    }
                };
                if i == 0 {
                    needed_of_root.push(found.map(|(object, source)| Resolved { object, source }));
                }
            }
            i += 1;
        }

        // Symbol binding: first definition in load order wins; a versioned reference
        // needs a definition of that version, an unversioned one takes an unversioned or
        // default-version definition.
        let providers = o
            .facts
            .imports
            .iter()
            .map(|imp| {
                let name = imp.name.as_bytes();
                let want = imp.version.as_ref().map(|v| v.as_bytes());
                scope.iter().skip(1).map(|l| l.object).find(|&obj| {
                    self.exports[obj].get(name).is_some_and(|defs| {
                        defs.iter().any(|&(v, hidden)| match want {
                            Some(w) => v == Some(w),
                            None => !hidden,
                        })
                    })
                })
            })
            .collect();

        // Version requirements (DT_VERNEED) against the file each names.
        let mut missing = std::collections::BTreeSet::new();
        for imp in &o.facts.imports {
            let (Some(v), Some(file)) = (&imp.version, &imp.version_file) else {
                continue;
            };
            let target = scope.iter().skip(1).find(|l| {
                let f = &self.objects[l.object].facts;
                f.soname.as_ref().is_some_and(|s| s == file)
                    || l.load_path.rsplit(|&b| b == b'/').next() == Some(file.as_bytes())
            });
            if let Some(t) = target {
                if !self.objects[t.object].facts.verdefs.iter().any(|d| d == v) {
                    missing.insert(format!("{} ({})", v.lossy(), file.lossy()));
                }
            }
        }
        Linked {
            scope,
            needed: needed_of_root,
            providers,
            missing_versions: missing.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ld_so_conf_lines() {
        let (dirs, inc) = parse_ld_so_conf(
            b"# comment\n/usr/local/lib\ninclude /etc/ld.so.conf.d/*.conf\n\
              /opt/a:/opt/b, /opt/c # trailing\nhwcap 1 x\n\n  include rel.conf\n",
        );
        assert_eq!(
            dirs,
            [&b"/usr/local/lib"[..], b"/opt/a", b"/opt/b", b"/opt/c"]
        );
        assert_eq!(inc, [&b"/etc/ld.so.conf.d/*.conf"[..], b"rel.conf"]);
    }

    #[test]
    fn musl_path_file() {
        assert_eq!(
            parse_musl_path(b"/lib\n/usr/lib:/opt/lib\n\n  /x  \n"),
            [&b"/lib"[..], b"/usr/lib", b"/opt/lib", b"/x"]
        );
    }

    #[test]
    fn dirs_are_normalised() {
        assert_eq!(normalise_dir(b"//usr/lib/"), b"usr/lib");
        assert_eq!(normalise_dir(b"/"), b"");
    }
}
