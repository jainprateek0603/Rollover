//! SafeRoot path resolution, file-system walker, file typing and hashing.
//!
//! Everything here treats the input tree as hostile (docs/THREAT-MODEL.md T3-T5):
//!
//! - The walker never follows symbolic links; it records them with their target.
//! - Paths inside the root are byte strings relative to the root, `/`-separated, without
//!   `.`/`..` components and without symbolic links ([`SafeRoot::resolve`] produces them).
//! - [`resolve_in_root`] follows links lexically, re-roots absolute targets and clamps
//!   `..` at the root, so a lookup can never name a file outside the root.
//! - Files are opened only after `lstat` reported a regular file, with `O_NOFOLLOW`,
//!   `O_NONBLOCK` and a re-check with `fstat`. On Linux the open itself uses
//!   `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS)` relative to a descriptor of the root,
//!   falling back to `openat` when the kernel lacks `openat2` (before 5.6).
#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use sha2::{Digest, Sha256};

/// Maximum number of symbolic links followed while resolving one path (Linux uses 40).
pub const MAX_LINKS: usize = 40;
/// Longest symbolic-link target accepted (Linux `PATH_MAX`).
pub const MAX_LINK_TARGET: usize = 4096;

// ---------------------------------------------------------------------------------------
// Lexical resolution inside a root
// ---------------------------------------------------------------------------------------

/// What a path inside the root is, without following a final symbolic link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Missing,
    Dir,
    File,
    Symlink(Vec<u8>),
    /// FIFO, device, socket or anything else.
    Other,
}

/// A view of a tree that [`resolve_in_root`] can query. Paths passed in are relative,
/// `/`-separated and contain no `.`, `..` or symbolic-link components.
pub trait Lookup {
    fn node(&self, rel: &[u8]) -> Node;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    NotFound,
    NotADirectory,
    TooManyLinks,
    LinkTooLong,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ResolveError::NotFound => "not found",
            ResolveError::NotADirectory => "a path component is not a directory",
            ResolveError::TooManyLinks => "too many levels of symbolic links",
            ResolveError::LinkTooLong => "symbolic-link target too long",
        })
    }
}

impl std::error::Error for ResolveError {}

fn components(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
}

fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.join(&b'/')
}

/// Resolves `path` (absolute or relative; both are taken relative to the root) to a
/// relative path without symbolic links that names an existing entry inside the root.
///
/// Absolute link targets restart at the root, `..` never climbs above the root, and at
/// most [`MAX_LINKS`] links are followed. The final component is followed too.
pub fn resolve_in_root<L: Lookup>(lookup: &L, path: &[u8]) -> Result<Vec<u8>, ResolveError> {
    let mut queue: VecDeque<Vec<u8>> = components(path).map(<[u8]>::to_vec).collect();
    let mut resolved: Vec<Vec<u8>> = Vec::new();
    let mut links = 0usize;
    while let Some(c) = queue.pop_front() {
        if c == b".." {
            resolved.pop();
            continue;
        }
        resolved.push(c);
        match lookup.node(&join(&resolved)) {
            Node::Dir => {}
            Node::File | Node::Other => {
                if !queue.is_empty() {
                    return Err(ResolveError::NotADirectory);
                }
            }
            Node::Missing => return Err(ResolveError::NotFound),
            Node::Symlink(target) => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(ResolveError::TooManyLinks);
                }
                if target.len() > MAX_LINK_TARGET {
                    return Err(ResolveError::LinkTooLong);
                }
                resolved.pop();
                if target.first() == Some(&b'/') {
                    resolved.clear();
                }
                for part in components(&target).rev() {
                    queue.push_front(part.to_vec());
                }
            }
        }
    }
    Ok(join(&resolved))
}

// ---------------------------------------------------------------------------------------
// SafeRoot
// ---------------------------------------------------------------------------------------

/// An input directory. All access to files below it goes through this type.
pub struct SafeRoot {
    root: PathBuf,
    dir: OwnedFd,
}

/// Why a file could not be opened.
#[derive(Debug)]
pub enum OpenError {
    /// Not a regular file (directory, link, FIFO, device, socket).
    NotRegular,
    /// Larger than the limit; carries the size.
    TooLarge(u64),
    Io(io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::NotRegular => f.write_str("not a regular file"),
            OpenError::TooLarge(n) => write!(f, "file size {n} exceeds the limit"),
            OpenError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<io::Error> for OpenError {
    fn from(e: io::Error) -> Self {
        OpenError::Io(e)
    }
}

impl SafeRoot {
    /// Opens a directory as the root of an analysis.
    pub fn open(path: &Path) -> io::Result<Self> {
        let root = path.canonicalize()?;
        let dir = rustix::fs::open(
            &root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self { root, dir })
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    fn host_path(&self, rel: &[u8]) -> PathBuf {
        self.root.join(OsStr::from_bytes(rel))
    }

    /// Resolves a path the way a loader inside the root would (see [`resolve_in_root`]).
    pub fn resolve(&self, path: &[u8]) -> Result<Vec<u8>, ResolveError> {
        resolve_in_root(self, path)
    }

    /// Opens `rel` (a path from [`SafeRoot::resolve`] or the walker) if it is a regular
    /// file of at most `max_size` bytes. Never follows a symbolic link.
    pub fn open_regular(&self, rel: &[u8], max_size: u64) -> Result<(File, u64), OpenError> {
        if rel.is_empty() || rel.contains(&0) {
            return Err(OpenError::NotRegular);
        }
        let meta = std::fs::symlink_metadata(self.host_path(rel))?;
        if !meta.file_type().is_file() {
            return Err(OpenError::NotRegular);
        }
        let file = File::from(self.open_fd(rel)?);
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(OpenError::NotRegular);
        }
        if meta.len() > max_size {
            return Err(OpenError::TooLarge(meta.len()));
        }
        Ok((file, meta.len()))
    }

    #[cfg(target_os = "linux")]
    fn open_fd(&self, rel: &[u8]) -> io::Result<OwnedFd> {
        use rustix::fs::ResolveFlags;
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        let resolve =
            ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        match rustix::fs::openat2(
            &self.dir,
            OsStr::from_bytes(rel),
            flags,
            Mode::empty(),
            resolve,
        ) {
            Ok(fd) => Ok(fd),
            Err(rustix::io::Errno::NOSYS) => Ok(rustix::fs::openat(
                &self.dir,
                OsStr::from_bytes(rel),
                flags,
                Mode::empty(),
            )?),
            Err(e) => Err(e.into()),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn open_fd(&self, rel: &[u8]) -> io::Result<OwnedFd> {
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        Ok(rustix::fs::openat(
            &self.dir,
            OsStr::from_bytes(rel),
            flags,
            Mode::empty(),
        )?)
    }

    /// Reads a whole regular file of at most `max_size` bytes.
    pub fn read_regular(&self, rel: &[u8], max_size: u64) -> Result<Vec<u8>, OpenError> {
        let (file, size) = self.open_regular(rel, max_size)?;
        read_capped(file, size, max_size)
    }

    /// Reads a regular file if it starts with the ELF magic; `Ok(None)` otherwise.
    /// The size limit applies only to ELF files.
    pub fn read_if_elf(&self, rel: &[u8], max_size: u64) -> Result<Option<Vec<u8>>, OpenError> {
        let (mut file, size) = self.open_regular(rel, u64::MAX)?;
        let mut magic = [0u8; 4];
        if size < 4 || file.read_exact(&mut magic).is_err() || !is_elf(&magic) {
            return Ok(None);
        }
        if size > max_size {
            return Err(OpenError::TooLarge(size));
        }
        let mut data = read_capped(file, size - 4, max_size)?;
        data.splice(0..0, magic);
        Ok(Some(data))
    }

    /// Walks the tree below the root without following symbolic links.
    pub fn walk(&self, limits: &WalkLimits) -> Walk {
        walk(self, limits)
    }
}

fn read_capped(file: File, expected: u64, max: u64) -> Result<Vec<u8>, OpenError> {
    let mut data = Vec::with_capacity(usize::try_from(expected.min(max)).unwrap_or(0));
    // The file may grow after fstat; never read more than the limit.
    file.take(max.saturating_add(1)).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(OpenError::TooLarge(data.len() as u64));
    }
    Ok(data)
}

impl Lookup for SafeRoot {
    fn node(&self, rel: &[u8]) -> Node {
        let path = self.host_path(rel);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return Node::Missing;
        };
        let ft = meta.file_type();
        if ft.is_dir() {
            Node::Dir
        } else if ft.is_file() {
            Node::File
        } else if ft.is_symlink() {
            match std::fs::read_link(&path) {
                Ok(t) => Node::Symlink(t.into_os_string().into_encoded_bytes()),
                Err(_) => Node::Missing,
            }
        } else {
            Node::Other
        }
    }
}

// ---------------------------------------------------------------------------------------
// Walker
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct WalkLimits {
    /// Maximum number of entries recorded.
    pub max_entries: u64,
    /// Maximum directory depth below the root.
    pub max_depth: u32,
}

impl Default for WalkLimits {
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_depth: 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecialKind {
    Fifo,
    Socket,
    CharDevice,
    BlockDevice,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    Regular { size: u64, dev: u64, ino: u64 },
    Symlink { target: Vec<u8> },
    Special(SpecialKind),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Relative path, `/`-separated, no leading slash.
    pub path: Vec<u8>,
    pub kind: EntryKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkIssue {
    pub path: Vec<u8>,
    pub detail: String,
    /// True when a limit stopped the walk, false for an unreadable directory.
    pub limit: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Walk {
    /// Entries sorted by path bytes.
    pub entries: Vec<Entry>,
    pub issues: Vec<WalkIssue>,
}

fn walk(root: &SafeRoot, limits: &WalkLimits) -> Walk {
    let mut out = Walk::default();
    // Depth-first; children are pushed in reverse sorted order so the output is sorted.
    let mut stack: Vec<(Vec<u8>, u32)> = vec![(Vec::new(), 0)];
    'outer: while let Some((dir, depth)) = stack.pop() {
        let host = if dir.is_empty() {
            root.root.clone()
        } else {
            root.host_path(&dir)
        };
        let rd = match std::fs::read_dir(&host) {
            Ok(rd) => rd,
            Err(e) => {
                out.issues.push(WalkIssue {
                    path: dir,
                    detail: e.to_string(),
                    limit: false,
                });
                continue;
            }
        };
        let mut children: Vec<(Vec<u8>, std::fs::FileType)> = Vec::new();
        for ent in rd {
            match ent.and_then(|e| Ok((e.file_name(), e.file_type()?))) {
                Ok((name, ft)) => children.push((name.into_encoded_bytes(), ft)),
                Err(e) => {
                    out.issues.push(WalkIssue {
                        path: dir.clone(),
                        detail: e.to_string(),
                        limit: false,
                    });
                }
            }
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        let mut subdirs = Vec::new();
        for (name, ft) in children {
            if out.entries.len() as u64 >= limits.max_entries {
                out.issues.push(WalkIssue {
                    path: dir,
                    detail: format!(
                        "entry limit of {} reached; walk stopped",
                        limits.max_entries
                    ),
                    limit: true,
                });
                break 'outer;
            }
            let mut path = dir.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(&name);
            let kind = if ft.is_dir() {
                EntryKind::Dir
            } else if ft.is_symlink() {
                let target = std::fs::read_link(root.host_path(&path))
                    .map(|t| t.into_os_string().into_encoded_bytes())
                    .unwrap_or_default();
                EntryKind::Symlink { target }
            } else if ft.is_file() {
                match std::fs::symlink_metadata(root.host_path(&path)) {
                    Ok(m) => EntryKind::Regular {
                        size: m.len(),
                        dev: m.dev(),
                        ino: m.ino(),
                    },
                    Err(e) => {
                        out.issues.push(WalkIssue {
                            path,
                            detail: e.to_string(),
                            limit: false,
                        });
                        continue;
                    }
                }
            } else {
                EntryKind::Special(if ft.is_fifo() {
                    SpecialKind::Fifo
                } else if ft.is_socket() {
                    SpecialKind::Socket
                } else if ft.is_char_device() {
                    SpecialKind::CharDevice
                } else if ft.is_block_device() {
                    SpecialKind::BlockDevice
                } else {
                    SpecialKind::Unknown
                })
            };
            if kind == EntryKind::Dir {
                if depth + 1 > limits.max_depth {
                    out.issues.push(WalkIssue {
                        path: path.clone(),
                        detail: format!(
                            "depth limit of {} reached; not descended",
                            limits.max_depth
                        ),
                        limit: true,
                    });
                } else {
                    subdirs.push(path.clone());
                }
            }
            out.entries.push(Entry { path, kind });
        }
        for d in subdirs.into_iter().rev() {
            stack.push((d, depth + 1));
        }
    }
    // Depth-first order with sorted siblings is not byte order ("a/b" vs "a.b"); sort.
    out.entries.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

// ---------------------------------------------------------------------------------------
// Snapshot of a walk
// ---------------------------------------------------------------------------------------

/// The tree as the walker saw it, for path lookups without further system calls.
///
/// Library searches resolve many candidate paths; answering them from the walk keeps the
/// result consistent with the inventory (a file that changes during the scan cannot make
/// the two disagree) and costs no `lstat` per candidate. Entries the walk did not record
/// (beyond a limit) are [`Node::Missing`].
#[derive(Clone, Debug, Default)]
pub struct TreeIndex {
    nodes: std::collections::BTreeMap<Vec<u8>, Node>,
}

impl TreeIndex {
    /// Builds the index from walk entries.
    pub fn from_entries(entries: &[Entry]) -> Self {
        let nodes = entries
            .iter()
            .map(|e| {
                let n = match &e.kind {
                    EntryKind::Dir => Node::Dir,
                    EntryKind::Regular { .. } => Node::File,
                    EntryKind::Symlink { target } => Node::Symlink(target.clone()),
                    EntryKind::Special(_) => Node::Other,
                };
                (e.path.clone(), n)
            })
            .collect();
        Self { nodes }
    }

    /// Resolves `path` inside the tree (see [`resolve_in_root`]).
    pub fn resolve(&self, path: &[u8]) -> Result<Vec<u8>, ResolveError> {
        resolve_in_root(self, path)
    }

    /// Names (last components) of the entries directly inside the directory `dir`, a
    /// resolved relative path (`b""` for the root), in byte order.
    pub fn children(&self, dir: &[u8]) -> Vec<&[u8]> {
        let mut prefix = dir.to_vec();
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        self.nodes
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| &k[prefix.len()..])
            .filter(|rest| !rest.contains(&b'/'))
            .collect()
    }
}

impl TreeIndex {
    /// Every entry below the directory `dir` (a resolved relative path, `b""` for the
    /// root), at any depth, in byte order.
    pub fn under<'a>(&'a self, dir: &[u8]) -> impl Iterator<Item = (&'a [u8], &'a Node)> + 'a {
        let mut prefix = dir.to_vec();
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        self.nodes
            .range(prefix.clone()..)
            .take_while(move |(k, _)| k.starts_with(&prefix))
            .map(|(k, n)| (k.as_slice(), n))
    }
}

impl Lookup for TreeIndex {
    fn node(&self, rel: &[u8]) -> Node {
        if rel.is_empty() {
            return Node::Dir;
        }
        self.nodes.get(rel).cloned().unwrap_or(Node::Missing)
    }
}

// ---------------------------------------------------------------------------------------
// Typing and hashing
// ---------------------------------------------------------------------------------------

/// True if `data` starts with the ELF magic.
pub fn is_elf(data: &[u8]) -> bool {
    data.starts_with(b"\x7fELF")
}

/// Lower-case hexadecimal SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;

    /// An in-memory tree for resolver tests.
    #[derive(Default)]
    struct Mem(BTreeMap<Vec<u8>, Node>);

    impl Mem {
        fn add(&mut self, p: &str, n: Node) {
            self.0.insert(p.as_bytes().to_vec(), n);
        }
    }

    impl Lookup for Mem {
        fn node(&self, rel: &[u8]) -> Node {
            if rel.is_empty() {
                return Node::Dir;
            }
            self.0.get(rel).cloned().unwrap_or(Node::Missing)
        }
    }

    fn link(t: &str) -> Node {
        Node::Symlink(t.as_bytes().to_vec())
    }

    fn sample() -> Mem {
        let mut m = Mem::default();
        m.add("lib", Node::Dir);
        m.add("lib/libuClibc-1.0.43.so", Node::File);
        m.add("lib/libc.so.0", link("libuClibc-1.0.43.so"));
        m.add("lib/abs", link("/lib/libc.so.0"));
        m.add("lib/escape", link("../../../../etc/shadow"));
        m.add("etc", Node::Dir);
        m.add("etc/shadow", Node::File);
        m.add("loop1", link("loop2"));
        m.add("loop2", link("loop1"));
        m.add("usr", link("."));
        m
    }

    #[test]
    fn resolves_relative_and_absolute_links_inside_root() {
        let m = sample();
        assert_eq!(
            resolve_in_root(&m, b"/lib/libc.so.0").unwrap(),
            b"lib/libuClibc-1.0.43.so"
        );
        assert_eq!(
            resolve_in_root(&m, b"lib/abs").unwrap(),
            b"lib/libuClibc-1.0.43.so"
        );
        assert_eq!(
            resolve_in_root(&m, b"/usr/lib/libc.so.0").unwrap(),
            b"lib/libuClibc-1.0.43.so"
        );
    }

    #[test]
    fn dotdot_is_clamped_at_the_root() {
        let m = sample();
        // ../../../../etc/shadow from lib/ ends at the root's etc/shadow, never the host's.
        assert_eq!(resolve_in_root(&m, b"lib/escape").unwrap(), b"etc/shadow");
        assert_eq!(
            resolve_in_root(&m, b"../../etc/shadow").unwrap(),
            b"etc/shadow"
        );
    }

    #[test]
    fn loops_and_missing_files_fail() {
        let m = sample();
        assert_eq!(
            resolve_in_root(&m, b"loop1"),
            Err(ResolveError::TooManyLinks)
        );
        assert_eq!(
            resolve_in_root(&m, b"lib/none"),
            Err(ResolveError::NotFound)
        );
        assert_eq!(
            resolve_in_root(&m, b"etc/shadow/x"),
            Err(ResolveError::NotADirectory)
        );
    }

    /// Small deterministic generator (xorshift64*), so the property test needs no crate.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
            xs[(self.next() % xs.len() as u64) as usize]
        }
    }

    /// Property: on random link graphs, resolution terminates and every result is a
    /// normalised relative path naming an entry that exists in the tree.
    #[test]
    fn random_link_graphs_stay_inside_the_root() {
        let names = ["a", "b", "c", "..", ".", "lib", "x"];
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..2000 {
            let mut m = Mem::default();
            for _ in 0..12 {
                let depth = 1 + rng.next() % 3;
                let path: Vec<&str> = (0..depth).map(|_| rng.pick(&names[..3])).collect();
                let p = path.join("/");
                for i in 1..path.len() {
                    m.0.entry(path[..i].join("/").into_bytes())
                        .or_insert(Node::Dir);
                }
                let node = match rng.next() % 3 {
                    0 => Node::Dir,
                    1 => Node::File,
                    _ => {
                        let n = 1 + rng.next() % 5;
                        let mut t: Vec<&str> = (0..n).map(|_| rng.pick(&names)).collect();
                        if rng.next() % 3 == 0 {
                            t.insert(0, "");
                        }
                        Node::Symlink(t.join("/").into_bytes())
                    }
                };
                m.0.insert(p.into_bytes(), node);
            }
            let n = 1 + rng.next() % 6;
            let q: Vec<&str> = (0..n).map(|_| rng.pick(&names)).collect();
            if let Ok(r) = resolve_in_root(&m, q.join("/").as_bytes()) {
                assert!(r.first() != Some(&b'/'));
                for c in r.split(|&b| b == b'/') {
                    assert!(r.is_empty() || (!c.is_empty() && c != b"." && c != b".."));
                }
                assert!(
                    !matches!(m.node(&r), Node::Missing | Node::Symlink(_)),
                    "{r:?}"
                );
            }
        }
    }

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rollover-fs-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn real_tree_walk_and_safe_open() {
        let d = tempdir("walk");
        let outside = tempdir("outside");
        std::fs::write(outside.join("secret"), b"host file").unwrap();
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("lib/libc.so.6"), b"\x7fELF....").unwrap();
        std::fs::write(d.join("bin/text"), b"hello").unwrap();
        symlink("/lib/libc.so.6", d.join("bin/abs")).unwrap();
        symlink(outside.join("secret"), d.join("bin/host")).unwrap();
        symlink("../../../../../../../../../../../..", d.join("bin/up")).unwrap();
        std::fs::hard_link(d.join("lib/libc.so.6"), d.join("bin/hard")).unwrap();

        let root = SafeRoot::open(&d).unwrap();
        let walk = root.walk(&WalkLimits::default());
        let paths: Vec<_> = walk
            .entries
            .iter()
            .map(|e| String::from_utf8_lossy(&e.path))
            .collect();
        assert_eq!(
            paths,
            [
                "bin",
                "bin/abs",
                "bin/hard",
                "bin/host",
                "bin/text",
                "bin/up",
                "lib",
                "lib/libc.so.6"
            ]
        );
        // Symlinks are recorded, not followed.
        assert!(
            matches!(&walk.entries[1].kind, EntryKind::Symlink { target } if target == b"/lib/libc.so.6")
        );
        // Hard links share (dev, ino).
        let ino = |i: usize| match walk.entries[i].kind {
            EntryKind::Regular { ino, dev, .. } => (dev, ino),
            _ => panic!(),
        };
        assert_eq!(ino(2), ino(7));

        // The walk snapshot answers the same lookups as the live tree.
        let index = TreeIndex::from_entries(&walk.entries);
        for p in [
            &b"bin/abs"[..],
            b"bin/host",
            b"bin/up/lib/libc.so.6",
            b"lib",
        ] {
            assert_eq!(index.resolve(p), root.resolve(p), "{p:?}");
        }
        assert_eq!(
            index.children(b"bin"),
            [&b"abs"[..], b"hard", b"host", b"text", b"up"]
        );
        assert_eq!(index.children(b""), [&b"bin"[..], b"lib"]);
        assert!(index.children(b"lib/libc.so.6").is_empty());

        // Absolute host targets are re-rooted: bin/host names <root>/<outside...>/secret,
        // which does not exist inside the root.
        assert_eq!(root.resolve(b"bin/host"), Err(ResolveError::NotFound));
        assert_eq!(root.resolve(b"bin/abs").unwrap(), b"lib/libc.so.6");
        assert_eq!(
            root.resolve(b"bin/up/lib/libc.so.6").unwrap(),
            b"lib/libc.so.6"
        );
        // Opening never follows links.
        assert!(matches!(
            root.open_regular(b"bin/abs", 100),
            Err(OpenError::NotRegular)
        ));
        assert!(matches!(
            root.open_regular(b"bin/host", 100),
            Err(OpenError::NotRegular)
        ));
        assert!(matches!(
            root.open_regular(b"bin", 100),
            Err(OpenError::NotRegular)
        ));
        assert!(matches!(
            root.open_regular(b"bin/text", 2),
            Err(OpenError::TooLarge(5))
        ));
        assert_eq!(root.read_regular(b"bin/text", 100).unwrap(), b"hello");
        assert_eq!(root.read_if_elf(b"bin/text", 100).unwrap(), None);
        assert_eq!(
            root.read_if_elf(b"lib/libc.so.6", 100).unwrap().unwrap(),
            b"\x7fELF...."
        );
        assert!(matches!(
            root.read_if_elf(b"lib/libc.so.6", 4),
            Err(OpenError::TooLarge(8))
        ));
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn special_files_are_recorded_not_opened() {
        let d = tempdir("special");
        let fifo = d.join("fifo");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !matches!(status, Ok(s) if s.success()) {
            return; // mkfifo not available on this host
        }
        let root = SafeRoot::open(&d).unwrap();
        let walk = root.walk(&WalkLimits::default());
        assert_eq!(walk.entries[0].kind, EntryKind::Special(SpecialKind::Fifo));
        // Would block forever if opened without O_NONBLOCK; open_regular refuses first.
        assert!(matches!(
            root.open_regular(b"fifo", 100),
            Err(OpenError::NotRegular)
        ));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn walk_limits_are_enforced() {
        let d = tempdir("limits");
        std::fs::create_dir_all(d.join("a/b/c/d")).unwrap();
        for i in 0..10 {
            std::fs::write(d.join(format!("f{i}")), b"x").unwrap();
        }
        let root = SafeRoot::open(&d).unwrap();
        let w = root.walk(&WalkLimits {
            max_entries: 5,
            max_depth: 64,
        });
        assert_eq!(w.entries.len(), 5);
        assert!(w.issues.iter().any(|i| i.limit));
        let w = root.walk(&WalkLimits {
            max_entries: 100,
            max_depth: 1,
        });
        assert!(
            w.entries
                .iter()
                .all(|e| e.path.iter().filter(|&&b| b == b'/').count() <= 1)
        );
        assert!(w.issues.iter().any(|i| i.limit && i.path == b"a/b"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
