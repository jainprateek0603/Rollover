//! Inventory and facts stages: walk the input, read regular files, keep the ELF ones,
//! hash them and extract their facts in parallel.
//!
//! Hard links are read once (same device and inode); files with identical content are
//! parsed once (same SHA-256). A panic in the parser is caught and recorded as an
//! internal error for that file; the run continues (docs/THREAT-MODEL.md T1).

use std::collections::{BTreeMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Mutex;

use rayon::prelude::*;
use rollover_elf::{Options as ElfOptions, parse};
use rollover_fs::{EntryKind, OpenError, SafeRoot, TreeIndex, WalkLimits, sha256_hex};
use rollover_model::{ElfFacts, FileIssue, HeurFacts, InputKind, IssueKind, PathText, Statistics};

use crate::heuristics::{self, Heuristics};

/// One unique ELF file (all paths with the same content).
#[derive(Debug)]
pub struct Object {
    /// Sorted; the first is the primary path.
    pub paths: Vec<Vec<u8>>,
    pub sha256: String,
    pub size: u64,
    pub facts: ElfFacts,
    /// Heuristic facts (v0.5), when the stage ran.
    pub heur: Option<HeurFacts>,
}

pub struct Inventory {
    pub kind: InputKind,
    pub root: Option<SafeRoot>,
    /// The walk as a lookup structure (directory input only).
    pub tree: Option<TreeIndex>,
    pub objects: Vec<Object>,
    pub issues: Vec<FileIssue>,
    pub stats: Statistics,
}

enum Outcome {
    NotElf,
    Elf {
        paths: Vec<Vec<u8>>,
        sha256: String,
        size: u64,
        facts: Option<Box<ElfFacts>>,
        heur: Option<Box<HeurFacts>>,
    },
    Issue(Vec<u8>, IssueKind, String),
}

fn parse_isolated(data: &[u8], opts: &ElfOptions) -> Result<ElfFacts, (IssueKind, String)> {
    match catch_unwind(AssertUnwindSafe(|| parse(data, opts))) {
        Ok(Ok(f)) => Ok(f),
        Ok(Err(e)) => Err((IssueKind::ParseError, e.to_string())),
        Err(_) => Err((
            IssueKind::InternalError,
            "ELF parser panicked; file skipped".into(),
        )),
    }
}

fn issue(path: &[u8], kind: IssueKind, detail: impl Into<String>) -> FileIssue {
    FileIssue {
        path: PathText::from_bytes(path),
        kind,
        detail: detail.into(),
    }
}

/// Builds the inventory of a directory or a single file.
pub fn build(
    path: &Path,
    walk: &WalkLimits,
    max_file_size: u64,
    elf_opts: &ElfOptions,
    heur: Option<&dyn Heuristics>,
) -> std::io::Result<Inventory> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_dir() {
        return single_file(path, max_file_size, elf_opts, heur);
    }
    let root = SafeRoot::open(path)?;
    let w = root.walk(walk);
    let tree = TreeIndex::from_entries(&w.entries);
    let mut stats = Statistics::default();
    let mut issues: Vec<FileIssue> = w
        .issues
        .iter()
        .map(|i| {
            let kind = if i.limit {
                IssueKind::LimitReached
            } else {
                IssueKind::Unreadable
            };
            issue(&i.path, kind, &i.detail)
        })
        .collect();
    let mut by_inode: BTreeMap<(u64, u64), Vec<Vec<u8>>> = BTreeMap::new();
    for e in &w.entries {
        stats.entries += 1;
        match &e.kind {
            EntryKind::Dir => stats.directories += 1,
            EntryKind::Symlink { .. } => stats.symlinks += 1,
            EntryKind::Special(k) => {
                stats.special_files += 1;
                issues.push(issue(
                    &e.path,
                    IssueKind::SpecialFile,
                    format!("{k:?}; not opened"),
                ));
            }
            EntryKind::Regular { dev, ino, .. } => {
                stats.regular_files += 1;
                by_inode
                    .entry((*dev, *ino))
                    .or_default()
                    .push(e.path.clone());
            }
        }
    }
    let groups: Vec<Vec<Vec<u8>>> = by_inode.into_values().collect();
    let parsed_hashes: Mutex<HashSet<String>> = Mutex::new(HashSet::new());
    let outcomes: Vec<Outcome> = groups
        .into_par_iter()
        .map(|paths| {
            let primary = &paths[0];
            let data = match root.read_if_elf(primary, max_file_size) {
                Ok(None) => return Outcome::NotElf,
                Ok(Some(d)) => d,
                Err(OpenError::TooLarge(n)) => {
                    return Outcome::Issue(
                        primary.clone(),
                        IssueKind::TooLarge,
                        format!("ELF file of {n} bytes exceeds --max-file-size {max_file_size}"),
                    );
                }
                Err(e) => {
                    return Outcome::Issue(primary.clone(), IssueKind::Unreadable, e.to_string());
                }
            };
            let sha256 = sha256_hex(&data);
            let first = parsed_hashes
                .lock()
                .map(|mut s| s.insert(sha256.clone()))
                .unwrap_or(true);
            let facts = if first {
                match parse_isolated(&data, elf_opts) {
                    Ok(f) => Some(Box::new(f)),
                    Err((kind, detail)) => return Outcome::Issue(primary.clone(), kind, detail),
                }
            } else {
                None
            };
            let heur = match (heur, &facts) {
                (Some(h), Some(f)) => heuristics::run(h, &data, f).map(Box::new),
                _ => None,
            };
            Outcome::Elf {
                paths,
                sha256,
                size: data.len() as u64,
                facts,
                heur,
            }
        })
        .collect();

    // Merge identical content.
    type Merged = (Vec<Vec<u8>>, u64, Option<Box<ElfFacts>>, Option<HeurFacts>);
    let mut by_hash: BTreeMap<String, Merged> = BTreeMap::new();
    for o in outcomes {
        match o {
            Outcome::NotElf => {}
            Outcome::Issue(p, kind, detail) => {
                if matches!(kind, IssueKind::ParseError | IssueKind::InternalError) {
                    stats.elf_files += 1;
                }
                issues.push(issue(&p, kind, detail));
            }
            Outcome::Elf {
                paths,
                sha256,
                size,
                facts,
                heur,
            } => {
                stats.elf_files += paths.len() as u64;
                let e = by_hash
                    .entry(sha256)
                    .or_insert((Vec::new(), size, None, None));
                e.0.extend(paths);
                if facts.is_some() {
                    e.2 = facts;
                    e.3 = heur.map(|h| *h);
                }
            }
        }
    }
    // Content whose only parse attempt failed: the failure is an issue already; list
    // the other paths with that content too.
    let mut objects = Vec::new();
    for (sha256, (mut paths, size, facts, heur)) in by_hash {
        paths.sort();
        match facts {
            Some(facts) => objects.push(Object {
                paths,
                sha256,
                size,
                facts: *facts,
                heur,
            }),
            None => {
                for p in paths {
                    issues.push(issue(
                        &p,
                        IssueKind::ParseError,
                        "same content as a file that failed to parse",
                    ));
                }
            }
        }
    }
    stats.unique_elf = objects.len() as u64;
    objects.sort_by(|a, b| a.paths[0].cmp(&b.paths[0]));
    issues.sort();
    issues.dedup();
    Ok(Inventory {
        kind: InputKind::Directory,
        root: Some(root),
        tree: Some(tree),
        objects,
        issues,
        stats,
    })
}

fn single_file(
    path: &Path,
    max_file_size: u64,
    elf_opts: &ElfOptions,
    heur: Option<&dyn Heuristics>,
) -> std::io::Result<Inventory> {
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    let name = path.as_os_str().as_bytes().to_vec();
    let mut stats = Statistics {
        entries: 1,
        ..Default::default()
    };
    let mut issues = Vec::new();
    let mut objects = Vec::new();
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        stats.special_files = 1;
        issues.push(issue(
            &name,
            IssueKind::SpecialFile,
            "not a regular file; not opened",
        ));
        return Ok(Inventory {
            kind: InputKind::File,
            root: None,
            tree: None,
            objects,
            issues,
            stats,
        });
    }
    stats.regular_files = 1;
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(max_file_size.saturating_add(1))
        .read_to_end(&mut data)?;
    if !rollover_fs::is_elf(&data) {
        return Ok(Inventory {
            kind: InputKind::File,
            root: None,
            tree: None,
            objects,
            issues,
            stats,
        });
    }
    stats.elf_files = 1;
    if data.len() as u64 > max_file_size {
        issues.push(issue(
            &name,
            IssueKind::TooLarge,
            format!("exceeds --max-file-size {max_file_size}"),
        ));
    } else {
        match parse_isolated(&data, elf_opts) {
            Ok(facts) => {
                stats.unique_elf = 1;
                let heur = heur.and_then(|h| heuristics::run(h, &data, &facts));
                objects.push(Object {
                    paths: vec![name],
                    sha256: sha256_hex(&data),
                    size: data.len() as u64,
                    facts,
                    heur,
                });
            }
            Err((kind, detail)) => issues.push(issue(&name, kind, detail)),
        }
    }
    Ok(Inventory {
        kind: InputKind::File,
        root: None,
        tree: None,
        objects,
        issues,
        stats,
    })
}
