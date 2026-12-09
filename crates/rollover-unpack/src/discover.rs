//! Root-file-system discovery in an extraction directory (docs/ARCHITECTURE.md 13 step 3).
//!
//! A directory qualifies when it has at least three of `bin`, `sbin`, `lib`, `usr`, `etc`
//! (as directories or symbolic links) and a dynamic loader (`ld-*` or `ld.so*` in `lib`,
//! `lib64`, `lib32`, `usr/lib` or `usr/lib64`) or a BusyBox (`bin/busybox`); or when it is
//! an Android system partition (`build.prop` next to a `bin` or `lib` directory). Only
//! real directories are entered; symbolic links are never followed. The search does not
//! descend into a root it found.

use std::path::{Path, PathBuf};

/// Deepest directory level searched below the extraction directory.
pub const MAX_DEPTH: usize = 24;
/// Most directories visited.
pub const MAX_DIRS: usize = 200_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootFound {
    /// Relative to the extraction directory.
    pub path: PathBuf,
    pub reason: String,
    pub entries: u64,
}

fn is_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

fn exists_no_follow(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

fn loader_in(dir: &Path) -> Option<String> {
    if !is_dir(dir) {
        return None;
    }
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("ld-") || n.starts_with("ld.so") || n.starts_with("ld64.so"))
        .collect();
    names.sort();
    names.into_iter().next()
}

fn qualifies(dir: &Path) -> Option<String> {
    let tops: Vec<&str> = ["bin", "sbin", "lib", "usr", "etc"]
        .into_iter()
        .filter(|t| exists_no_follow(&dir.join(t)))
        .collect();
    if tops.len() >= 3 {
        for sub in ["lib", "lib64", "lib32", "usr/lib", "usr/lib64"] {
            if let Some(l) = loader_in(&dir.join(sub)) {
                return Some(format!("has {}; loader {sub}/{l}", tops.join(", ")));
            }
        }
        if std::fs::symlink_metadata(dir.join("bin/busybox")).is_ok_and(|m| m.is_file()) {
            return Some(format!("has {}; bin/busybox", tops.join(", ")));
        }
    }
    let android = std::fs::symlink_metadata(dir.join("build.prop")).is_ok_and(|m| m.is_file())
        && (is_dir(&dir.join("bin")) || is_dir(&dir.join("lib")));
    android.then(|| "Android system partition (build.prop with bin or lib)".to_string())
}

fn count_entries(dir: &Path) -> u64 {
    rollover_sandbox::measure(dir, u64::MAX, u64::MAX).entries
}

/// Root file systems below `extract`, largest first (by entry count), then by path.
pub fn discover_roots(extract: &Path) -> Vec<RootFound> {
    let mut found = Vec::new();
    let mut queue = std::collections::VecDeque::from([(extract.to_path_buf(), 0usize)]);
    let mut visited = 0usize;
    while let Some((d, depth)) = queue.pop_front() {
        visited += 1;
        if visited > MAX_DIRS {
            break;
        }
        if let Some(reason) = qualifies(&d) {
            let rel = d.strip_prefix(extract).unwrap_or(&d).to_path_buf();
            found.push(RootFound {
                path: if rel.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    rel
                },
                reason,
                entries: count_entries(&d),
            });
            continue;
        }
        if depth >= MAX_DEPTH {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let mut subs: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect();
        subs.sort();
        queue.extend(subs.into_iter().map(|s| (s, depth + 1)));
    }
    found.sort_by(|a, b| b.entries.cmp(&a.entries).then_with(|| a.path.cmp(&b.path)));
    found
}
