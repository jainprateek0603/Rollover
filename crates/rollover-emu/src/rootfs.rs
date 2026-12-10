//! The throwaway copy of the root file system that probes run in, and path lookups inside
//! a root that never leave it (docs/THREAT-MODEL.md T3, T10).

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// Limits of the copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyLimits {
    pub max_bytes: u64,
    pub max_entries: u64,
}

impl Default for CopyLimits {
    fn default() -> Self {
        Self {
            max_bytes: 2 << 30,
            max_entries: 200_000,
        }
    }
}

/// What was copied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopyStats {
    pub bytes: u64,
    pub entries: u64,
    /// Devices, FIFOs and sockets, which are not copied.
    pub skipped_special: u64,
}

/// Copies `src` to the new directory `dst` without following symbolic links: directories,
/// regular files (permission bits without set-user-ID, set-group-ID and sticky) and
/// symbolic links (targets copied verbatim). Special files are skipped. Fails when a
/// limit is passed.
pub fn copy_tree(src: &Path, dst: &Path, limits: CopyLimits) -> io::Result<CopyStats> {
    let mut st = CopyStats::default();
    std::fs::create_dir(dst)?;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((s, d)) = stack.pop() {
        for e in std::fs::read_dir(&s)? {
            let e = e?;
            st.entries += 1;
            if st.entries > limits.max_entries {
                return Err(io::Error::other(format!(
                    "root file system has more than {} entries",
                    limits.max_entries
                )));
            }
            let from = e.path();
            let to = d.join(e.file_name());
            let meta = std::fs::symlink_metadata(&from)?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                std::os::unix::fs::symlink(std::fs::read_link(&from)?, &to)?;
            } else if ft.is_dir() {
                std::fs::create_dir(&to)?;
                stack.push((from, to.clone()));
                let mode = (meta.permissions().mode() & 0o777) | 0o700;
                std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode))?;
            } else if ft.is_file() {
                st.bytes = st.bytes.saturating_add(meta.len());
                if st.bytes > limits.max_bytes {
                    return Err(io::Error::other(format!(
                        "root file system is larger than {} bytes",
                        limits.max_bytes
                    )));
                }
                std::fs::copy(&from, &to)?;
                let mode = (meta.permissions().mode() & 0o777) | 0o600;
                std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode))?;
            } else {
                st.skipped_special += 1;
            }
        }
    }
    Ok(st)
}

/// Changes the owner of every entry below and including `dir` (symbolic links
/// themselves, not their targets).
pub fn chown_tree(dir: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    std::os::unix::fs::lchown(dir, Some(uid), Some(gid))?;
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)? {
            let p = e?.path();
            std::os::unix::fs::lchown(&p, Some(uid), Some(gid))?;
            if std::fs::symlink_metadata(&p)?.is_dir() {
                stack.push(p);
            }
        }
    }
    Ok(())
}

/// Resolves a guest path inside `root` the way the guest would see it, following
/// symbolic links but never leaving the root (absolute targets are taken relative to
/// the root, `..` stops at the root). Returns the guest path of the final file.
pub fn resolve(root: &Path, guest: &Path) -> Option<PathBuf> {
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    let mut pending: Vec<std::ffi::OsString> = components(guest).into_iter().rev().collect();
    let mut links = 0;
    while let Some(c) = pending.pop() {
        if c == ".." {
            parts.pop();
            continue;
        }
        let mut host = root.to_path_buf();
        host.extend(&parts);
        host.push(&c);
        let meta = std::fs::symlink_metadata(&host).ok()?;
        if meta.file_type().is_symlink() {
            links += 1;
            if links > 40 {
                return None;
            }
            let target = std::fs::read_link(&host).ok()?;
            if target.is_absolute() {
                parts.clear();
            }
            for t in components(&target).into_iter().rev() {
                pending.push(t);
            }
        } else {
            parts.push(c);
        }
    }
    let mut out = PathBuf::from("/");
    out.extend(&parts);
    Some(out)
}

fn components(p: &Path) -> Vec<std::ffi::OsString> {
    p.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect()
}

/// Host path of a guest path inside `root` (no resolution).
pub fn host_path(root: &Path, guest: &Path) -> PathBuf {
    let mut p = root.to_path_buf();
    p.extend(components(guest).iter().filter(|c| *c != ".."));
    p
}

/// The directories searched for tools, in order.
pub const TOOL_DIRS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin"];

/// A tool found in the root: the guest path of the program to run and the `argv[0]` to
/// give it (the applet name when the tool is a link to a multi-call binary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tool {
    pub program: PathBuf,
    pub argv0: String,
}

/// Finds a tool by name in [`TOOL_DIRS`]; the result is a regular file inside the root.
pub fn find_tool(root: &Path, name: &str) -> Option<Tool> {
    for d in TOOL_DIRS {
        let guest = Path::new(d).join(name);
        let Some(real) = resolve(root, &guest) else {
            continue;
        };
        let host = host_path(root, &real);
        if std::fs::symlink_metadata(&host).is_ok_and(|m| m.is_file()) {
            return Some(Tool {
                program: real,
                argv0: name.to_owned(),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rollover-emu-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn resolve_stays_inside_the_root() {
        let r = tmp("resolve");
        std::fs::create_dir_all(r.join("bin")).unwrap();
        std::fs::write(r.join("bin/busybox"), b"x").unwrap();
        std::os::unix::fs::symlink("busybox", r.join("bin/date")).unwrap();
        std::os::unix::fs::symlink("/bin/busybox", r.join("bin/touch")).unwrap();
        std::os::unix::fs::symlink("../../../../etc/passwd", r.join("bin/evil")).unwrap();
        std::os::unix::fs::symlink("loop", r.join("bin/loop")).unwrap();
        assert_eq!(
            resolve(&r, Path::new("/bin/date")),
            Some(PathBuf::from("/bin/busybox"))
        );
        assert_eq!(
            find_tool(&r, "touch"),
            Some(Tool {
                program: "/bin/busybox".into(),
                argv0: "touch".into()
            })
        );
        // ../../etc/passwd clamps at the root: /etc/passwd inside it, which is missing.
        assert_eq!(resolve(&r, Path::new("/bin/evil")), None);
        assert_eq!(resolve(&r, Path::new("/bin/loop")), None);
        assert_eq!(find_tool(&r, "stat"), None);
        std::fs::remove_dir_all(&r).unwrap();
    }

    #[test]
    fn copy_skips_specials_and_keeps_links() {
        let r = tmp("copysrc");
        std::fs::create_dir_all(r.join("a")).unwrap();
        std::fs::write(r.join("a/f"), vec![0u8; 100]).unwrap();
        std::fs::set_permissions(r.join("a/f"), std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::os::unix::fs::symlink("/etc/shadow", r.join("link")).unwrap();
        let dst = tmp("copydst").join("root");
        let st = copy_tree(&r, &dst, CopyLimits::default()).unwrap();
        assert_eq!(st.bytes, 100);
        assert_eq!(
            std::fs::read_link(dst.join("link")).unwrap(),
            Path::new("/etc/shadow")
        );
        let mode = std::fs::metadata(dst.join("a/f"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755);
        let small = CopyLimits {
            max_bytes: 10,
            max_entries: 100,
        };
        assert!(copy_tree(&r, &dst.with_file_name("again"), small).is_err());
        std::fs::remove_dir_all(&r).unwrap();
        std::fs::remove_dir_all(dst.parent().unwrap()).unwrap();
    }
}
