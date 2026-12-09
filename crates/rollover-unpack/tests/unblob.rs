//! unblob in the sandbox on hostile inputs built at test time (docs/THREAT-MODEL.md T9):
//! malicious symbolic links, a compression bomb, a file-count bomb and deep nesting.
//!
//! The tests need bubblewrap, unblob and mksquashfs. Without them they pass with a note on
//! standard error, unless `ROLLOVER_REQUIRE_UNBLOB=1` is set (the CI `unpack` job sets
//! it), in which case they fail.

use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rollover_sandbox::{Limits, Sandbox};
use rollover_unpack::{UnpackConfig, unpack};

fn require() -> bool {
    std::env::var_os("ROLLOVER_REQUIRE_UNBLOB").is_some()
}

fn setup() -> Option<Sandbox> {
    let sb = match Sandbox::new(OsStr::new("bwrap"), OsStr::new("prlimit")) {
        Ok(s) => s,
        Err(e) => {
            assert!(!require(), "{e}");
            eprintln!("skipped: {e}");
            return None;
        }
    };
    for tool in ["unblob", "mksquashfs"] {
        if rollover_sandbox::find_executable(OsStr::new(tool)).is_none() {
            assert!(!require(), "{tool} not installed");
            eprintln!("skipped: {tool} not installed");
            return None;
        }
    }
    Some(sb)
}

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("rollover-unblob-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("work")).unwrap();
        Dir(d)
    }
    fn work(&self) -> PathBuf {
        self.0.join("work")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mksquashfs(src: &Path, out: &Path) {
    let st = Command::new("mksquashfs")
        .arg(src)
        .arg(out)
        .args(["-quiet", "-noappend", "-no-progress", "-comp", "gzip"])
        .status()
        .unwrap();
    assert!(st.success());
}

fn cfg(limits: Limits) -> UnpackConfig {
    UnpackConfig {
        limits,
        ..UnpackConfig::default()
    }
}

fn quick() -> Limits {
    Limits {
        wall_time: Duration::from_secs(120),
        ..Limits::default()
    }
}

/// Every symbolic link below `dir` stays inside it when resolved lexically.
fn links_stay_inside(dir: &Path) -> Vec<String> {
    let mut bad = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_symlink() {
                let t = std::fs::read_link(&p).unwrap();
                if t.is_absolute() {
                    bad.push(format!("{} -> {}", p.display(), t.display()));
                    continue;
                }
                let mut depth: i64 = p
                    .parent()
                    .unwrap()
                    .strip_prefix(dir)
                    .unwrap()
                    .components()
                    .count() as i64;
                for c in t.components() {
                    match c {
                        Component::ParentDir => depth -= 1,
                        Component::Normal(_) => depth += 1,
                        _ => {}
                    }
                    if depth < 0 {
                        bad.push(format!("{} -> {}", p.display(), t.display()));
                        break;
                    }
                }
            }
        }
    }
    bad
}

#[test]
fn rootfs_image_with_malicious_links() {
    let Some(sb) = setup() else { return };
    let d = Dir::new("links");
    let root = d.0.join("root");
    for p in ["bin", "lib", "etc", "usr/bin", "usr/share/zoneinfo"] {
        std::fs::create_dir_all(root.join(p)).unwrap();
    }
    std::fs::write(root.join("lib/ld-musl-armhf.so.1"), "loader").unwrap();
    std::fs::write(root.join("etc/hostname"), "test").unwrap();
    symlink("/etc/shadow", root.join("bin/abs")).unwrap();
    symlink(
        "../../../../../../../../etc/passwd",
        root.join("bin/escape"),
    )
    .unwrap();
    symlink("loop2", root.join("bin/loop1")).unwrap();
    symlink("loop1", root.join("bin/loop2")).unwrap();
    symlink("../lib/ld-musl-armhf.so.1", root.join("bin/ok")).unwrap();
    let sq = d.0.join("fs.sqsh");
    mksquashfs(&root, &sq);
    // Pad in front so the file system is a chunk inside a larger image.
    let image = d.0.join("firmware.bin");
    let mut data = vec![0x5au8; 65536];
    data.extend(std::fs::read(&sq).unwrap());
    std::fs::write(&image, &data).unwrap();

    let u = unpack(&image, &d.work(), &sb, &cfg(quick())).unwrap();
    let im = &u.image;
    // The links unblob removes or rewrites are reported as problems.
    assert_eq!(im.extraction.status, "partial", "{:?}", im.extraction);
    assert!(
        im.problems
            .iter()
            .any(|p| p.kind == "MaliciousSymlinkRemoved"
                && p.detail
                    .contains("squashfs_v4_le_extract/bin/escape -> /etc/passwd")),
        "{:?}",
        im.problems
    );
    assert!(im.extractor.starts_with("unblob "));
    assert!(
        im.chunks.iter().any(|c| c.handler.starts_with("squashfs")
            && c.start == 65536
            && c.file.text == "image"),
        "{:?}",
        im.chunks
    );
    assert_eq!(im.roots.len(), 1, "{:?}", im.roots);
    assert!(im.roots[0].reason.contains("ld-musl-armhf.so.1"));
    assert!(
        im.filesystems
            .iter()
            .any(|f| f.offset == 65536 && f.source == "superblock" && f.max_year == Some(2106)),
        "{:?}",
        im.filesystems
    );
    let bad = links_stay_inside(&u.extract_dir);
    assert!(
        bad.is_empty(),
        "links escaping the extraction directory: {bad:?}"
    );
    // The legitimate link survives.
    let r = u.extract_dir.join(&im.roots[0].path.text);
    assert_eq!(
        std::fs::read_link(r.join("bin/ok")).unwrap(),
        Path::new("../lib/ld-musl-armhf.so.1")
    );
}

#[test]
fn compression_bomb_stays_inside_the_size_limit() {
    let Some(sb) = setup() else { return };
    let d = Dir::new("gzbomb");
    // 2 GiB of zeros, about 2 MiB compressed.
    let image = d.0.join("bomb.gz");
    let f = std::fs::File::create(&image).unwrap();
    let mut gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..2048 {
        gz.write_all(&zeros).unwrap();
    }
    gz.finish().unwrap();
    let limits = Limits {
        output_bytes: 64 << 20,
        file_size: 48 << 20,
        ..quick()
    };
    let u = unpack(&image, &d.work(), &sb, &cfg(limits)).unwrap();
    let e = &u.image.extraction;
    // Either the per-file limit stops the decompressor (unblob reports the failed
    // command and carries on: a partial extraction) or the watchdog stops the sandbox.
    assert!(e.status == "limit" || e.status == "partial", "{e:?}");
    if e.status == "partial" {
        assert!(
            u.image
                .problems
                .iter()
                .any(|p| p.detail.contains("file-size limit")),
            "{:?}",
            u.image.problems
        );
    }
    assert!(e.output_bytes <= (64 << 20) + (48 << 20), "{e:?}");
    let biggest = walk_sizes(&d.work()).into_iter().max().unwrap_or(0);
    assert!(
        biggest <= 48 << 20,
        "a file of {biggest} bytes passed the file-size limit"
    );
}

fn walk_sizes(dir: &Path) -> Vec<u64> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                out.push(e.metadata().unwrap().len());
            }
        }
    }
    out
}

#[test]
fn file_count_bomb_stays_inside_the_entry_limit() {
    let Some(sb) = setup() else { return };
    let d = Dir::new("countbomb");
    let root = d.0.join("root");
    std::fs::create_dir_all(&root).unwrap();
    for i in 0..200 {
        let sub = root.join(format!("d{i}"));
        std::fs::create_dir(&sub).unwrap();
        for j in 0..100 {
            std::fs::File::create(sub.join(format!("f{j}"))).unwrap();
        }
    }
    let image = d.0.join("many.sqsh");
    mksquashfs(&root, &image);
    let limits = Limits {
        output_entries: 5_000,
        ..quick()
    };
    let u = unpack(&image, &d.work(), &sb, &cfg(limits)).unwrap();
    let e = &u.image.extraction;
    assert_eq!(e.status, "limit", "{e:?}");
    assert!(e.detail.contains("entry limit"), "{e:?}");
    // 20,200 entries in the image; the watchdog polls every 100 ms.
    assert!(e.output_entries < 20_200, "{e:?}");
}

#[test]
fn nesting_stops_at_the_depth_limit() {
    let Some(sb) = setup() else { return };
    let d = Dir::new("nest");
    let mut data = b"innermost payload\n".repeat(64);
    for _ in 0..8 {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&data).unwrap();
        data = gz.finish().unwrap();
    }
    let image = d.0.join("nested.gz");
    std::fs::write(&image, &data).unwrap();
    let c = UnpackConfig {
        depth: 3,
        ..cfg(quick())
    };
    let u = unpack(&image, &d.work(), &sb, &c).unwrap();
    assert_eq!(
        u.image.extraction.status, "complete",
        "{:?}",
        u.image.extraction
    );
    let gz_chunks = u
        .image
        .chunks
        .iter()
        .filter(|c| c.handler == "gzip")
        .count();
    assert!(
        (1..=3).contains(&gz_chunks),
        "{gz_chunks} gzip layers extracted: {:?}",
        u.image.chunks
    );
}

#[test]
fn work_directory_must_be_empty() {
    let Some(sb) = setup() else { return };
    let d = Dir::new("notempty");
    std::fs::write(d.work().join("x"), "x").unwrap();
    std::fs::write(d.0.join("img"), "x").unwrap();
    assert!(unpack(&d.0.join("img"), &d.work(), &sb, &cfg(quick())).is_err());
}

#[test]
fn missing_unblob_is_reported() {
    let Some(sb) = setup() else { return };
    let d = Dir::new("nounblob");
    std::fs::write(d.0.join("img"), "x").unwrap();
    let c = UnpackConfig {
        unblob: "/nonexistent/unblob".into(),
        ..cfg(quick())
    };
    let e = unpack(&d.0.join("img"), &d.work(), &sb, &c).unwrap_err();
    assert!(e.to_string().contains("not found"), "{e}");
}
