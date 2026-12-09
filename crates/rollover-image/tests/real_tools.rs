//! The parsers against files made by the real tools, when they are installed (each test
//! passes with a note on standard error otherwise): mkfs.ext4, mkfs.xfs, mksquashfs, and
//! the host's BusyBox, mke2fs and gpsd binaries compared with their own version output.

use std::path::{Path, PathBuf};
use std::process::Command;

use rollover_image::{busybox_version, gpsd_version, mke2fs_version, superblock};
use rollover_model::FsKind;

fn tool(name: &str) -> Option<PathBuf> {
    for d in ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
        let p = Path::new(d).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    eprintln!("skipped: {name} not installed");
    None
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rollover-img-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn head(path: &Path) -> Vec<u8> {
    let mut d = std::fs::read(path).unwrap();
    d.truncate(rollover_image::SUPERBLOCK_BYTES);
    d
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn ext4_inode_sizes() {
    let Some(mkfs) = tool("mkfs.ext4") else {
        return;
    };
    let d = scratch("ext");
    for (inode, year) in [(128u16, 2038u16), (256, 2446)] {
        let f = d.join(format!("i{inode}.img"));
        std::fs::write(&f, vec![0u8; 8 << 20]).unwrap();
        run(Command::new(&mkfs)
            .args(["-q", "-F", "-I", &inode.to_string()])
            .arg(&f));
        let s = superblock(&head(&f)).unwrap();
        assert_eq!(
            (s.kind, s.inode_size, s.max_year),
            (FsKind::Ext4, Some(inode), Some(year))
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn xfs_bigtime_flag() {
    let Some(mkfs) = tool("mkfs.xfs") else { return };
    let d = scratch("xfs");
    for (flag, want) in [("bigtime=0", false), ("bigtime=1", true)] {
        let f = d.join(format!("{flag}.img"));
        let file = std::fs::File::create(&f).unwrap();
        file.set_len(320 << 20).unwrap(); // sparse; mkfs.xfs needs 300 MiB
        drop(file);
        run(Command::new(&mkfs).args(["-q", "-f", "-m", flag]).arg(&f));
        let s = superblock(&head(&f)).unwrap();
        assert_eq!((s.kind, s.bigtime), (FsKind::Xfs, Some(want)), "{flag}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn squashfs_from_mksquashfs() {
    let Some(mk) = tool("mksquashfs") else { return };
    let d = scratch("sqfs");
    std::fs::create_dir_all(d.join("root/etc")).unwrap();
    std::fs::write(d.join("root/etc/x"), "x").unwrap();
    let f = d.join("fs.sqsh");
    run(Command::new(&mk)
        .arg(d.join("root"))
        .arg(&f)
        .args(["-quiet", "-noappend"]));
    let s = superblock(&head(&f)).unwrap();
    assert_eq!((s.kind, s.max_year), (FsKind::Squashfs, Some(2106)));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn host_busybox_version() {
    let Some(bb) = tool("busybox") else { return };
    let out = Command::new(&bb).output().unwrap();
    let first = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    let v = busybox_version(&std::fs::read(&bb).unwrap()).unwrap();
    assert!(
        first.starts_with(&format!("BusyBox v{} ", v.version)),
        "{first} vs {v:?}"
    );
}

#[test]
fn host_mke2fs_version() {
    let Some(m) = tool("mke2fs") else { return };
    let out = Command::new(&m).arg("-V").output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    let v = mke2fs_version(&std::fs::read(&m).unwrap()).unwrap();
    assert!(
        text.starts_with(&format!("mke2fs {} (", v.version)),
        "{text} vs {v:?}"
    );
}

#[test]
fn host_gpsd_version() {
    let Some(g) = tool("gpsd") else { return };
    let out = Command::new(&g).arg("-V").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let v = gpsd_version(&std::fs::read(&g).unwrap()).unwrap();
    assert!(
        text.contains(&format!(": {} (revision", v.version)),
        "{text} vs {v:?}"
    );
}
