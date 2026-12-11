use super::*;
use std::os::unix::fs::symlink;

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("rollover-unpack-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const REPORT: &str = r#"[
 {"task": {"path": "/in/image", "depth": 0, "blob_id": "", "is_multi_file": false},
  "reports": [
   {"path": "/in/image", "size": 8192, "is_dir": false, "is_file": true, "is_link": false, "link_target": null, "__typename__": "StatReport"},
   {"carve_dir": "/out/extract/image_extract", "__typename__": "CarveDirectoryReport"},
   {"id": "2:2", "start_offset": 0, "end_offset": 4096, "size": 4096, "randomness": null, "__typename__": "UnknownChunkReport"},
   {"id": "2:1", "handler_name": "squashfs_v4_le", "extraction_reports": [
      {"severity": "WARNING", "command": "sasquatch -f x", "stdout": "", "stderr": "\u001b[31mboom", "exit_code": 1, "__typename__": "ExtractCommandFailedReport"}
    ], "metadata_reports": [], "start_offset": 4096, "end_offset": 8192, "size": 4096, "__typename__": "ChunkReport"}
  ], "subtasks": []},
 {"task": {"path": "/out/extract/image_extract/4096-8192.squashfs_v4_le_extract/bin/evil", "depth": 1, "blob_id": "2:1", "is_multi_file": false},
  "reports": [
   {"severity": "WARNING", "link": "bin/evil", "target": "../../../../etc/shadow", "__typename__": "MaliciousSymlinkRemoved"},
   {"problem": "Potential path traversal through symlink", "resolution": "Skipped.", "path": "/out/extract/x", "link_path": "y", "__typename__": "LinkExtractionProblem"}
  ], "subtasks": []}
]"#;

#[test]
fn report_chunks_unknown_and_problems() {
    let r = parse_report(REPORT.as_bytes()).unwrap();
    assert_eq!(r.chunks.len(), 1);
    let c = &r.chunks[0];
    assert_eq!(
        (c.file.text.as_str(), c.start, c.end, c.handler.as_str()),
        ("image", 4096, 8192, "squashfs_v4_le")
    );
    assert_eq!(r.unknown.len(), 1);
    assert_eq!(r.unknown[0].end, 4096);
    let kinds: Vec<&str> = r.problems.iter().map(|p| p.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "ExtractCommandFailedReport",
            "LinkExtractionProblem",
            "MaliciousSymlinkRemoved"
        ]
    );
    let failed = &r.problems[0];
    assert!(failed.detail.contains("exit code 1"), "{}", failed.detail);
    let mal = &r.problems[2];
    assert_eq!(
        mal.file.text,
        "image_extract/4096-8192.squashfs_v4_le_extract/bin/evil"
    );
    assert!(mal.detail.contains("-> ../../../../etc/shadow"));
    assert!(
        r.problems[1].detail.contains("path x"),
        "{}",
        r.problems[1].detail
    );
}

#[test]
fn report_errors_are_contained() {
    assert!(parse_report(b"{").is_err());
    assert!(parse_report(b"{}").is_err());
    assert_eq!(parse_report(b"[]").unwrap().chunks.len(), 0);
    let d = Dir::new("rep");
    let r = report::read_report(&d.0.join("missing.json"));
    assert_eq!(r.error.as_deref(), Some("unblob wrote no report"));
    std::fs::write(d.0.join("bad.json"), "[{\"task\": 3}]").unwrap();
    assert!(report::read_report(&d.0.join("bad.json")).error.is_some());
}

#[test]
fn report_paths_are_mapped() {
    assert_eq!(report_path("/in/image").text, "image");
    assert_eq!(report_path("/out/extract/a/b").text, "a/b");
    assert_eq!(report_path("/elsewhere").text, "/elsewhere");
}

fn mkroot(base: &Path, rel: &str, loader: Option<&str>) -> PathBuf {
    let r = base.join(rel);
    for d in ["bin", "lib", "etc", "usr/bin"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    if let Some(l) = loader {
        std::fs::write(r.join("lib").join(l), "x").unwrap();
    }
    r
}

#[test]
fn discovery_finds_roots_and_stops_inside_them() {
    let d = Dir::new("disc");
    let big = mkroot(
        &d.0,
        "image_extract/1-2.squashfs_v4_le_extract",
        Some("ld-musl-armhf.so.1"),
    );
    for i in 0..5 {
        std::fs::write(big.join(format!("bin/f{i}")), "x").unwrap();
    }
    // A nested root inside a root is not reported separately.
    mkroot(&big, "usr/share/chroot", Some("ld-linux.so.3"));
    // A second, smaller root with BusyBox only.
    let small = mkroot(&d.0, "image_extract/9-10.jffs2_extract", None);
    std::fs::write(small.join("bin/busybox"), "x").unwrap();
    // Not a root: top-level directories but no loader or BusyBox.
    mkroot(&d.0, "other", None);
    // A symlinked lib is not followed.
    let sl = d.0.join("linked");
    std::fs::create_dir_all(sl.join("bin")).unwrap();
    std::fs::create_dir_all(sl.join("etc")).unwrap();
    symlink("/usr/lib", sl.join("lib")).unwrap();
    let roots = discover_roots(&d.0);
    let paths: Vec<String> = roots.iter().map(|r| r.path.display().to_string()).collect();
    assert_eq!(
        paths,
        [
            "image_extract/1-2.squashfs_v4_le_extract",
            "image_extract/9-10.jffs2_extract"
        ]
    );
    assert!(
        roots[0].reason.contains("loader lib/ld-musl-armhf.so.1"),
        "{}",
        roots[0].reason
    );
    assert!(roots[1].reason.contains("bin/busybox"));
    assert!(roots[0].entries > roots[1].entries);
}

#[test]
fn discovery_of_android_and_of_the_top_directory() {
    let d = Dir::new("android");
    let sys = d.0.join("x/system");
    std::fs::create_dir_all(sys.join("lib")).unwrap();
    std::fs::write(sys.join("build.prop"), "ro.build.version.release=7\n").unwrap();
    let roots = discover_roots(&d.0);
    assert_eq!(roots.len(), 1);
    assert!(roots[0].reason.starts_with("Android"));
    let t = Dir::new("top");
    mkroot(&t.0, "", Some("ld-linux-armhf.so.3"));
    assert_eq!(discover_roots(&t.0)[0].path, PathBuf::from("."));
}

#[test]
fn filesystems_from_superblocks_and_handlers() {
    let d = Dir::new("fs");
    let image = d.0.join("image.bin");
    let mut data = vec![0u8; 3 * 4096];
    // ext2 with 128-byte inodes at offset 4096.
    let sb = 4096 + 1024;
    data[sb..sb + 4].copy_from_slice(&16u32.to_le_bytes());
    data[sb + 0x38..sb + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    data[sb + 0x4C..sb + 0x50].copy_from_slice(&1u32.to_le_bytes());
    data[sb + 0x58..sb + 0x5A].copy_from_slice(&128u16.to_le_bytes());
    std::fs::write(&image, &data).unwrap();
    let extract = d.0.join("extract");
    std::fs::create_dir_all(&extract).unwrap();
    let chunk = |start, handler: &str| rollover_model::Chunk {
        file: PathText::from_bytes(b"image"),
        start,
        end: start + 4096,
        handler: handler.into(),
    };
    let fs = find_filesystems(
        &image,
        &extract,
        &[chunk(4096, "extfs"), chunk(8192, "jffs2_new")],
        &[chunk(0, "unknown")],
    );
    assert_eq!(fs.len(), 2, "{fs:?}");
    assert_eq!(
        (fs[0].kind, fs[0].offset, fs[0].inode_size),
        (rollover_model::FsKind::Ext2, 4096, Some(128))
    );
    assert_eq!(fs[0].source, "superblock");
    assert_eq!(
        (fs[1].kind, fs[1].max_year),
        (rollover_model::FsKind::Jffs2, Some(2106))
    );
    assert_eq!(fs[1].source, "unblob handler jffs2_new");
}

#[test]
fn chunk_files_outside_the_extraction_directory_are_not_read() {
    let d = Dir::new("trav");
    let extract = d.0.join("extract");
    std::fs::create_dir_all(&extract).unwrap();
    for bad in ["../secret", "/etc/passwd", "a/../../b"] {
        assert!(
            host_path(
                &d.0.join("img"),
                &extract,
                &PathText::from_bytes(bad.as_bytes())
            )
            .is_none(),
            "{bad}"
        );
    }
    // A directory symlink left in the extraction (escaping) is not read through.
    std::os::unix::fs::symlink("/etc", extract.join("etc")).unwrap();
    std::fs::create_dir_all(extract.join("real")).unwrap();
    let rel = |s: &str| PathText::from_bytes(s.as_bytes());
    assert!(host_path(&d.0.join("img"), &extract, &rel("etc/passwd")).is_none());
    assert_eq!(
        host_path(&d.0.join("img"), &extract, &rel("real/f")),
        Some(extract.join("real/f"))
    );
}

#[test]
fn kernels_outside_roots_with_config() {
    let d = Dir::new("kern");
    let image = d.0.join("image.bin");
    std::fs::write(&image, b"no kernel here").unwrap();
    let extract = d.0.join("extract");
    let root = mkroot(&extract, "r", Some("ld-musl-armhf.so.1"));
    // A banner inside the root is ignored (a userland copy, not the kernel).
    std::fs::write(
        root.join("bin/uname"),
        b"\0Linux version 9.9.9 (x@y) (gcc) #1\0",
    )
    .unwrap();
    let kdir = extract.join("k_extract");
    std::fs::create_dir_all(&kdir).unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(
        &mut gz,
        b"# CONFIG_64BIT is not set\n# CONFIG_COMPAT_32BIT_TIME is not set\n",
    )
    .unwrap();
    let mut k = b"\0Linux version 5.4.238 (builder@buildhost) (arm-openwrt-linux-muslgnueabi-gcc (OpenWrt GCC 8.4.0) 8.4.0, GNU ld 2.34) #0 SMP\0IKCFG_ST".to_vec();
    k.extend_from_slice(&gz.finish().unwrap());
    k.extend_from_slice(b"IKCFG_ED");
    std::fs::write(kdir.join("lzma.uncompressed"), &k).unwrap();
    std::fs::write(kdir.join("copy"), &k).unwrap();
    let ks = find_kernels(&image, &extract, &[root]);
    assert_eq!(ks.len(), 1, "{ks:?}");
    let k = &ks[0];
    assert_eq!(k.version, "5.4.238");
    assert_eq!(k.path.text, "k_extract/copy");
    assert_eq!(k.class, Some(rollover_model::ElfClass::Elf32));
    assert_eq!(
        k.class_from.as_deref(),
        Some("embedded configuration (CONFIG_64BIT)")
    );
    assert_eq!(k.config.as_ref().unwrap().compat_32bit_time, Some(false));
}

#[test]
fn tool_binds_cover_a_virtual_environment() {
    let d = Dir::new("venv");
    let venv = d.0.join("venv");
    std::fs::create_dir_all(venv.join("bin")).unwrap();
    std::fs::write(venv.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    let exe = venv.join("bin/unblob");
    std::fs::write(
        &exe,
        format!("#!{}/bin/python3\nimport x\n", venv.display()),
    )
    .unwrap();
    let (binds, bin) = tool_binds(&exe);
    let venv_real = std::fs::canonicalize(&venv).unwrap();
    assert!(
        binds.iter().any(|b| b == &venv_real || b == &venv),
        "{binds:?}"
    );
    assert_eq!(bin.as_deref(), Some(venv.join("bin").as_path()));
    let (binds, _) = tool_binds(Path::new("/usr/bin/true"));
    assert!(binds.is_empty(), "{binds:?}");
}

#[test]
fn nested_extractions_are_moved_aside() {
    let d = Dir::new("nested");
    let root = d.0.join("root");
    std::fs::create_dir_all(root.join("usr/bin/prog_extract/0-10.elf32")).unwrap();
    std::fs::write(root.join("usr/bin/prog"), "elf").unwrap();
    // No sibling file: a real directory that happens to end in _extract stays.
    std::fs::create_dir_all(root.join("opt/data_extract")).unwrap();
    // A sibling that is a symlink does not count.
    std::fs::create_dir_all(root.join("lib/link_extract")).unwrap();
    symlink("/etc/passwd", root.join("lib/link")).unwrap();
    let aside = d.0.join("nested");
    let moved = detach_nested(&root, &aside).unwrap();
    assert_eq!(moved, [PathBuf::from("usr/bin/prog_extract")]);
    assert!(!root.join("usr/bin/prog_extract").exists());
    assert!(aside.join("usr/bin/prog_extract/0-10.elf32").is_dir());
    assert!(root.join("opt/data_extract").is_dir());
    assert!(root.join("lib/link_extract").is_dir());
}
