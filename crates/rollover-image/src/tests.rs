use super::*;
use std::io::Write;

const OPENWRT_BANNER: &[u8] = b"\0\0Linux version 5.10.176 (builder@buildhost) (arm-openwrt-linux-muslgnueabi-gcc (OpenWrt GCC 11.2.0 r19803-9a599fee93) 11.2.0, GNU ld (GNU Binutils) 2.37) #0 SMP Thu Apr 27 20:28:15 2023\n\0";

#[test]
fn banner_with_triplet() {
    let mut data = b"Linux version %s (%s)\n\0".to_vec();
    data.extend_from_slice(OPENWRT_BANNER);
    let b = kernel_banner(&data).unwrap();
    assert_eq!(b.version, "5.10.176");
    assert_eq!(
        b.compiler.as_deref(),
        Some("arm-openwrt-linux-muslgnueabi-gcc")
    );
    assert_eq!(b.offset, 25);
    assert!(b.text.ends_with("2023"));
    assert_eq!(
        class_from_compiler(b.compiler.as_deref().unwrap()),
        Some(ElfClass::Elf32)
    );
}

#[test]
fn banner_with_native_gcc_has_no_class() {
    let data = b"Linux version 6.8.0-49-generic (buildd@lcy02-amd64-103) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld 2.42) #49-Ubuntu SMP\0";
    let b = kernel_banner(data).unwrap();
    assert_eq!(b.version, "6.8.0-49-generic");
    assert_eq!(
        class_from_compiler(b.compiler.as_deref().unwrap()),
        Some(ElfClass::Elf64)
    );
    let plain = b"Linux version 4.4.1 (root@x) (gcc version 5.3.0 (GCC) ) #1\0";
    let b = kernel_banner(plain).unwrap();
    assert_eq!(b.compiler.as_deref(), Some("gcc"));
    assert_eq!(class_from_compiler("gcc"), None);
}

#[test]
fn compiler_classes() {
    for (c, want) in [
        ("mipsel-openwrt-linux-musl-gcc", Some(ElfClass::Elf32)),
        ("aarch64-openwrt-linux-musl-gcc", Some(ElfClass::Elf64)),
        ("i486-openwrt-linux-musl-gcc", Some(ElfClass::Elf32)),
        ("armv7a-linux-gnueabihf-gcc", Some(ElfClass::Elf32)),
        ("riscv64-linux-gnu-gcc", Some(ElfClass::Elf64)),
        ("powerpc-linux-gnu-gcc", Some(ElfClass::Elf32)),
        ("vax-unknown-gcc", None),
    ] {
        assert_eq!(class_from_compiler(c), want, "{c}");
    }
}

#[test]
fn no_banner_in_noise() {
    assert!(kernel_banner(b"Linux version \0Linux version x.y").is_none());
    assert!(kernel_banner(b"").is_none());
    assert!(kernel_banner(b"Linux version 5").is_none());
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn ikconfig_roundtrip() {
    let cfg = "CONFIG_ARM=y\n# CONFIG_64BIT is not set\n# CONFIG_COMPAT_32BIT_TIME is not set\n";
    let mut img = vec![0u8; 100];
    img.extend_from_slice(b"IKCFG_ST");
    img.extend_from_slice(&gzip(cfg.as_bytes()));
    img.extend_from_slice(b"IKCFG_ED");
    let text = ikconfig(&img).unwrap();
    assert_eq!(text, cfg);
    let c = kernel_config(&text);
    assert!(!c.sixty_four_bit);
    assert_eq!(c.compat_32bit_time, Some(false));
    let c = kernel_config("CONFIG_64BIT=y\nCONFIG_COMPAT_32BIT_TIME=y\n");
    assert!(c.sixty_four_bit);
    assert_eq!(c.compat_32bit_time, Some(true));
    assert_eq!(kernel_config("").compat_32bit_time, None);
}

#[test]
fn ikconfig_is_capped_and_tolerates_garbage() {
    let big = vec![b'#'; MAX_IKCONFIG * 3];
    let mut img = b"IKCFG_ST".to_vec();
    img.extend_from_slice(&gzip(&big));
    assert_eq!(ikconfig(&img).unwrap().len(), MAX_IKCONFIG);
    let mut bad = b"IKCFG_ST\x1f\x8b".to_vec();
    bad.extend_from_slice(&[0xff; 64]);
    assert!(ikconfig(&bad).is_none());
    assert!(ikconfig(b"IKCFG_ST").is_none());
}

fn ext_image(rev: u32, inode: u16, compat: u32, incompat: u32, ro: u32) -> Vec<u8> {
    let mut d = vec![0u8; 2048];
    let sb = &mut d[1024..];
    sb[0..4].copy_from_slice(&64u32.to_le_bytes());
    sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4096-byte blocks
    sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[0x4C..0x50].copy_from_slice(&rev.to_le_bytes());
    sb[0x58..0x5A].copy_from_slice(&inode.to_le_bytes());
    sb[0x5C..0x60].copy_from_slice(&compat.to_le_bytes());
    sb[0x60..0x64].copy_from_slice(&incompat.to_le_bytes());
    sb[0x64..0x68].copy_from_slice(&ro.to_le_bytes());
    sb[0x15C..0x15E].copy_from_slice(&32u16.to_le_bytes());
    d
}

#[test]
fn ext_variants() {
    let s = superblock(&ext_image(1, 128, 0, 0, 0)).unwrap();
    assert_eq!(
        (s.kind, s.inode_size, s.max_year),
        (FsKind::Ext2, Some(128), Some(2038))
    );
    let s = superblock(&ext_image(1, 128, 0x4, 0, 0)).unwrap();
    assert_eq!(s.kind, FsKind::Ext3);
    let s = superblock(&ext_image(1, 256, 0x4, 0x40 | 0x200, 0x40)).unwrap();
    assert_eq!(
        (s.kind, s.inode_size, s.max_year),
        (FsKind::Ext4, Some(256), Some(2446))
    );
    assert!(s.detail.contains("256-byte inodes"), "{}", s.detail);
    // Revision 0 has fixed 128-byte inodes whatever the field says.
    let s = superblock(&ext_image(0, 0, 0, 0, 0)).unwrap();
    assert_eq!(s.inode_size, Some(128));
    // Implausible values are rejected.
    assert!(superblock(&ext_image(1, 100, 0, 0, 0)).is_none());
    assert!(superblock(&ext_image(1, 8192, 0, 0, 0)).is_none());
    assert!(superblock(&ext_image(7, 128, 0, 0, 0)).is_none());
    assert!(superblock(&ext_image(1, 128, 0, 0, 0)[..1500]).is_none());
}

fn xfs_image(version: u16, incompat: u32) -> Vec<u8> {
    let mut d = vec![0u8; 512];
    d[0..4].copy_from_slice(b"XFSB");
    d[4..8].copy_from_slice(&4096u32.to_be_bytes());
    d[100..102].copy_from_slice(&(0xB4A0 | version).to_be_bytes());
    d[216..220].copy_from_slice(&incompat.to_be_bytes());
    d
}

#[test]
fn xfs_bigtime() {
    let s = superblock(&xfs_image(5, 0x1 | 0x8)).unwrap();
    assert_eq!(
        (s.kind, s.bigtime, s.max_year),
        (FsKind::Xfs, Some(true), Some(2486))
    );
    let s = superblock(&xfs_image(5, 0x1)).unwrap();
    assert_eq!((s.bigtime, s.max_year), (Some(false), Some(2038)));
    let s = superblock(&xfs_image(4, 0x8)).unwrap();
    assert_eq!(s.bigtime, Some(false));
    assert!(superblock(&xfs_image(3, 0)).is_none());
}

#[test]
fn squashfs_header() {
    let mut d = vec![0u8; 96];
    d[0..4].copy_from_slice(b"hsqs");
    d[28..30].copy_from_slice(&4u16.to_le_bytes());
    let s = superblock(&d).unwrap();
    assert_eq!((s.kind, s.max_year), (FsKind::Squashfs, Some(2106)));
    d[28..30].copy_from_slice(&9u16.to_le_bytes());
    assert!(superblock(&d).is_none());
}

#[test]
fn handler_names() {
    assert_eq!(
        handler_filesystem("squashfs_v4_le"),
        Some((FsKind::Squashfs, 2106))
    );
    assert_eq!(handler_filesystem("jffs2_new"), Some((FsKind::Jffs2, 2106)));
    assert_eq!(handler_filesystem("fat"), Some((FsKind::Fat, 2107)));
    assert_eq!(handler_filesystem("uimage"), None);
}

#[test]
fn tzif_versions() {
    assert_eq!(tzif_version(b"TZif\0rest"), Some(1));
    assert_eq!(tzif_version(b"TZif2"), Some(2));
    assert_eq!(tzif_version(b"TZif4"), Some(4));
    assert_eq!(tzif_version(b"TZif"), None);
    assert_eq!(tzif_version(b"TZifx"), None);
    assert_eq!(tzif_version(b"\x7fELF\x01"), None);
}

#[test]
fn busybox_banner_and_applets() {
    let data = b"\0[\0[[\0acpid\0nslookup\0ntpd\0od\0\0BusyBox v1.33.2 (2023-04-17 13:03:33 UTC)\0";
    let v = busybox_version(data).unwrap();
    assert_eq!(v.version, "1.33.2");
    assert!(busybox_has_applet(data, "ntpd"));
    assert!(!busybox_has_applet(data, "ntp"));
    assert!(!busybox_has_applet(data, "telnetd"));
    assert_eq!(
        busybox_version(b"BusyBox v1.37.0.git (x)").unwrap().version,
        "1.37.0.git"
    );
    assert!(busybox_version(b"BusyBox v%s").is_none());
}

#[test]
fn gpsd_needs_marker_and_takes_nearest_version() {
    let ok = b"\0%s: %s (revision %s)\n\x003.22\0gpsd\0";
    assert_eq!(gpsd_version(ok).unwrap().version, "3.22");
    let two = b"\x003.04\0xxxxxxxxxxxxxxxxxxxxxx\0%s: %s (revision %s)\n\x003.22\0";
    assert_eq!(gpsd_version(two).unwrap().version, "3.22");
    let mut far = b"\0%s: %s (revision %s)\n\0".to_vec();
    far.extend(std::iter::repeat_n(b'x', 5000));
    far.extend_from_slice(b"\x003.22\0");
    assert!(gpsd_version(&far).is_none());
    assert!(gpsd_version(b"\x003.22\0").is_none());
    // A tail of a longer string does not count.
    let tail = b"\0%s: %s (revision %s)\n\0version 3.22\0";
    assert!(gpsd_version(tail).is_none());
}

#[test]
fn mke2fs_takes_nearest_version() {
    let data = b"\x001.2.3\0"
        .iter()
        .copied()
        .chain(std::iter::repeat_n(b'x', 50))
        .chain(*b"\x005-Feb-2023\x001.47.0\0mke2fs %s (%s)\n\0")
        .collect::<Vec<u8>>();
    assert_eq!(mke2fs_version(&data).unwrap().version, "1.47.0");
    assert!(mke2fs_version(b"\x001.47.0\0").is_none());
}

#[test]
fn versions_compare_numerically() {
    assert!(version_lt("1.36.1", "1.37.0"));
    assert!(!version_lt("1.37.0", "1.37.0"));
    assert!(version_lt("1.9", "1.10"));
    assert!(!version_lt("1.37.0.git", "1.37.0"));
    assert!(version_lt("3.22", "3.23"));
    assert_eq!(version_numbers("5.10.176-rc1"), vec![5, 10, 176]);
}

#[test]
fn c_strings_are_maximal_runs() {
    // Literal pools put code bytes right before strings; "fghij" is not terminated.
    let got: Vec<(usize, &[u8])> = c_strings(b"abc\0\xe1xyz\0de\0fghij", 2).collect();
    assert_eq!(
        got,
        vec![(0, &b"abc"[..]), (5, &b"xyz"[..]), (9, &b"de"[..])]
    );
}
