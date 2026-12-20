//! Pipeline tests on synthetic root file systems built from `rollover_elf::synth`.

use std::path::PathBuf;

use rollover_elf::synth::{SynthElf, SynthImport};
use rollover_kb::Kb;
use rollover_model::{LibcFamily, LinkSource, ObjectReport, PathText, Report, Status, TimeAbi};

use super::*;

struct Tree(PathBuf);

impl Tree {
    fn new(tag: &str) -> Tree {
        let d = std::env::temp_dir().join(format!("rollover-an-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tree(d)
    }
    fn put(&self, rel: &str, data: &[u8]) -> &Self {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
        self
    }
    fn link(&self, rel: &str, target: &str) -> &Self {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, p).unwrap();
        self
    }
    fn scan(&self) -> Report {
        let kb = Kb::embedded().unwrap();
        scan(
            &self.0,
            &kb,
            &ScanOptions {
                reproducible: true,
                ..Default::default()
            },
        )
        .unwrap()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn g(name: &str, ver: &str) -> SynthImport {
    (
        name.as_bytes().to_vec(),
        Some((ver.as_bytes().to_vec(), b"libc.so.6".to_vec())),
    )
}

fn plain(name: &str) -> SynthImport {
    (name.as_bytes().to_vec(), None)
}

fn glibc_lib(highest: &str, time64: bool) -> Vec<u8> {
    let mut exports = vec![
        (b"time".to_vec(), Some(b"GLIBC_2.4".to_vec())),
        (
            b"__libc_start_main".to_vec(),
            Some(highest.as_bytes().to_vec()),
        ),
    ];
    if time64 {
        exports.push((b"__clock_gettime64".to_vec(), Some(b"GLIBC_2.34".to_vec())));
    }
    SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        soname: Some(b"libc.so.6".to_vec()),
        exports,
        ..SynthElf::default()
    }
    .build()
}

fn prog(imports: Vec<SynthImport>, rodata: &[u8]) -> Vec<u8> {
    SynthElf {
        imports,
        rodata: rodata.to_vec(),
        ..SynthElf::default()
    }
    .build()
}

fn obj<'a>(r: &'a Report, path: &str) -> &'a ObjectReport {
    r.objects
        .iter()
        .find(|o| o.path.text == path)
        .unwrap_or_else(|| panic!("{path} not in report"))
}

fn rules(o: &ObjectReport) -> Vec<&str> {
    o.findings.iter().map(|f| f.rule).collect()
}

fn system_rules(r: &Report) -> Vec<&str> {
    r.findings.iter().map(|f| f.rule).collect()
}

#[test]
fn glibc_dual_abi_classification() {
    let t = Tree::new("glibc");
    t.put("lib/libc.so.6", &glibc_lib("GLIBC_2.39", true))
        .put(
            "bin/time32",
            &prog(
                vec![g("time", "GLIBC_2.4"), g("localtime", "GLIBC_2.4")],
                b"",
            ),
        )
        .put("bin/time64", &prog(vec![g("__time64", "GLIBC_2.34")], b""))
        .put(
            "bin/mixed",
            &prog(
                vec![g("time", "GLIBC_2.4"), g("__time64", "GLIBC_2.34")],
                b"",
            ),
        )
        .put(
            "bin/deadline",
            &prog(vec![g("sem_timedwait", "GLIBC_2.34")], b""),
        )
        .put("bin/abionly", &prog(vec![g("ioctl", "GLIBC_2.4")], b""))
        .put(
            "bin/dlsym",
            &prog(vec![g("dlsym", "GLIBC_2.34")], b"clock_gettime"),
        )
        .put("bin/none", &prog(vec![g("puts", "GLIBC_2.4")], b""))
        .put(
            "bin/notlibc",
            &prog(vec![g("puts", "GLIBC_2.4"), plain("time")], b""),
        )
        .put(
            "bin/static",
            &SynthElf {
                e_type: 2,
                interp: None,
                needed: vec![],
                no_dynamic: true,
                ..SynthElf::default()
            }
            .build(),
        )
        .put("etc/motd", b"not an ELF file");
    let r = t.scan();
    let o = obj(&r, "bin/time32");
    assert_eq!((o.time_abi, o.status), (TimeAbi::Time32, Status::AtRisk));
    assert_eq!(rules(o), ["RO-ABI-001"]);
    assert!(
        o.findings[0]
            .failure_mode
            .as_ref()
            .unwrap()
            .contains("glibc 2.39")
    );
    assert_eq!(obj(&r, "bin/time64").time_abi, TimeAbi::Time64);
    assert_eq!(obj(&r, "bin/time64").status, Status::NoIssueFound);
    assert_eq!(rules(obj(&r, "bin/mixed")), ["RO-ABI-001", "RO-ABI-007"]);
    assert_eq!(obj(&r, "bin/mixed").time_abi, TimeAbi::Mixed);
    // A legacy symbol with a GLIBC_2.34 version is still legacy (sem_timedwait).
    assert_eq!(rules(obj(&r, "bin/deadline")), ["RO-ABI-002"]);
    assert_eq!(rules(obj(&r, "bin/abionly")), ["RO-ABI-006"]);
    assert_eq!(obj(&r, "bin/abionly").status, Status::NoIssueFound);
    let d = obj(&r, "bin/dlsym");
    assert_eq!(
        (d.time_abi, d.status),
        (TimeAbi::NoneObserved, Status::Review)
    );
    assert_eq!(rules(d), ["RO-ABI-010"]);
    assert_eq!(obj(&r, "bin/none").time_abi, TimeAbi::NoneObserved);
    // Unversioned `time` in a glibc program is not bound to the C library.
    let n = obj(&r, "bin/notlibc");
    assert_eq!(n.time_abi, TimeAbi::NoneObserved);
    let s = obj(&r, "bin/static");
    assert_eq!(
        (s.time_abi, s.status),
        (TimeAbi::Unknown, Status::NotAnalysable)
    );
    assert_eq!(rules(s), ["RO-ABI-011"]);
    assert_eq!(r.system.libc.len(), 1);
    assert_eq!(r.system.libc[0].version.as_deref(), Some("2.39"));
    assert_eq!(r.system.libc[0].time64_capable, Some(true));
    assert_eq!(system_rules(&r), ["RO-META-002"]);
    assert_eq!(r.statistics.elf_files, 10);
}

#[test]
fn old_glibc_and_guarded_fallback() {
    let t = Tree::new("oldglibc");
    let rust = prog(vec![g("clock_gettime", "GLIBC_2.4")], b"__clock_gettime64");
    t.put("lib/libc.so.6", &glibc_lib("GLIBC_2.28", false))
        .put("bin/rusty", &rust);
    let r = t.scan();
    assert_eq!(system_rules(&r), ["RO-LIB-001", "RO-META-002"]);
    let o = obj(&r, "bin/rusty");
    assert_eq!(rules(o), ["RO-ABI-012"]);
    assert_eq!(o.time_abi, TimeAbi::Time64);
    assert_eq!(o.status, Status::AtRisk);

    let t2 = Tree::new("newglibc");
    t2.put("lib/libc.so.6", &glibc_lib("GLIBC_2.39", true))
        .put("bin/rusty", &rust);
    let r = t2.scan();
    let o = obj(&r, "bin/rusty");
    assert!(o.findings.is_empty());
    assert_eq!(
        (o.time_abi, o.status),
        (TimeAbi::Time64, Status::NoIssueFound)
    );
}

fn uclibc_tree(tag: &str, version: &str) -> Tree {
    let t = Tree::new(tag);
    let lib = SynthElf {
        machine: 8,
        flags: 0x5000_1007,
        interp: None,
        needed: vec![],
        flags_1: 0,
        soname: Some(b"libc.so.0".to_vec()),
        exports: vec![(b"__uClibc_main".to_vec(), None), (b"time".to_vec(), None)],
        ..SynthElf::default()
    }
    .build();
    let p = |imports: Vec<SynthImport>| {
        SynthElf {
            machine: 8,
            flags: 0x5000_1007,
            interp: Some(b"/lib/ld-uClibc.so.0".to_vec()),
            needed: vec![b"libc.so.0".to_vec()],
            imports,
            ..SynthElf::default()
        }
        .build()
    };
    t.put(&format!("lib/libuClibc-{version}.so"), &lib)
        .link("lib/libc.so.0", &format!("libuClibc-{version}.so"))
        .put(
            "bin/clock",
            &p(vec![plain("__uClibc_main"), plain("clock_gettime")]),
        )
        .put(
            "bin/ioctl",
            &p(vec![plain("__uClibc_main"), plain("ioctl")]),
        );
    t
}

#[test]
fn uclibc_ng_by_library_version() {
    let r = uclibc_tree("uc-old", "1.0.43").scan();
    assert_eq!(system_rules(&r), ["RO-LIB-001", "RO-META-002"]);
    let o = obj(&r, "bin/clock");
    assert_eq!((o.time_abi, o.status), (TimeAbi::Time32, Status::AtRisk));
    assert_eq!(rules(o), ["RO-ABI-009"]);
    // ioctl is not a time symbol on uClibc-ng: time32 object without a finding.
    let o = obj(&r, "bin/ioctl");
    assert_eq!(
        (o.time_abi, o.status),
        (TimeAbi::Time32, Status::NoIssueFound)
    );

    let r = uclibc_tree("uc-new", "1.0.50").scan();
    assert_eq!(system_rules(&r), ["RO-META-002"]);
    let o = obj(&r, "bin/clock");
    assert_eq!(
        (o.time_abi, o.status),
        (TimeAbi::Unknown, Status::NotAnalysable)
    );
    assert_eq!(
        o.unknown_reason,
        Some(rollover_model::UnknownReason::UclibcTime64State)
    );
}

fn musl_version_tree(tag: &str, rodata: &[u8]) -> Report {
    let t = Tree::new(tag);
    let lib = SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        exports: vec![
            (b"__libc_start_main".to_vec(), None),
            (b"__clock_gettime64".to_vec(), None),
        ],
        rodata: rodata.to_vec(),
        ..SynthElf::default()
    }
    .build();
    let p = SynthElf {
        interp: Some(b"/lib/ld-musl-armhf.so.1".to_vec()),
        needed: vec![b"libc.so".to_vec()],
        imports: vec![plain("__clock_gettime64")],
        ..SynthElf::default()
    }
    .build();
    t.put("lib/libc.so", &lib)
        .link("lib/ld-musl-armhf.so.1", "libc.so")
        .put("bin/p", &p);
    t.scan()
}

#[test]
fn musl_version_from_the_version_string() {
    let r = musl_version_tree("musl-ver", b"\x00127.0.0.1\0musl libc (%s)\n\x001.2.5\0");
    assert_eq!(r.system.libc.len(), 1);
    let l = &r.system.libc[0];
    assert_eq!(l.family, LibcFamily::Musl);
    assert_eq!(l.version.as_deref(), Some("1.2.5"));
    assert!(l.evidence.iter().any(|e| e == "version string \"1.2.5\""));

    // No version string, or two candidates: unknown, never a guess.
    for (tag, rodata) in [
        ("musl-nover", &b"\0musl libc\0"[..]),
        ("musl-twover", &b"\x001.2.5\x001.1.24\0"[..]),
    ] {
        let r = musl_version_tree(tag, rodata);
        assert_eq!(r.system.libc[0].version, None, "{tag}");
    }
}

#[test]
fn musl_without_time64_entry_points() {
    let t = Tree::new("musl-old");
    let lib = SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        exports: vec![
            (b"__libc_start_main".to_vec(), None),
            (b"time".to_vec(), None),
        ],
        ..SynthElf::default()
    }
    .build();
    let p = SynthElf {
        interp: Some(b"/lib/ld-musl-armhf.so.1".to_vec()),
        needed: vec![b"libc.so".to_vec()],
        imports: vec![plain("time"), plain("ioctl")],
        ..SynthElf::default()
    }
    .build();
    t.put("lib/libc.so", &lib)
        .link("lib/ld-musl-armhf.so.1", "libc.so")
        .put("bin/date", &p);
    let r = t.scan();
    assert_eq!(system_rules(&r), ["RO-LIB-001", "RO-META-002"]);
    let o = obj(&r, "bin/date");
    assert_eq!(rules(o), ["RO-ABI-001"]);
    assert!(
        o.findings[0]
            .failure_mode
            .as_ref()
            .unwrap()
            .contains("musl < 1.2.0")
    );
}

#[test]
fn baseline_kernel_and_hostile_names() {
    let t = Tree::new("base");
    let module = SynthElf {
        e_type: 1,
        interp: None,
        needed: vec![],
        no_dynamic: true,
        modinfo: Some(b"license=GPL\0vermagic=4.14.180 SMP mod_unload ARMv7 \0".to_vec()),
        ..SynthElf::default()
    }
    .build();
    t.put(
        "etc/os-release",
        b"ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n",
    )
    .put("lib/modules/4.14.180/kernel/x.ko", &module)
    .put("bin/a\u{1b}[31m", &prog(vec![g("time", "GLIBC_2.4")], b""));
    {
        use std::os::unix::ffi::OsStrExt;
        let p = t.0.join(std::ffi::OsStr::from_bytes(b"bin/\xffbad"));
        std::fs::write(p, prog(vec![g("time", "GLIBC_2.4")], b"x")).unwrap();
    }
    let r = t.scan();
    assert_eq!(
        system_rules(&r),
        ["RO-KRN-001", "RO-BASE-001", "RO-META-002"]
    );
    assert_eq!(r.system.distro.as_ref().unwrap().id, "debian");
    assert_eq!(r.system.kernel[0].version, "4.14.180");
    let m = obj(&r, "lib/modules/4.14.180/kernel/x.ko");
    assert_eq!(
        (m.time_abi, m.status),
        (TimeAbi::Unknown, Status::NotAnalysable)
    );
    let bad = r.objects.iter().find(|o| o.path.base64.is_some()).unwrap();
    assert_eq!(bad.path.base64.as_deref(), Some("YmluL/9iYWQ="));
}

#[test]
fn hard_links_and_copies_are_merged_and_output_is_deterministic() {
    let t = Tree::new("dedupe");
    let p = prog(vec![g("time", "GLIBC_2.4")], b"");
    t.put("bin/busybox", &p).put("bin/copy", &p);
    std::fs::hard_link(t.0.join("bin/busybox"), t.0.join("bin/ls")).unwrap();
    let r = t.scan();
    assert_eq!(r.objects.len(), 1);
    let o = &r.objects[0];
    assert_eq!(o.path.text, "bin/busybox");
    let others: Vec<_> = o.same_content.iter().map(|p| p.text.as_str()).collect();
    assert_eq!(others, ["bin/copy", "bin/ls"]);
    assert_eq!((r.statistics.elf_files, r.statistics.unique_elf), (3, 1));
    let a = serde_json::to_string(&t.scan()).unwrap();
    let b = serde_json::to_string(&t.scan()).unwrap();
    assert_eq!(a, b);
}

#[test]
fn empty_input_and_single_file() {
    let t = Tree::new("empty");
    t.put("README", b"hello");
    let r = t.scan();
    assert_eq!(system_rules(&r), ["RO-META-001", "RO-META-002"]);
    let t = Tree::new("single");
    t.put("prog", &prog(vec![g("time", "GLIBC_2.4")], b""));
    let kb = Kb::embedded().unwrap();
    let r = scan(&t.0.join("prog"), &kb, &ScanOptions::default()).unwrap();
    assert_eq!(r.objects.len(), 1);
    assert_eq!(r.objects[0].time_abi, TimeAbi::Time32);
    assert!(r.run.is_some());
}

#[test]
fn corrupt_and_oversized_elf_become_issues() {
    let t = Tree::new("issues");
    t.put("bin/trunc", b"\x7fELF\x01\x01\x01")
        .put("bin/big", &prog(vec![], &[b'a'; 4096]));
    let kb = Kb::embedded().unwrap();
    let r = scan(
        &t.0,
        &kb,
        &ScanOptions {
            max_file_size: 2048,
            ..Default::default()
        },
    )
    .unwrap();
    let kinds: Vec<_> = r
        .issues
        .iter()
        .map(|i| (i.path.text.as_str(), i.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            ("bin/big", rollover_model::IssueKind::TooLarge),
            ("bin/trunc", rollover_model::IssueKind::ParseError)
        ]
    );
}

// ---------------------------------------------------------------------------------------
// Linking (M2)
// ---------------------------------------------------------------------------------------

impl Tree {
    fn scan_with(&self, suppressions: Vec<config::Suppression>) -> Report {
        let kb = Kb::embedded().unwrap();
        scan(
            &self.0,
            &kb,
            &ScanOptions {
                reproducible: true,
                suppressions,
                ..Default::default()
            },
        )
        .unwrap()
    }
}

fn libmix(time64: bool) -> Vec<u8> {
    let imp = if time64 {
        g("__clock_gettime64", "GLIBC_2.34")
    } else {
        g("clock_gettime", "GLIBC_2.17")
    };
    SynthElf {
        interp: None,
        flags_1: 0,
        soname: Some(b"libmix.so".to_vec()),
        imports: vec![imp],
        exports: vec![(b"mix_now".to_vec(), None), (b"mix_seconds".to_vec(), None)],
        ..SynthElf::default()
    }
    .build()
}

fn mixmain(time64: bool) -> Vec<u8> {
    let t = if time64 {
        g("__time64", "GLIBC_2.34")
    } else {
        g("time", "GLIBC_2.4")
    };
    SynthElf {
        needed: vec![b"libmix.so".to_vec(), b"libc.so.6".to_vec()],
        runpath: Some(b"$ORIGIN".to_vec()),
        imports: vec![t, plain("mix_now"), plain("mix_seconds")],
        ..SynthElf::default()
    }
    .build()
}

fn finding_of<'a>(o: &'a ObjectReport, rule: &str) -> &'a rollover_model::Finding {
    o.findings
        .iter()
        .find(|f| f.rule == rule)
        .unwrap_or_else(|| panic!("{rule} missing on {}: {:?}", o.path.text, rules(o)))
}

#[test]
fn mixed_abi_pairs_are_found_in_both_directions() {
    for (lib64, main64) in [(false, true), (true, false)] {
        let t = Tree::new(&format!("mix-{lib64}-{main64}"));
        t.put("lib/libc.so.6", &glibc_lib("GLIBC_2.39", true))
            .put("opt/mix/libmix.so", &libmix(lib64))
            .put("opt/mix/mixmain", &mixmain(main64));
        let r = t.scan();
        let m = obj(&r, "opt/mix/mixmain");
        let l = obj(&r, "opt/mix/libmix.so");
        let (want_m, want_l) = if main64 {
            (TimeAbi::Time64, TimeAbi::Time32)
        } else {
            (TimeAbi::Time32, TimeAbi::Time64)
        };
        assert_eq!((m.time_abi, l.time_abi), (want_m, want_l));
        let f = finding_of(m, "RO-LIB-002");
        assert_eq!(
            f.evidence[0],
            rollover_model::Evidence::Dependency {
                from: PathText::from_bytes(b"opt/mix/mixmain"),
                to: PathText::from_bytes(b"opt/mix/libmix.so"),
                symbols: vec!["mix_now".into(), "mix_seconds".into()],
            }
        );
        // The library is not flagged for the edge; only the importing side is.
        assert!(!rules(l).contains(&"RO-LIB-002"));
        // Link facts: libmix through DT_RUNPATH $ORIGIN, libc from the default directory.
        let link = m.link.as_ref().unwrap();
        assert_eq!(link.dependencies[0].found_via, Some(LinkSource::Runpath));
        assert_eq!(link.dependencies[0].symbols, 2);
        assert_eq!(link.dependencies[1].found_via, Some(LinkSource::Default));
        assert_eq!(link.libc.as_ref().unwrap().text, "lib/libc.so.6");
        // Inherited exposure when the library itself has a High finding (time32 libmix).
        assert_eq!(rules(m).contains(&"RO-LIB-003"), !lib64);
    }
}

#[test]
fn search_order_rpath_runpath_and_ld_so_conf() {
    let t = Tree::new("search");
    let lib = |tag: &str| {
        SynthElf {
            interp: None,
            flags_1: 0,
            soname: Some(b"libfoo.so.1".to_vec()),
            exports: vec![(b"foo".to_vec(), None)],
            trailer: tag.as_bytes().to_vec(),
            ..SynthElf::default()
        }
        .build()
    };
    let prog = |rpath: Option<&str>, runpath: Option<&str>, tag: &str| {
        SynthElf {
            needed: vec![b"libfoo.so.1".to_vec(), b"libc.so.6".to_vec()],
            rpath: rpath.map(|s| s.as_bytes().to_vec()),
            runpath: runpath.map(|s| s.as_bytes().to_vec()),
            imports: vec![plain("foo"), g("time", "GLIBC_2.4")],
            trailer: tag.as_bytes().to_vec(),
            ..SynthElf::default()
        }
        .build()
    };
    // An x86-64 library of the same name earlier in the path must be skipped.
    let wrong_abi = SynthElf {
        is64: true,
        machine: 62,
        flags: 0,
        interp: None,
        flags_1: 0,
        soname: Some(b"libfoo.so.1".to_vec()),
        ..SynthElf::default()
    }
    .build();
    t.put("lib/libc.so.6", &glibc_lib("GLIBC_2.39", true))
        .put("usr/lib/libfoo.so.1", &lib("default"))
        .put("opt/conf/libfoo.so.1", &lib("conf"))
        .put("opt/r/libfoo.so.1", &lib("rpath"))
        .put("opt/rp/libfoo.so.1", &lib("runpath"))
        .put("opt/bad/libfoo.so.1", &wrong_abi)
        .put("etc/ld.so.conf", b"include /etc/ld.so.conf.d/*.conf\n")
        .put("etc/ld.so.conf.d/a.conf", b"/opt/bad\n/opt/conf # vendor\n")
        .put("bin/rpath", &prog(Some("/opt/r"), None, "1"))
        .put("bin/both", &prog(Some("/opt/r"), Some("/opt/rp"), "2"))
        .put("bin/conf", &prog(None, None, "3"))
        .put("bin/platform", &prog(Some("/opt/$PLATFORM"), None, "4"));
    let r = t.scan();
    let dep = |p: &str| {
        let d = &obj(&r, p).link.as_ref().unwrap().dependencies[0];
        (d.path.as_ref().unwrap().text.clone(), d.found_via.unwrap())
    };
    assert_eq!(
        dep("bin/rpath"),
        ("opt/r/libfoo.so.1".into(), LinkSource::Rpath)
    );
    // DT_RUNPATH present: DT_RPATH is ignored.
    assert_eq!(
        dep("bin/both"),
        ("opt/rp/libfoo.so.1".into(), LinkSource::Runpath)
    );
    assert_eq!(
        dep("bin/conf"),
        ("opt/conf/libfoo.so.1".into(), LinkSource::LdSoConf)
    );
    // $PLATFORM cannot be expanded: the entry is skipped.
    assert_eq!(
        dep("bin/platform"),
        ("opt/conf/libfoo.so.1".into(), LinkSource::LdSoConf)
    );
}

#[test]
fn start_up_wrappers_are_not_c_libraries() {
    // OpenWrt 22.03's procd ships lib/libpreload-seccomp.so and lib/libpreload-trace.so:
    // LD_PRELOAD libraries that define __libc_start_main and __uClibc_main to hook program
    // start-up, and need musl's libc.so. Before 1.0.0 each was reported as a uClibc-ng
    // C library instance.
    let t = Tree::new("preload");
    let libc = SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        exports: vec![
            (b"__libc_start_main".to_vec(), None),
            (b"__clock_gettime64".to_vec(), None),
        ],
        ..SynthElf::default()
    }
    .build();
    let wrapper = |name: &str| {
        SynthElf {
            interp: None,
            needed: vec![b"libubox.so".to_vec(), b"libc.so".to_vec()],
            flags_1: 0,
            soname: Some(name.as_bytes().to_vec()),
            exports: vec![
                (b"__libc_start_main".to_vec(), None),
                (b"__uClibc_main".to_vec(), None),
            ],
            ..SynthElf::default()
        }
        .build()
    };
    let p = SynthElf {
        interp: Some(b"/lib/ld-musl-armhf.so.1".to_vec()),
        needed: vec![b"libc.so".to_vec()],
        imports: vec![plain("__clock_gettime64")],
        ..SynthElf::default()
    }
    .build();
    t.put("lib/libc.so", &libc)
        .link("lib/ld-musl-armhf.so.1", "libc.so")
        .put(
            "lib/libpreload-seccomp.so",
            &wrapper("libpreload-seccomp.so"),
        )
        .put("lib/libpreload-trace.so", &wrapper("libpreload-trace.so"))
        .put("sbin/procd", &p);
    let r = t.scan();
    let libcs: Vec<_> = r
        .system
        .libc
        .iter()
        .map(|l| (l.family, l.path.as_ref().map(|p| p.text.as_str())))
        .collect();
    assert_eq!(libcs, [(LibcFamily::Musl, Some("lib/libc.so"))]);
    assert_eq!(obj(&r, "sbin/procd").time_abi, TimeAbi::Time64);
}

#[test]
fn musl_legacy_dlsym_in_a_time64_build() {
    // musl 1.2's <dlfcn.h> redirects dlsym only after another header set _REDIR_TIME64:
    // OpenWrt 22.03's rpcd and uhttpd import the legacy dlsym next to __stat_time64 and
    // __time64. Before 1.0.0 they were reported as mixed (RO-ABI-006 and RO-ABI-007).
    let t = Tree::new("musl-dlsym");
    let libc = SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        exports: vec![
            (b"__libc_start_main".to_vec(), None),
            (b"__clock_gettime64".to_vec(), None),
            (b"__time64".to_vec(), None),
        ],
        ..SynthElf::default()
    }
    .build();
    let p = |imports: Vec<SynthImport>, rodata: &[u8]| {
        SynthElf {
            interp: Some(b"/lib/ld-musl-armhf.so.1".to_vec()),
            needed: vec![b"libc.so".to_vec()],
            imports,
            rodata: rodata.to_vec(),
            ..SynthElf::default()
        }
        .build()
    };
    t.put("lib/libc.so", &libc)
        .link("lib/ld-musl-armhf.so.1", "libc.so")
        .put(
            "sbin/rpcd",
            &p(
                vec![plain("dlsym"), plain("__stat_time64")],
                b"rpc_plugin\0",
            ),
        )
        .put(
            "bin/lookup",
            &p(vec![plain("dlsym"), plain("__time64")], b"clock_gettime\0"),
        )
        .put("bin/onlydlsym", &p(vec![plain("dlsym")], b""));
    let r = t.scan();
    let o = obj(&r, "sbin/rpcd");
    assert_eq!(
        (o.time_abi, o.status),
        (TimeAbi::Time64, Status::NoIssueFound)
    );
    assert!(rules(o).is_empty(), "{:?}", rules(o));
    // A legacy dlsym that looks up a legacy time name is still reported.
    let o = obj(&r, "bin/lookup");
    assert_eq!(o.time_abi, TimeAbi::Time64);
    assert_eq!(rules(o), ["RO-ABI-010"]);
    // Without time64 imports, the legacy dlsym still means a pre-1.2 build.
    let o = obj(&r, "bin/onlydlsym");
    assert_eq!(o.time_abi, TimeAbi::Time32);
    assert_eq!(rules(o), ["RO-ABI-006"]);
}

#[test]
fn musl_path_file_and_non_libc_providers() {
    let t = Tree::new("musl-path");
    let libc = SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        exports: vec![
            (b"__libc_start_main".to_vec(), None),
            (b"__clock_gettime64".to_vec(), None),
            (b"__time64".to_vec(), None),
        ],
        ..SynthElf::default()
    }
    .build();
    // A library that happens to export a symbol named like a legacy time function.
    let shim = SynthElf {
        interp: None,
        needed: vec![b"libc.so".to_vec()],
        flags_1: 0,
        soname: Some(b"libshim.so".to_vec()),
        exports: vec![(b"time".to_vec(), None)],
        ..SynthElf::default()
    }
    .build();
    let p = SynthElf {
        interp: Some(b"/lib/ld-musl-armhf.so.1".to_vec()),
        needed: vec![b"libshim.so".to_vec(), b"libc.so".to_vec()],
        imports: vec![plain("time"), plain("__clock_gettime64")],
        ..SynthElf::default()
    }
    .build();
    t.put("lib/libc.so", &libc)
        .link("lib/ld-musl-armhf.so.1", "libc.so")
        .put("etc/ld-musl-armhf.path", b"/lib\n/opt/shim\n")
        .put("opt/shim/libshim.so", &shim)
        .put("bin/p", &p);
    let r = t.scan();
    let o = obj(&r, "bin/p");
    let link = o.link.as_ref().unwrap();
    assert_eq!(
        link.dependencies[0].found_via,
        Some(LinkSource::MuslPathFile)
    );
    assert_eq!(
        link.dependencies[0].path.as_ref().unwrap().text,
        "opt/shim/libshim.so"
    );
    // `time` binds to libshim, not to the C library, so only the time64 import counts.
    assert_eq!(o.time_abi, TimeAbi::Time64);
    assert!(rules(o).is_empty(), "{:?}", rules(o));
}

#[test]
fn objects_bind_to_the_c_library_their_search_finds() {
    let t = Tree::new("instances");
    t.put("lib/libc.so.6", &glibc_lib("GLIBC_2.39", true))
        .put("opt/vendor/lib/libc.so.6", &glibc_lib("GLIBC_2.31", false))
        .put(
            "opt/vendor/bin/app",
            &SynthElf {
                rpath: Some(b"$ORIGIN/../lib".to_vec()),
                imports: vec![g("__time64", "GLIBC_2.34")],
                ..SynthElf::default()
            }
            .build(),
        )
        .put("bin/sys", &prog(vec![g("__time64", "GLIBC_2.34")], b""));
    let r = t.scan();
    assert_eq!(r.system.libc.len(), 2);
    let vendor = r
        .system
        .libc
        .iter()
        .find(|l| l.path.as_ref().unwrap().text == "opt/vendor/lib/libc.so.6")
        .unwrap();
    assert_eq!(vendor.time64_capable, Some(false));
    assert_eq!(vendor.users, 1);
    // RO-LIB-001 for the vendor library, which has users, not for the system one.
    let lib001: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule == "RO-LIB-001")
        .collect();
    assert_eq!(lib001.len(), 1);
    let app = obj(&r, "opt/vendor/bin/app");
    let link = app.link.as_ref().unwrap();
    assert_eq!(link.libc.as_ref().unwrap().text, "opt/vendor/lib/libc.so.6");
    // The app needs GLIBC_2.34, which the vendor C library does not define.
    assert_eq!(link.missing_versions, ["GLIBC_2.34 (libc.so.6)"]);
    assert_eq!(link.unresolved_symbols, 1);
    let sys = obj(&r, "bin/sys");
    assert_eq!(
        sys.link.as_ref().unwrap().libc.as_ref().unwrap().text,
        "lib/libc.so.6"
    );
    assert!(sys.link.as_ref().unwrap().missing_versions.is_empty());
}

#[test]
fn guarded_fallback_uses_the_bound_c_library() {
    let t = Tree::new("guarded-bound");
    let rust = |rpath: Option<&str>| {
        SynthElf {
            rpath: rpath.map(|s| s.as_bytes().to_vec()),
            imports: vec![g("clock_gettime", "GLIBC_2.4")],
            rodata: b"\0__clock_gettime64\0/rustc/abc\0".to_vec(),
            trailer: rpath.unwrap_or("").as_bytes().to_vec(),
            ..SynthElf::default()
        }
        .build()
    };
    t.put("lib/libc.so.6", &glibc_lib("GLIBC_2.39", true))
        .put("opt/old/libc.so.6", &glibc_lib("GLIBC_2.31", false))
        .put("bin/new", &rust(None))
        .put("bin/old", &rust(Some("/opt/old")));
    let r = t.scan();
    assert!(!rules(obj(&r, "bin/new")).contains(&"RO-ABI-012"));
    assert!(rules(obj(&r, "bin/old")).contains(&"RO-ABI-012"));
}

#[test]
fn suppressions_mark_findings_and_leave_them_listed() {
    let t = Tree::new("suppress");
    t.put("lib/libc.so.6", &glibc_lib("GLIBC_2.39", true))
        .put("bin/time32", &prog(vec![g("time", "GLIBC_2.4")], b""))
        .put("usr/bin/other", &prog(vec![g("time", "GLIBC_2.4")], b"x"));
    let s = |path: Option<&str>| config::Suppression {
        rule: "RO-ABI-001".into(),
        path: path.map(str::to_owned),
        reason: "reviewed".into(),
    };
    let r = t.scan_with(vec![s(Some("bin/*")), s(Some("nothing/**"))]);
    let o = obj(&r, "bin/time32");
    assert_eq!(o.findings[0].suppressed.as_deref(), Some("reviewed"));
    assert_eq!(o.status, Status::NoIssueFound);
    assert_eq!(obj(&r, "usr/bin/other").status, Status::AtRisk);
    assert_eq!(r.summary.suppressed, 1);
    assert_eq!(r.suppressions[0].matched, 1);
    assert_eq!(r.suppressions[1].matched, 0);
    // Without a path the rule is suppressed everywhere; the exit-code input drops.
    let r = t.scan_with(vec![s(None)]);
    assert_eq!(r.summary.suppressed, 2);
    assert_eq!(r.summary.highest_risk, Some(rollover_model::Risk::Info));
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains("\"suppressed\":\"reviewed\""));
}

fn image_facts() -> ImageInfo {
    use rollover_model::*;
    let fs = |kind, offset, inode_size, bigtime, year| FileSystemFact {
        kind,
        file: PathText::from_bytes(b"image"),
        offset,
        source: "superblock".into(),
        inode_size,
        bigtime,
        max_year: Some(year),
        detail: "test".into(),
    };
    ImageInfo {
        size: 1,
        sha256: "00".repeat(32),
        extractor: "unblob test".into(),
        extraction: Extraction {
            status: "limit".into(),
            detail: "output entry limit of 10 reached".into(),
            limits: ExtractionLimits {
                wall_time_s: 1,
                output_bytes: 1,
                output_entries: 10,
                file_size: 1,
            },
            output_bytes: 1,
            output_entries: 11,
        },
        chunks: vec![],
        unknown_chunks: 2,
        unknown_bytes: 100,
        problems: vec![],
        detached: vec![],
        roots: vec![
            RootCandidate {
                path: PathText::from_bytes(b"a"),
                analysed: true,
                reason: "test".into(),
                entries: 9,
            },
            RootCandidate {
                path: PathText::from_bytes(b"b"),
                analysed: false,
                reason: "test".into(),
                entries: 1,
            },
        ],
        kernels: vec![KernelImage {
            path: PathText::from_bytes(b"k/vmlinux"),
            offset: 0,
            version: "5.4.238".into(),
            banner: "Linux version 5.4.238".into(),
            class: Some(ElfClass::Elf32),
            class_from: Some("embedded configuration (CONFIG_64BIT)".into()),
            config: Some(KernelConfig {
                sixty_four_bit: false,
                compat_32bit_time: Some(false),
            }),
        }],
        filesystems: vec![
            fs(FsKind::Squashfs, 0, None, None, 2106),
            fs(FsKind::Ext4, 4096, Some(128), None, 2038),
            fs(FsKind::Ext4, 8192, Some(256), None, 2446),
            fs(FsKind::Xfs, 16384, None, Some(false), 2038),
            fs(FsKind::Xfs, 32768, None, Some(true), 2486),
        ],
    }
}

#[test]
fn image_and_component_rules() {
    let t = Tree::new("image");
    let lib = SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        exports: vec![
            (b"__libc_start_main".to_vec(), None),
            (b"time".to_vec(), None),
            (b"clock_gettime".to_vec(), None),
        ],
        ..SynthElf::default()
    }
    .build();
    let prog = |extra: &[u8]| {
        let mut b = SynthElf {
            interp: Some(b"/lib/ld-musl-armhf.so.1".to_vec()),
            needed: vec![b"libc.so".to_vec()],
            imports: vec![plain("time")],
            ..SynthElf::default()
        }
        .build();
        b.extend_from_slice(extra);
        b
    };
    let mut tzif1 = b"TZif\0".to_vec();
    tzif1.extend_from_slice(&[0; 40]);
    t.put("lib/libc.so", &lib)
        .link("lib/ld-musl-armhf.so.1", "libc.so")
        .put(
            "bin/busybox",
            &prog(b"\0BusyBox v1.36.1 (2024-01-01)\0[\0[[\0ntpd\0sh\0"),
        )
        .link("usr/sbin/ntpd", "../../bin/busybox")
        .put(
            "usr/sbin/gpsd",
            &prog(b"\0%s: %s (revision %s)\n\x003.21\0"),
        )
        .put("sbin/mke2fs", &prog(b"\x001.46.4\0mke2fs %s (%s)\n\0"))
        .put("usr/share/zoneinfo/UTC", &tzif1)
        .put("usr/share/zoneinfo/zone.tab", b"# not TZif\n");
    let kb = Kb::embedded().unwrap();
    let input = InputInfo {
        path: PathText::from_bytes(b"fw.bin"),
        kind: InputKind::Image,
        rootfs: Some(PathText::from_bytes(b"a")),
    };
    let r = scan_target(
        &t.0,
        input,
        Some(image_facts()),
        &kb,
        &ScanOptions {
            reproducible: true,
            ..Default::default()
        },
    )
    .unwrap();
    let sys = system_rules(&r);
    for want in [
        "RO-LIB-001",
        "RO-KRN-002",
        "RO-KRN-003",
        "RO-FS-001",
        "RO-FS-002",
        "RO-FS-003",
        "RO-TZ-001",
        "RO-META-001",
        "RO-META-002",
    ] {
        assert!(sys.contains(&want), "{want} missing from {sys:?}");
    }
    // One per qualifying file system: ext4/128 and xfs without bigtime, not the others.
    assert_eq!(sys.iter().filter(|r| **r == "RO-FS-001").count(), 1);
    assert_eq!(sys.iter().filter(|r| **r == "RO-FS-002").count(), 1);
    assert_eq!(r.system.kernel.len(), 1);
    assert_eq!(r.system.kernel[0].version, "5.4.238");
    let names: Vec<(&str, &str)> = r
        .system
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.version.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("busybox", "1.36.1"),
            ("e2fsprogs", "1.46.4"),
            ("gpsd", "3.21")
        ]
    );
    let bb = &r.system.components[0];
    assert_eq!(bb.features, ["ntpd"]);
    assert!(
        bb.evidence.contains("installed as usr/sbin/ntpd"),
        "{}",
        bb.evidence
    );
    assert_eq!(rules(obj(&r, "bin/busybox")), ["RO-ABI-001", "RO-NTP-001"]);
    let gps = obj(&r, "usr/sbin/gpsd");
    // RO-GPS-001 (v0.5): gpsd at a path the knowledge base lists as a time consumer.
    assert_eq!(rules(gps), ["RO-ABI-001", "RO-GPS-002", "RO-GPS-001"]);
    assert_eq!(
        gps.findings[1].confidence,
        Some(rollover_model::Confidence::Medium)
    );
    // 1.46.4 is the first release with 256-byte inodes everywhere.
    assert_eq!(rules(obj(&r, "sbin/mke2fs")), ["RO-ABI-001"]);
    let z = r.system.zoneinfo.as_ref().unwrap();
    assert_eq!((z.files, z.by_version.get("1").copied()), (1, Some(1)));
    let meta2 = r.findings.iter().find(|f| f.rule == "RO-META-002").unwrap();
    let notes: Vec<String> = meta2.evidence.iter().map(|e| format!("{e:?}")).collect();
    assert!(
        notes.iter().any(|n| n.contains("extraction limit")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("not analysed in this run (select one with --rootfs): b")),
        "{notes:?}"
    );
    assert_eq!(r.input.kind, InputKind::Image);
    assert!(r.image.is_some());
}

#[test]
fn kernel_rule_needs_time32_objects_and_an_explicit_config() {
    let t = Tree::new("krn3");
    t.put("etc/hostname", b"x");
    let kb = Kb::embedded().unwrap();
    let input = InputInfo {
        path: PathText::from_bytes(b"fw.bin"),
        kind: InputKind::Image,
        rootfs: None,
    };
    let opts = ScanOptions {
        reproducible: true,
        ..Default::default()
    };
    let r = scan_target(&t.0, input.clone(), Some(image_facts()), &kb, &opts).unwrap();
    assert!(!system_rules(&r).contains(&"RO-KRN-003"));
    // Without the option in the configuration (kernels before 5.1), nothing is said.
    let mut im = image_facts();
    im.kernels[0].config.as_mut().unwrap().compat_32bit_time = None;
    let r = scan_target(&t.0, input, Some(im), &kb, &opts).unwrap();
    assert!(!system_rules(&r).contains(&"RO-KRN-003"));
}

/// Canned heuristic facts chosen by a marker string in the file (the analysis crate does
/// not link the disassembler; rollover-heur has its own tests).
struct FakeHeuristics;

impl heuristics::Heuristics for FakeHeuristics {
    fn analyse(
        &self,
        data: &[u8],
        _req: &rollover_model::HeurRequest,
    ) -> rollover_model::HeurFacts {
        use rollover_model::{HeurFacts, SyscallAbi, SyscallSite, TruncationHit};
        let has = |m: &[u8]| data.windows(m.len()).any(|w| w == m);
        let sc = |name: &str, number, abi| SyscallSite {
            name: name.into(),
            number,
            abi,
            count: 1,
        };
        let mut h = HeurFacts::default();
        if has(b"FAKE-MUSL-OLD") {
            h.libc = Some(LibcFamily::Musl);
            h.syscall_sites = 2;
            h.syscalls = vec![sc("clock_gettime", 263, SyscallAbi::Time32)];
        } else if has(b"FAKE-MUSL-NEW") {
            h.libc = Some(LibcFamily::Musl);
            h.syscall_sites = 2;
            h.syscalls = vec![
                sc("clock_gettime", 263, SyscallAbi::Time32),
                sc("clock_gettime64", 403, SyscallAbi::Time64),
            ];
        } else if has(b"FAKE-GLIBC-STRIPPED") {
            h.libc = Some(LibcFamily::Glibc);
            h.syscall_sites = 2;
            h.syscalls = vec![
                sc("clock_gettime", 263, SyscallAbi::Time32),
                sc("clock_gettime64", 403, SyscallAbi::Time64),
            ];
        } else if has(b"FAKE-GLIBC-LEGACY") {
            h.libc = Some(LibcFamily::Glibc);
            h.symbol_table = true;
            h.legacy_calls = vec!["clock_gettime".into(), "setitimer".into()];
        } else if has(b"FAKE-GLIBC-CXX") {
            h.libc = Some(LibcFamily::Glibc);
            h.symbol_table = true;
            h.time64_calls = vec!["__clock_gettime64".into()];
            h.legacy_library_calls = vec!["clock_gettime".into()];
        } else if has(b"FAKE-TRUNC") {
            h.truncations = vec![TruncationHit {
                callee: "time".into(),
                address: 0x1000,
                instruction: "mov dword ptr [rip + 0x10], eax".into(),
            }];
        } else if has(b"FAKE-NTP") {
            h.constants = vec![rollover_model::ConstantHit {
                name: "ntp-unix-offset".into(),
                value: 2_208_988_800,
                offset: 0x40,
                how: "data".into(),
                count: 1,
            }];
        }
        h
    }
}

#[test]
fn static_binaries_and_heuristic_rules_with_canned_facts() {
    let t = Tree::new("heur");
    let st = |marker: &[u8]| {
        SynthElf {
            e_type: 2,
            interp: None,
            needed: vec![],
            no_dynamic: true,
            rodata: marker.to_vec(),
            ..SynthElf::default()
        }
        .build()
    };
    t.put("bin/musl-old", &st(b"FAKE-MUSL-OLD"))
        .put("bin/musl-new", &st(b"FAKE-MUSL-NEW"))
        .put("bin/glibc-stripped", &st(b"FAKE-GLIBC-STRIPPED"))
        .put("bin/glibc-legacy", &st(b"FAKE-GLIBC-LEGACY"))
        .put("bin/glibc-cxx", &st(b"FAKE-GLIBC-CXX"))
        .put("bin/unknown", &st(b"nothing"))
        .put(
            "bin/trunc",
            &prog(vec![g("time", "GLIBC_2.4")], b"FAKE-TRUNC"),
        )
        .put("bin/ntp", &prog(vec![g("puts", "GLIBC_2.4")], b"FAKE-NTP"))
        .put("usr/sbin/gpsd", &prog(vec![g("puts", "GLIBC_2.4")], b""));
    let kb = Kb::embedded().unwrap();
    let r = scan(
        &t.0,
        &kb,
        &ScanOptions {
            reproducible: true,
            heuristics: Some(heuristics::HeuristicsHandle(std::sync::Arc::new(
                FakeHeuristics,
            ))),
            ..Default::default()
        },
    )
    .unwrap();
    let verdict = |p: &str| {
        let o = obj(&r, p);
        (o.time_abi, rules(o))
    };
    assert_eq!(
        verdict("bin/musl-old"),
        (TimeAbi::Time32, vec!["RO-HEU-001"])
    );
    assert_eq!(obj(&r, "bin/musl-old").status, Status::AtRisk);
    assert_eq!(
        verdict("bin/musl-new"),
        (TimeAbi::Time64, vec!["RO-HEU-002"])
    );
    assert_eq!(obj(&r, "bin/musl-new").status, Status::NoIssueFound);
    // glibc >= 2.31 has both code paths: no decision without a symbol table.
    assert_eq!(
        verdict("bin/glibc-stripped"),
        (TimeAbi::Unknown, vec!["RO-ABI-011"])
    );
    assert_eq!(
        obj(&r, "bin/glibc-stripped").unknown_reason,
        Some(rollover_model::UnknownReason::StaticUndecided)
    );
    assert_eq!(
        verdict("bin/glibc-legacy"),
        (TimeAbi::Time32, vec!["RO-HEU-001"])
    );
    assert_eq!(
        verdict("bin/glibc-cxx"),
        (TimeAbi::Mixed, vec!["RO-HEU-003"])
    );
    assert_eq!(
        verdict("bin/unknown"),
        (TimeAbi::Unknown, vec!["RO-ABI-011"])
    );
    assert!(rules(obj(&r, "bin/trunc")).contains(&"RO-HEU-004"));
    assert_eq!(rules(obj(&r, "bin/ntp")), ["RO-NTP-002"]);
    assert_eq!(rules(obj(&r, "usr/sbin/gpsd")), ["RO-GPS-001"]);
    assert!(obj(&r, "bin/musl-old").heuristics.is_some());
}
