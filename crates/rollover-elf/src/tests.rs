use super::*;
use crate::synth::SynthElf;
use rollover_model::Import;

fn opts() -> Options {
    Options {
        needles: Needles::new(
            [b"clock_gettime".to_vec(), b"__clock_gettime64".to_vec()],
            [b"/rustc/".to_vec()],
        ),
    }
}

fn glibc_imports() -> Vec<crate::synth::SynthImport> {
    vec![
        (
            b"time".to_vec(),
            Some((b"GLIBC_2.4".to_vec(), b"libc.so.6".to_vec())),
        ),
        (
            b"__clock_gettime64".to_vec(),
            Some((b"GLIBC_2.34".to_vec(), b"libc.so.6".to_vec())),
        ),
        (b"helper".to_vec(), None),
    ]
}

fn import(name: &str, version: Option<&str>) -> Import {
    Import {
        name: name.into(),
        version: version.map(Into::into),
        version_file: version.map(|_| "libc.so.6".into()),
        weak: false,
    }
}

#[test]
fn synthetic_dynamic_executable_all_layouts() {
    for is64 in [false, true] {
        for le in [true, false] {
            for gnu_hash in [false, true] {
                for sections in [false, true] {
                    let e = SynthElf {
                        is64,
                        le,
                        gnu_hash,
                        sections,
                        imports: glibc_imports(),
                        exports: vec![(b"exported".to_vec(), None)],
                        rodata: b"\0clock_gettime\0".to_vec(),
                        ..SynthElf::default()
                    };
                    let f = parse(&e.build(), &opts()).unwrap();
                    let ctx = format!("is64={is64} le={le} gnu={gnu_hash} sections={sections}");
                    assert_eq!(
                        f.class,
                        if is64 {
                            ElfClass::Elf64
                        } else {
                            ElfClass::Elf32
                        },
                        "{ctx}"
                    );
                    assert_eq!(f.kind, ElfKind::PieExecutable, "{ctx}");
                    assert_eq!(f.linkage, Linkage::Dynamic, "{ctx}");
                    assert_eq!(
                        f.interp.as_ref().unwrap().as_bytes(),
                        b"/lib/ld-linux-armhf.so.3"
                    );
                    assert_eq!(f.needed, vec![ByteStr::from("libc.so.6")], "{ctx}");
                    assert_eq!(
                        f.imports,
                        vec![
                            import("time", Some("GLIBC_2.4")),
                            import("__clock_gettime64", Some("GLIBC_2.34")),
                            import("helper", None)
                        ],
                        "{ctx}"
                    );
                    assert_eq!(f.exports.len(), 1, "{ctx}");
                    assert_eq!(f.strings.len(), 1, "{ctx}");
                    assert_eq!(f.strings[0].text, "clock_gettime");
                    assert_eq!(
                        f.sections,
                        if sections {
                            SectionState::Stripped
                        } else {
                            SectionState::Missing
                        }
                    );
                    assert!(f.warnings.is_empty(), "{ctx}: {:?}", f.warnings);
                }
            }
        }
    }
}

#[test]
fn shared_library_with_version_definitions() {
    let e = SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        soname: Some(b"libc.so.6".to_vec()),
        exports: vec![
            (b"time".to_vec(), Some(b"GLIBC_2.4".to_vec())),
            (b"__clock_gettime64".to_vec(), Some(b"GLIBC_2.34".to_vec())),
        ],
        symtab: true,
        ..SynthElf::default()
    };
    let f = parse(&e.build(), &opts()).unwrap();
    assert_eq!(f.kind, ElfKind::SharedLibrary);
    assert_eq!(f.linkage, Linkage::Dynamic);
    assert_eq!(f.soname, Some("libc.so.6".into()));
    assert_eq!(
        f.verdefs,
        vec![ByteStr::from("GLIBC_2.4"), ByteStr::from("GLIBC_2.34")]
    );
    assert_eq!(f.exports[1].version, Some("GLIBC_2.34".into()));
    assert_eq!(f.sections, SectionState::Present);
}

#[test]
fn rpath_and_runpath_are_split_at_colons() {
    let e = SynthElf {
        rpath: Some(b"$ORIGIN/../lib:/opt/x".to_vec()),
        runpath: Some(b"/usr/local/lib".to_vec()),
        sections: false,
        ..SynthElf::default()
    };
    let f = parse(&e.build(), &opts()).unwrap();
    assert_eq!(
        f.rpath,
        vec![ByteStr::from("$ORIGIN/../lib"), ByteStr::from("/opt/x")]
    );
    assert_eq!(f.runpath, vec![ByteStr::from("/usr/local/lib")]);
}

#[test]
fn static_and_static_pie_linkage() {
    let stat = SynthElf {
        e_type: 2,
        interp: None,
        needed: vec![],
        no_dynamic: true,
        ..SynthElf::default()
    };
    let f = parse(&stat.build(), &opts()).unwrap();
    assert_eq!((f.kind, f.linkage), (ElfKind::Executable, Linkage::Static));
    let spie = SynthElf {
        interp: None,
        needed: vec![],
        ..SynthElf::default()
    };
    let f = parse(&spie.build(), &opts()).unwrap();
    assert_eq!(
        (f.kind, f.linkage),
        (ElfKind::PieExecutable, Linkage::StaticPie)
    );
}

#[test]
fn rust_markers() {
    let e = SynthElf {
        rodata: b"/rustc/abc/library/std/src/time.rs\0".to_vec(),
        ..SynthElf::default()
    };
    assert_eq!(
        parse(&e.build(), &opts()).unwrap().runtime,
        Some(Runtime::Rust)
    );
    let e = SynthElf {
        exports: vec![(
            b"_ZN3std4time7Instant3now17h0123456789abcdefE".to_vec(),
            None,
        )],
        ..SynthElf::default()
    };
    assert_eq!(
        parse(&e.build(), &opts()).unwrap().runtime,
        Some(Runtime::Rust)
    );
    assert_eq!(
        parse(&SynthElf::default().build(), &opts())
            .unwrap()
            .runtime,
        None
    );
}

#[test]
fn rejects_non_elf_and_survives_truncation() {
    assert_eq!(parse(b"#!/bin/sh\n", &opts()), Err(ElfError::NotElf));
    let full = SynthElf {
        imports: glibc_imports(),
        ..SynthElf::default()
    }
    .build();
    for len in 0..full.len() {
        let _ = parse(&full[..len], &opts());
    }
    // Flip every byte of the header and dynamic area one at a time.
    for i in 0..full.len().min(2048) {
        let mut d = full.clone();
        d[i] ^= 0xff;
        let _ = parse(&d, &opts());
    }
}

#[test]
fn huge_counts_do_not_allocate() {
    let mut d = SynthElf::default().build();
    // e_phnum and e_shnum at their maximum: goblin's sanity check must refuse them.
    d[44..46].copy_from_slice(&0xffffu16.to_le_bytes());
    d[48..50].copy_from_slice(&0xffffu16.to_le_bytes());
    let f = parse(&d, &opts()).unwrap();
    assert!(!f.warnings.is_empty());
}

#[test]
fn gnu_hash_without_exports_falls_back_to_layout() {
    for sections in [false, true] {
        let e = SynthElf {
            gnu_hash: true,
            sections,
            imports: glibc_imports(),
            ..SynthElf::default()
        };
        let f = parse(&e.build(), &opts()).unwrap();
        assert_eq!(f.imports.len(), 3, "sections={sections}");
        assert!(f.warnings.is_empty(), "{:?}", f.warnings);
    }
}
