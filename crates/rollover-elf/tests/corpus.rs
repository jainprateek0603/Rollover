//! Cross-checks the ELF reader on the Tier 1 corpus when it has been built
//! (`python3 corpus/build.py`); does nothing otherwise.
//!
//! For every probe, the `strip` and `sstrip` variants must give the same dynamic facts as
//! the unstripped file: this exercises the reader for files without section headers.

use std::path::{Path, PathBuf};

use rollover_elf::{Options, parse};

fn corpus_out() -> Option<PathBuf> {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/out");
    out.join("manifest.json").exists().then_some(out)
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else if p.extension().is_none_or(|x| x != "json") {
            out.push(p);
        }
    }
}

#[test]
fn stripped_variants_match_unstripped() {
    let Some(out) = corpus_out() else {
        eprintln!("corpus/out not built; skipped");
        return;
    };
    let mut all = Vec::new();
    files(&out, &mut all);
    let mut compared = 0;
    for p in &all {
        let s = p.to_string_lossy();
        if !s.contains("-none/") {
            continue;
        }
        let base = parse(&std::fs::read(p).unwrap(), &Options::default()).unwrap();
        assert!(base.warnings.is_empty(), "{s}: {:?}", base.warnings);
        for kind in ["-strip/", "-sstrip/"] {
            let q = PathBuf::from(s.replace("-none/", kind));
            let f = parse(&std::fs::read(&q).unwrap(), &Options::default()).unwrap();
            let ctx = q.display();
            assert_eq!(f.interp, base.interp, "{ctx}");
            assert_eq!(f.needed, base.needed, "{ctx}");
            assert_eq!(f.imports, base.imports, "{ctx}");
            assert_eq!(f.linkage, base.linkage, "{ctx}");
            assert_eq!(f.kind, base.kind, "{ctx}");
            compared += 1;
        }
        // glibc imports from libc are versioned.
        if base
            .interp
            .as_ref()
            .is_some_and(|i| i.lossy().contains("ld-linux"))
            || base.needed.iter().any(|n| n.as_bytes() == b"libc.so.6")
        {
            assert!(
                base.imports.iter().any(|i| i
                    .version
                    .as_ref()
                    .is_some_and(|v| v.lossy().starts_with("GLIBC_"))),
                "{s}: no GLIBC_ versions"
            );
        }
    }
    eprintln!("compared {compared} stripped files");
    assert!(compared > 0);
}
