//! DWARF assist (RO-LIB-002): time types in the interfaces of two small libraries built
//! with debug information (tests/data/README.md).

use rollover_elf::{Needles, Options, parse};

fn dwarf_of(name: &str) -> rollover_model::DwarfSummary {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(path).expect("fixture");
    let opts = Options {
        needles: Needles::new(Vec::<Vec<u8>>::new(), Vec::<Vec<u8>>::new()),
    };
    parse(&data, &opts)
        .expect("parse")
        .dwarf
        .expect("debug info")
}

#[test]
fn libmix_passes_struct_timespec() {
    let d = dwarf_of("libmix-dbg-x86_64.so");
    assert!(!d.truncated);
    let f: Vec<(&str, &[String])> = d
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f.time_types.as_slice()))
        .collect();
    assert_eq!(
        f,
        [
            ("mix_now", &["struct timespec".to_owned()][..]),
            ("mix_seconds", &["struct timespec".to_owned()][..]),
        ]
    );
}

#[test]
fn libplain_passes_no_time_type() {
    let d = dwarf_of("libplain-dbg-x86_64.so");
    let names: Vec<&str> = d.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["plain_add", "plain_clock_ok"]);
    assert!(d.functions.iter().all(|f| f.time_types.is_empty()));
}

#[test]
fn truncated_sections_do_not_panic() {
    let path = format!(
        "{}/tests/data/libmix-dbg-x86_64.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let data = std::fs::read(path).expect("fixture");
    for cut in (0..data.len()).step_by(97) {
        let _ = rollover_elf::dwarf::summary(true, |n| match n {
            ".debug_info" => data.get(cut..),
            ".debug_abbrev" => data.get(..cut),
            _ => None,
        });
    }
}
