//! Loader configuration parsers and the glob matcher on arbitrary bytes.
//!
//! The input is split at the first NUL: the part before is parsed as `/etc/ld.so.conf`
//! and as a musl path file and used as a glob pattern; the part after is the text the
//! pattern is matched against. Checks that parsing and matching terminate without
//! panicking and that parsed entries are non-empty and free of separators.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rollover_analysis::glob::glob_match;
use rollover_analysis::link::{parse_ld_so_conf, parse_musl_path};

fuzz_target!(|data: &[u8]| {
    let (conf, text) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &b""[..]),
    };
    let (dirs, includes) = parse_ld_so_conf(conf);
    for d in &dirs {
        assert!(!d.is_empty());
        assert!(!d.iter().any(|&b| b == b':' || b == b',' || b == b'#' || b.is_ascii_whitespace()));
    }
    for i in &includes {
        assert!(!i.is_empty() && !i.iter().any(|b| b.is_ascii_whitespace()));
    }
    for d in parse_musl_path(conf) {
        assert!(!d.is_empty() && !d.contains(&b'\n') && !d.contains(&b':'));
    }
    let _ = glob_match(conf, text, true);
    let _ = glob_match(conf, text, false);
});
