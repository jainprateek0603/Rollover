//! Whole-file ELF fact extraction on arbitrary bytes: must not panic or hang.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rollover_elf::{Needles, Options, parse};

fn options() -> &'static Options {
    static OPTS: OnceLock<Options> = OnceLock::new();
    OPTS.get_or_init(|| Options {
        needles: Needles::new(
            [
                b"clock_gettime".to_vec(),
                b"__clock_gettime64".to_vec(),
                b"time".to_vec(),
            ],
            [b"uClibc-ng release".to_vec(), b"/rustc/".to_vec()],
        ),
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = parse(data, options());
});
