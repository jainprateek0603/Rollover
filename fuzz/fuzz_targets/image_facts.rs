//! Firmware image parsers (rollover-image) on arbitrary bytes: kernel banner and
//! embedded configuration, superblocks, TZif header, component versions. Checks that they
//! terminate without panicking and that what they return is consistent with the input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rollover_image::*;

fuzz_target!(|data: &[u8]| {
    if let Some(b) = kernel_banner(data) {
        assert!((b.offset as usize) < data.len());
        assert!(!b.version.is_empty() && b.version.len() <= 64);
        if let Some(c) = &b.compiler {
            let _ = class_from_compiler(c);
        }
    }
    if let Some(cfg) = ikconfig(data) {
        assert!(cfg.len() <= MAX_IKCONFIG * 3); // lossy UTF-8 may expand bytes
        let _ = kernel_config(&cfg);
    }
    if let Some(s) = superblock(data) {
        assert!(s.max_year.is_some());
    }
    let _ = tzif_version(data);
    for v in [busybox_version(data), gpsd_version(data), mke2fs_version(data)]
        .into_iter()
        .flatten()
    {
        assert!((v.offset as usize) < data.len());
    }
    let _ = busybox_has_applet(data, "ntpd");
});
