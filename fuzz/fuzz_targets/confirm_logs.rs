//! Parsers of `rollover confirm` on arbitrary bytes: QEMU `-strace` output and the clock
//! shim's log (both written inside the sandbox, so a guest controls them), ELF header
//! facts used to pick QEMU, and the NTP reply builder. Checks that they terminate
//! without panicking and that counts are consistent.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rollover_emu::{elf, logs, ntp};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    for is32 in [true, false] {
        let counts = logs::strace_counts(&text, is32);
        let total: u64 = counts.iter().map(|c| c.count).sum();
        assert!(total <= text.lines().count() as u64);
    }
    for e in logs::shim_events(&text) {
        assert!(!e.kind.is_empty());
    }
    if let Some(t) = elf::target(data) {
        let _ = t.qemu();
        let _ = t.is_32bit();
    }
    let _ = elf::has_interp(data);
    if let Some(r) = ntp::reply(data, ntp::ERA1_START, 0) {
        assert_eq!(r[0] & 7, 4);
    }
});
