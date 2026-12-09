//! The dynamic-segment reader (symbols, hash tables, symbol versions) on arbitrary bytes,
//! with the file mapped at virtual address 0 (see `rollover_elf::dynamic::fuzz_read`).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rollover_elf::dynamic::fuzz_read(data);
});
