//! The DWARF reader of the RO-LIB-002 assist on arbitrary section contents: must not
//! panic or hang. Byte 0 picks the byte order and byte 1 the share of .debug_info; the
//! rest is split into .debug_info, .debug_abbrev and .debug_str.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let little = data[0] & 1 == 0;
    let rest = &data[2..];
    let a = rest.len() * usize::from(data[1]) / 256;
    let (info, tail) = rest.split_at(a);
    let (abbrev, strs) = tail.split_at(tail.len() / 2);
    let _ = rollover_elf::dwarf::summary(little, |name| match name {
        ".debug_info" => Some(info),
        ".debug_abbrev" => Some(abbrev),
        ".debug_str" => Some(strs),
        _ => None,
    });
});
