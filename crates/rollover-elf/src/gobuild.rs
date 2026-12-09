//! Go build information (`runtime/debug.BuildInfo` as embedded by the Go linker).
//!
//! Layout, from Go's `debug/buildinfo` package: a 32-byte header at a 16-byte aligned
//! address starting with `"\xff Go buildinf:"`, then the pointer size (byte 14) and flags
//! (byte 15). With flag bit 1 (`flagsVersionInl`, Go 1.18 and later) the version and the
//! module information follow the header as varint-length-prefixed strings. Older binaries
//! store two pointers at offset 16 to Go string headers (data pointer, length); flag bit 0
//! then means big-endian pointers.

use crate::read::{Ctx, Mapper};

pub const MAGIC: &[u8] = b"\xff Go buildinf:";
const MAX_STR: usize = 1 << 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoInfo {
    pub version: Option<String>,
    pub goarch: Option<String>,
}

/// Finds the build-info header in `region` (a section or segment starting at file offset
/// `base`) and decodes it. Only 16-byte aligned file offsets are tried, as Go does.
pub fn find(data: &[u8], base: usize, region: &[u8], mapper: &Mapper) -> Option<GoInfo> {
    let start = (16 - base % 16) % 16;
    let mut i = start;
    while i + 32 <= region.len() {
        if region[i..].starts_with(MAGIC) {
            return decode(data, &region[i..], mapper);
        }
        i += 16;
    }
    None
}

fn uvarint(b: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    for (i, &byte) in b.iter().enumerate().take(10) {
        x |= u64::from(byte & 0x7f) << (7 * i);
        if byte < 0x80 {
            return Some((x, i + 1));
        }
    }
    None
}

fn inline_string(b: &[u8]) -> Option<(&[u8], usize)> {
    let (len, n) = uvarint(b)?;
    let len = usize::try_from(len).ok().filter(|&l| l <= MAX_STR)?;
    Some((b.get(n..n.checked_add(len)?)?, n + len))
}

fn decode(data: &[u8], hdr: &[u8], mapper: &Mapper) -> Option<GoInfo> {
    let ptr_size = *hdr.get(14)? as usize;
    let flags = *hdr.get(15)?;
    let (version, modinfo): (Vec<u8>, Vec<u8>) = if flags & 2 != 0 {
        let rest = hdr.get(32..)?;
        let (v, n) = inline_string(rest)?;
        let m = inline_string(&rest[n..])
            .map(|(m, _)| m)
            .unwrap_or_default();
        (v.to_vec(), m.to_vec())
    } else {
        if ptr_size != 4 && ptr_size != 8 {
            return None;
        }
        let ctx = Ctx {
            is64: ptr_size == 8,
            le: flags & 1 == 0,
        };
        let read_str = |ptr_off: usize| -> Option<Vec<u8>> {
            let hdr_addr = ctx.word(hdr, ptr_off)?;
            let h = mapper.offset(hdr_addr)?;
            let s_addr = ctx.word(data, h)?;
            let s_len = usize::try_from(ctx.word(data, h + ptr_size)?).ok()?;
            if s_len > MAX_STR {
                return None;
            }
            let s = mapper.offset(s_addr)?;
            Some(data.get(s..s.checked_add(s_len)?)?.to_vec())
        };
        (read_str(16)?, read_str(16 + ptr_size).unwrap_or_default())
    };
    let version = String::from_utf8(version)
        .ok()
        .filter(|v| v.starts_with("go"));
    let goarch = String::from_utf8_lossy(&modinfo)
        .lines()
        .find_map(|l| l.strip_prefix("build\tGOARCH="))
        .map(|s| s.trim().to_owned());
    Some(GoInfo { version, goarch })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(flags: u8) -> Vec<u8> {
        let mut h = MAGIC.to_vec();
        h.push(8);
        h.push(flags);
        h.resize(32, 0);
        h
    }

    #[test]
    fn decodes_inline_format() {
        let mut region = vec![0u8; 16];
        let mut h = header(2);
        h.push(8);
        h.extend_from_slice(b"go1.22.4");
        let m = b"0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6path\tcmd\nbuild\tGOARCH=arm\nbuild\tGOOS=linux\n";
        h.push(m.len() as u8);
        h.extend_from_slice(m);
        region.extend_from_slice(&h);
        let got = find(&region, 0, &region, &Mapper::default()).unwrap();
        assert_eq!(got.version.as_deref(), Some("go1.22.4"));
        assert_eq!(got.goarch.as_deref(), Some("arm"));
    }

    #[test]
    fn decodes_pointer_format() {
        // File layout: header at 0, string header at 32, string bytes at 48.
        let mut data = header(0);
        data[16..24].copy_from_slice(&0x1020u64.to_le_bytes()); // -> string header
        data.extend_from_slice(&0x1030u64.to_le_bytes()); // data pointer
        data.extend_from_slice(&8u64.to_le_bytes()); // length
        data.extend_from_slice(b"go1.16.3");
        let mapper = Mapper {
            loads: vec![crate::read::Load {
                vaddr: 0x1000,
                offset: 0,
                filesz: data.len() as u64,
                writable: true,
            }],
        };
        let got = find(&data, 0, &data, &mapper).unwrap();
        assert_eq!(got.version.as_deref(), Some("go1.16.3"));
        assert_eq!(got.goarch, None);
    }

    #[test]
    fn misaligned_or_garbage_is_ignored() {
        let mut region = vec![0u8; 8];
        region.extend_from_slice(&header(2));
        assert_eq!(find(&region, 0, &region, &Mapper::default()), None);
        let mut h = header(2);
        h.extend_from_slice(&[0xff; 12]); // unterminated varint
        assert_eq!(find(&h, 0, &h, &Mapper::default()), None);
    }
}
