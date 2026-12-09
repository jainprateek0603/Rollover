//! Facts from firmware images and from files of root file systems that are not ELF
//! userland (docs/ARCHITECTURE.md 13): the kernel version banner and embedded
//! configuration, ext2/3/4, XFS and SquashFS superblocks, TZif headers and component
//! versions (BusyBox, gpsd, e2fsprogs).
//!
//! Every function takes bytes the caller has already read with a size cap and returns
//! facts; nothing here opens files or judges risk. All parsers are bounded: they scan the
//! given slice once, never allocate in proportion to values read from the input, and cap
//! decompression output.
#![forbid(unsafe_code)]

use std::io::Read;

use rollover_model::{ElfClass, FsKind, KernelConfig};

/// Largest decompressed embedded kernel configuration read.
pub const MAX_IKCONFIG: usize = 1 << 20;

// ---------------------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------------------

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() {
        return None;
    }
    let first = needle[0];
    let mut i = from;
    while i + needle.len() <= hay.len() {
        let p = hay[i..hay.len() - needle.len() + 1]
            .iter()
            .position(|&b| b == first)?;
        let s = i + p;
        if &hay[s..s + needle.len()] == needle {
            return Some(s);
        }
        i = s + 1;
    }
    None
}

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}
fn u16be(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn u32be(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?))
}

/// NUL-terminated strings of printable ASCII (at least `min` bytes) with their offsets.
/// A string counts only when it is preceded by a NUL byte or the start of the data, so
/// tails of longer strings are not returned twice.
pub fn c_strings(data: &[u8], min: usize) -> impl Iterator<Item = (usize, &[u8])> + '_ {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < data.len() {
            let start = i;
            while i < data.len() && (0x20..0x7f).contains(&data[i]) {
                i += 1;
            }
            let end = i;
            let terminated = i < data.len() && data[i] == 0;
            let anchored = start == 0 || data[start - 1] == 0;
            i += 1;
            if terminated && anchored && end - start >= min {
                return Some((start, &data[start..end]));
            }
        }
        None
    })
}

fn printable(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '?'
            }
        })
        .collect()
}

/// Dotted decimal version prefix ("1.33.2.git" -> [1, 33, 2]).
pub fn version_numbers(s: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in s.split('.') {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() || digits.len() > 6 {
            break;
        }
        out.push(digits.parse().unwrap_or(0));
        if digits.len() != part.len() {
            break;
        }
    }
    out
}

/// Compares dotted versions numerically (missing parts count as 0).
pub fn version_lt(a: &str, b: &str) -> bool {
    let (x, y) = (version_numbers(a), version_numbers(b));
    let n = x.len().max(y.len());
    for k in 0..n {
        let (p, q) = (
            x.get(k).copied().unwrap_or(0),
            y.get(k).copied().unwrap_or(0),
        );
        if p != q {
            return p < q;
        }
    }
    false
}

// ---------------------------------------------------------------------------------------
// Kernel
// ---------------------------------------------------------------------------------------

/// The kernel version banner (`linux_banner`: `Linux version <release> (<user>@<host>)
/// (<compiler> ...) #<n> ...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Banner {
    pub offset: u64,
    pub version: String,
    pub text: String,
    /// Compiler program of the build, e.g. `arm-openwrt-linux-muslgnueabi-gcc`.
    pub compiler: Option<String>,
}

/// Finds the first kernel version banner in `data`.
pub fn kernel_banner(data: &[u8]) -> Option<Banner> {
    const KEY: &[u8] = b"Linux version ";
    let mut from = 0;
    while let Some(p) = find(data, KEY, from) {
        from = p + 1;
        let rest = &data[p..];
        let end = rest
            .iter()
            .take(512)
            .position(|&b| !(0x20..0x7f).contains(&b))
            .unwrap_or(rest.len().min(512));
        let line = &rest[..end];
        let after = &line[KEY.len()..];
        if !after.first().is_some_and(u8::is_ascii_digit) {
            continue; // a format string such as "Linux version %s"
        }
        let vend = after.iter().position(|&b| b == b' ').unwrap_or(after.len());
        let version = printable(&after[..vend]);
        if version.len() > 64 || version_numbers(&version).len() < 2 {
            continue;
        }
        let text = printable(line);
        return Some(Banner {
            offset: p as u64,
            compiler: banner_compiler(&text),
            version,
            text,
        });
    }
    None
}

/// The compiler program from a banner: the first word of the second parenthesised group.
fn banner_compiler(text: &str) -> Option<String> {
    let mut groups = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    start = i + 1;
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    groups.push(&text[start..i]);
                }
            }
            _ => {}
        }
        if groups.len() == 2 {
            break;
        }
    }
    let word = groups.get(1)?.split_whitespace().next()?;
    Some(word.to_string())
}

/// Word size from a compiler program name (`<triplet>-gcc`); `None` for a bare `gcc` or
/// an unknown architecture.
pub fn class_from_compiler(compiler: &str) -> Option<ElfClass> {
    let arch = compiler.split('-').next()?;
    if compiler == arch {
        return None; // no triplet
    }
    const B64: [&str; 10] = [
        "aarch64",
        "aarch64_be",
        "x86_64",
        "mips64",
        "mips64el",
        "powerpc64",
        "powerpc64le",
        "riscv64",
        "s390x",
        "loongarch64",
    ];
    const B32: [&str; 16] = [
        "arm", "armeb", "armel", "armhf", "i386", "i486", "i586", "i686", "mips", "mipsel",
        "powerpc", "riscv32", "m68k", "sh4", "xtensa", "arc",
    ];
    if B64.contains(&arch) || arch.starts_with("sparc64") || arch.starts_with("ppc64") {
        Some(ElfClass::Elf64)
    } else if B32.contains(&arch)
        || (arch.starts_with("arm") && !arch.starts_with("arm64"))
        || arch == "ppc"
    {
        Some(ElfClass::Elf32)
    } else {
        None
    }
}

/// Word size of a kernel image: from its configuration (`CONFIG_64BIT`), else from the
/// compiler triplet in its banner. Returns the class and how it was told.
pub fn kernel_class(
    config: Option<&KernelConfig>,
    compiler: Option<&str>,
) -> (Option<ElfClass>, Option<String>) {
    if let Some(c) = config {
        let class = if c.sixty_four_bit {
            ElfClass::Elf64
        } else {
            ElfClass::Elf32
        };
        return (
            Some(class),
            Some("embedded configuration (CONFIG_64BIT)".into()),
        );
    }
    if let Some(class) = compiler.and_then(class_from_compiler) {
        return (
            Some(class),
            Some(format!("compiler triplet {}", compiler.unwrap_or_default())),
        );
    }
    (None, None)
}

/// The embedded kernel configuration (`CONFIG_IKCONFIG`: gzip data between the markers
/// `IKCFG_ST` and `IKCFG_ED`), decompressed up to [`MAX_IKCONFIG`] bytes.
pub fn ikconfig(data: &[u8]) -> Option<String> {
    let p = find(data, b"IKCFG_ST", 0)? + 8;
    let gz = data.get(p..)?;
    if !gz.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let mut out = Vec::new();
    let mut dec = flate2::read::GzDecoder::new(gz).take(MAX_IKCONFIG as u64);
    // A truncated or corrupt stream still yields what was decoded so far.
    let _ = dec.read_to_end(&mut out);
    if out.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// The facts of a kernel `.config` text that the rules use.
pub fn kernel_config(text: &str) -> KernelConfig {
    let mut c = KernelConfig {
        sixty_four_bit: false,
        compat_32bit_time: None,
    };
    for line in text.lines().map(str::trim) {
        match line {
            "CONFIG_64BIT=y" => c.sixty_four_bit = true,
            "CONFIG_COMPAT_32BIT_TIME=y" => c.compat_32bit_time = Some(true),
            "# CONFIG_COMPAT_32BIT_TIME is not set" => c.compat_32bit_time = Some(false),
            _ => {}
        }
    }
    c
}

// ---------------------------------------------------------------------------------------
// File systems
// ---------------------------------------------------------------------------------------

/// A superblock Rollover parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub kind: FsKind,
    pub inode_size: Option<u16>,
    pub bigtime: Option<bool>,
    pub max_year: Option<u16>,
    pub detail: String,
}

/// Bytes needed from the start of a file system to identify it with [`superblock`].
pub const SUPERBLOCK_BYTES: usize = 2048;

/// Identifies an ext2/3/4, XFS or SquashFS file system from its first
/// [`SUPERBLOCK_BYTES`] bytes.
pub fn superblock(head: &[u8]) -> Option<Superblock> {
    ext(head).or_else(|| xfs(head)).or_else(|| squashfs(head))
}

/// ext2/3/4: superblock at byte 1024, magic 0xEF53 at 0x38.
fn ext(head: &[u8]) -> Option<Superblock> {
    let sb = head.get(1024..2048)?;
    if u16le(sb, 0x38)? != 0xEF53 {
        return None;
    }
    let inodes = u32le(sb, 0x00)?;
    let log_block = u32le(sb, 0x18)?;
    let rev = u32le(sb, 0x4C)?;
    if inodes == 0 || log_block > 6 || rev > 1 {
        return None;
    }
    let block = 1024u32 << log_block;
    let inode_size = if rev == 0 { 128 } else { u16le(sb, 0x58)? };
    if inode_size < 128 || !inode_size.is_power_of_two() || u32::from(inode_size) > block {
        return None;
    }
    let compat = u32le(sb, 0x5C)?;
    let incompat = u32le(sb, 0x60)?;
    let ro_compat = u32le(sb, 0x64)?;
    // EXTENTS, 64BIT, FLEX_BG; HUGE_FILE, GDT_CSUM, DIR_NLINK, EXTRA_ISIZE, METADATA_CSUM.
    let kind = if incompat & (0x40 | 0x80 | 0x200) != 0
        || ro_compat & (0x8 | 0x10 | 0x20 | 0x40 | 0x400) != 0
    {
        FsKind::Ext4
    } else if compat & 0x4 != 0 {
        FsKind::Ext3
    } else {
        FsKind::Ext2
    };
    let extra = if inode_size > 128 {
        u16le(sb, 0x15C).unwrap_or(0)
    } else {
        0
    };
    Some(Superblock {
        kind,
        inode_size: Some(inode_size),
        bigtime: None,
        max_year: Some(if inode_size >= 256 { 2446 } else { 2038 }),
        detail: format!(
            "{}: {inode_size}-byte inodes, {block}-byte blocks, revision {rev}, minimum extra inode size {extra}",
            kind.name()
        ),
    })
}

/// XFS: big-endian superblock at byte 0, magic `XFSB`; `bigtime` is bit 3 of
/// `sb_features_incompat` (offset 216) on version 5 file systems.
fn xfs(head: &[u8]) -> Option<Superblock> {
    if head.get(..4)? != b"XFSB" {
        return None;
    }
    let block = u32be(head, 4)?;
    if !(512..=65536).contains(&block) || !block.is_power_of_two() {
        return None;
    }
    let version = u16be(head, 100)? & 0xF;
    let (bigtime, detail) = match version {
        5 => {
            let incompat = u32be(head, 216)?;
            let b = incompat & (1 << 3) != 0;
            (
                b,
                format!(
                    "xfs: version 5, {block}-byte blocks, bigtime {}",
                    if b { "on" } else { "off" }
                ),
            )
        }
        4 => (
            false,
            format!("xfs: version 4 (no bigtime feature), {block}-byte blocks"),
        ),
        _ => return None,
    };
    Some(Superblock {
        kind: FsKind::Xfs,
        inode_size: None,
        bigtime: Some(bigtime),
        max_year: Some(if bigtime { 2486 } else { 2038 }),
        detail,
    })
}

/// SquashFS: magic `hsqs` (little-endian) or `sqsh` (big-endian), major version at 28.
fn squashfs(head: &[u8]) -> Option<Superblock> {
    let (major, minor, endian) = match head.get(..4)? {
        b"hsqs" => (u16le(head, 28)?, u16le(head, 30)?, "little-endian"),
        b"sqsh" => (u16be(head, 28)?, u16be(head, 30)?, "big-endian"),
        _ => return None,
    };
    if !(1..=4).contains(&major) {
        return None;
    }
    Some(Superblock {
        kind: FsKind::Squashfs,
        inode_size: None,
        bigtime: None,
        max_year: Some(2106),
        detail: format!("squashfs {major}.{minor} ({endian}): unsigned 32-bit timestamps"),
    })
}

/// File system named by an unblob handler, for the kinds Rollover does not parse itself.
/// Returns the kind and the last year its timestamps represent (docs/RESEARCH.md 5).
pub fn handler_filesystem(handler: &str) -> Option<(FsKind, u16)> {
    if handler.starts_with("squashfs") {
        Some((FsKind::Squashfs, 2106))
    } else if handler.starts_with("jffs2") {
        Some((FsKind::Jffs2, 2106))
    } else if handler == "fat" || handler.starts_with("fat") {
        Some((FsKind::Fat, 2107))
    } else if handler.starts_with("exfat") {
        Some((FsKind::Exfat, 2107))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------------------
// TZif
// ---------------------------------------------------------------------------------------

/// TZif format version (1-4) from the first five bytes of a file.
pub fn tzif_version(head: &[u8]) -> Option<u8> {
    if head.get(..4)? != b"TZif" {
        return None;
    }
    match *head.get(4)? {
        0 => Some(1),
        b @ b'2'..=b'9' => Some(b - b'0'),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------
// Components
// ---------------------------------------------------------------------------------------

/// A component version read from a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentVersion {
    pub version: String,
    pub offset: u64,
    /// How it was read.
    pub evidence: String,
}

/// BusyBox: the banner `BusyBox v<version> (<build info>)` of `libbb/messages.c`.
pub fn busybox_version(data: &[u8]) -> Option<ComponentVersion> {
    let mut from = 0;
    while let Some(p) = find(data, b"BusyBox v", from) {
        from = p + 1;
        let rest = &data[p + 9..];
        let end = rest
            .iter()
            .take(40)
            .position(|&b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_'))
            .unwrap_or(0);
        let v = printable(&rest[..end]);
        if version_numbers(&v).len() >= 2 {
            return Some(ComponentVersion {
                evidence: format!("banner \"BusyBox v{v}\" at offset {p}"),
                version: v,
                offset: p as u64,
            });
        }
    }
    None
}

/// Whether a BusyBox binary lists an applet in its name table (`applet_names`, the
/// NUL-separated names generated by `applets/applet_tables.c`).
pub fn busybox_has_applet(data: &[u8], applet: &str) -> bool {
    let mut needle = Vec::with_capacity(applet.len() + 2);
    needle.push(0);
    needle.extend_from_slice(applet.as_bytes());
    needle.push(0);
    find(data, &needle, 0).is_some()
}

fn is_version_string(s: &[u8], major: &[u8], parts: std::ops::RangeInclusive<usize>) -> bool {
    let Ok(t) = std::str::from_utf8(s) else {
        return false;
    };
    let fields: Vec<&str> = t.split('.').collect();
    parts.contains(&fields.len())
        && fields[0].as_bytes() == major
        && fields
            .iter()
            .all(|f| !f.is_empty() && f.len() <= 3 && f.bytes().all(|b| b.is_ascii_digit()))
}

/// gpsd: the daemon prints `%s: %s (revision %s)` with `VERSION` for `-V`; the version is
/// a separate string `3.<minor>[.<patch>]`. Takes the such string closest to the format
/// string, within 4 KiB (other `3.x` strings, such as protocol versions, also occur).
pub fn gpsd_version(data: &[u8]) -> Option<ComponentVersion> {
    near_version(
        data,
        b"%s: %s (revision %s)",
        b"3",
        2..=3,
        "gpsd's `-V` format",
    )
}

fn near_version(
    data: &[u8],
    marker: &[u8],
    major: &[u8],
    parts: std::ops::RangeInclusive<usize>,
    what: &str,
) -> Option<ComponentVersion> {
    let at = find(data, marker, 0)?;
    let (off, s) = c_strings(data, 3)
        .filter(|(_, s)| is_version_string(s, major, parts.clone()))
        .min_by_key(|(off, _)| off.abs_diff(at))?;
    if off.abs_diff(at) > 4096 {
        return None;
    }
    let v = printable(s);
    Some(ComponentVersion {
        evidence: format!(
            "version string \"{v}\" at offset {off}, the closest one to {what} at offset {at}"
        ),
        version: v,
        offset: off as u64,
    })
}

/// e2fsprogs `mke2fs`: prints `mke2fs %s (%s)` with `E2FSPROGS_VERSION` and
/// `E2FSPROGS_DATE`, separate strings in read-only data. Takes the `1.<minor>.<patch>`
/// string closest to the format string.
pub fn mke2fs_version(data: &[u8]) -> Option<ComponentVersion> {
    near_version(
        data,
        b"mke2fs %s (%s)",
        b"1",
        3..=3,
        "mke2fs's version format",
    )
}

#[cfg(test)]
mod tests;
