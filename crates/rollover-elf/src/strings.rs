//! Strings of interest in read-only data (time-symbol names passed to `dlsym`, C library
//! banners, Rust panic paths).
//!
//! The scanner looks at each run of printable ASCII that ends in a NUL byte. Linkers merge
//! string constants by suffix (`"clock_gettime"` can be the tail of `"__clock_gettime"`),
//! so exact needles are matched against every suffix of a run, and prefix needles anywhere
//! in it. Optionally, whole runs shaped like a three-part version number (`1.2.4`, the
//! bare version string musl keeps in `libc.so`) are reported too.

use std::collections::HashSet;

use rollover_model::StringHit;

/// Longest printable run considered before a NUL byte.
const MAX_RUN: usize = 256;
/// At most this many distinct hits are kept per file.
pub const MAX_HITS: usize = 512;

/// What to look for.
#[derive(Clone, Debug, Default)]
pub struct Needles {
    exact: HashSet<Vec<u8>>,
    prefixes: Vec<Vec<u8>>,
    min_len: usize,
    max_len: usize,
    /// Report whole runs shaped like `<major>.<minor>.<patch>` (see [`is_version_shaped`]).
    versions: bool,
    /// Prefilter: bit `n` of `starts[b]` is set when an exact needle of length `n` starts
    /// with byte `b` (bit 63 stands for every length of 63 or more).
    starts: Vec<u64>,
}

impl Needles {
    /// `exact`: strings that must match a whole (suffix of a) string; `prefixes`: strings
    /// that must start a string, which is then reported in full.
    pub fn new<E, P>(exact: E, prefixes: P) -> Self
    where
        E: IntoIterator<Item = Vec<u8>>,
        P: IntoIterator<Item = Vec<u8>>,
    {
        let exact: HashSet<Vec<u8>> = exact.into_iter().filter(|e| !e.is_empty()).collect();
        let min_len = exact.iter().map(Vec::len).min().unwrap_or(0);
        let max_len = exact.iter().map(Vec::len).max().unwrap_or(0);
        let prefixes = prefixes.into_iter().filter(|p| !p.is_empty()).collect();
        let mut starts = vec![0u64; 256];
        for e in &exact {
            starts[e[0] as usize] |= 1 << e.len().min(63);
        }
        Self {
            exact,
            prefixes,
            min_len,
            max_len,
            versions: false,
            starts,
        }
    }

    /// Also report whole strings shaped like a three-part version number.
    pub fn with_version_strings(mut self) -> Self {
        self.versions = true;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefixes.is_empty() && !self.versions
    }
}

/// `<major>.<minor>.<patch>`: three runs of one to three ASCII digits separated by dots,
/// nothing else (`127.0.0.1` and `v1.2.4` are not).
pub fn is_version_shaped(s: &[u8]) -> bool {
    let parts: Vec<&[u8]> = s.split(|&b| b == b'.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.iter().all(u8::is_ascii_digit))
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\t'
}

/// Scans `region` (file offset `base`), skipping file ranges in `exclude`, and appends new
/// hits to `hits`.
pub fn scan(
    region: &[u8],
    base: usize,
    exclude: &[(usize, usize)],
    needles: &Needles,
    hits: &mut Vec<StringHit>,
    seen: &mut HashSet<String>,
) {
    if needles.is_empty() {
        return;
    }
    for (i, _) in region.iter().enumerate().filter(|&(_, &b)| b == 0) {
        let mut start = i;
        while start > 0 && i - start < MAX_RUN && printable(region[start - 1]) {
            start -= 1;
        }
        if start == i {
            continue;
        }
        let file_off = base + start;
        if exclude
            .iter()
            .any(|&(lo, hi)| file_off >= lo && file_off < hi)
        {
            continue;
        }
        let run = &region[start..i];
        let mut found: Option<(usize, &[u8])> = None;
        if run.len() >= needles.min_len && needles.min_len > 0 {
            let lo = run.len().saturating_sub(needles.max_len);
            let hi = run.len() - needles.min_len;
            for s in lo..=hi {
                let bit = 1u64 << (run.len() - s).min(63);
                if needles.starts[run[s] as usize] & bit != 0 && needles.exact.contains(&run[s..]) {
                    found = Some((s, &run[s..]));
                    break;
                }
            }
        }
        if found.is_none() && needles.versions && is_version_shaped(run) {
            found = Some((0, run));
        }
        if found.is_none() {
            for p in &needles.prefixes {
                if let Some(pos) = run.windows(p.len()).position(|w| w == p.as_slice()) {
                    found = Some((pos, &run[pos..]));
                    break;
                }
            }
        }
        if let Some((s, text)) = found {
            let text = String::from_utf8_lossy(text).into_owned();
            if seen.insert(text.clone()) {
                hits.push(StringHit {
                    text,
                    offset: (file_off + s) as u64,
                });
                if hits.len() >= MAX_HITS {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needles() -> Needles {
        Needles::new(
            [b"clock_gettime".to_vec(), b"__clock_gettime64".to_vec()],
            [b"uClibc-ng release".to_vec()],
        )
    }

    fn run(region: &[u8], exclude: &[(usize, usize)]) -> Vec<StringHit> {
        let mut hits = Vec::new();
        scan(
            region,
            100,
            exclude,
            &needles(),
            &mut hits,
            &mut HashSet::new(),
        );
        hits
    }

    #[test]
    fn finds_exact_suffix_and_prefix_matches() {
        let region =
            b"\x01\x02clock_gettime\0xx__clock_gettime64\0\x00uClibc-ng release version 1.0.43.\0";
        let hits = run(region, &[]);
        let texts: Vec<_> = hits.iter().map(|h| h.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "clock_gettime",
                "__clock_gettime64",
                "uClibc-ng release version 1.0.43."
            ]
        );
        assert_eq!(hits[0].offset, 102);
    }

    #[test]
    fn version_shaped_strings_only_when_asked() {
        let region = b"\x011.2.4\x00127.0.0.1\x00v1.2.5\x001.2\x001.2.x\x001000.0.0\x00";
        assert!(run(region, &[]).is_empty());
        let mut hits = Vec::new();
        scan(
            region,
            0,
            &[],
            &needles().with_version_strings(),
            &mut hits,
            &mut HashSet::new(),
        );
        let texts: Vec<_> = hits.iter().map(|h| h.text.as_str()).collect();
        assert_eq!(texts, ["1.2.4"]);
        assert_eq!(hits[0].offset, 1);
        // Version strings alone are enough to scan.
        assert!(!Needles::default().with_version_strings().is_empty());
    }

    #[test]
    fn non_matches_and_excluded_ranges_are_skipped() {
        assert!(run(b"clock_gettimes\0gettime\0", &[]).is_empty());
        assert!(run(b"clock_gettime\0", &[(100, 120)]).is_empty());
        // Duplicates are reported once.
        assert_eq!(run(b"clock_gettime\0clock_gettime\0", &[]).len(), 1);
    }
}
