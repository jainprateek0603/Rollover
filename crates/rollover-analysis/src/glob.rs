//! Glob matching on byte strings, used for `ld.so.conf` include lines (patterns from the
//! input, so matching must stay cheap on hostile patterns) and for configuration
//! suppressions.
//!
//! Syntax: `?` matches one byte, `*` any run of bytes, `**` any run including `/`.
//! With `slash_aware`, `?` and `*` do not match `/`; otherwise `*` and `**` are the same.
//! Matching is dynamic programming over (pattern, text) positions: time
//! `O(pattern * text)`, no backtracking blow-up.

/// Longest pattern accepted; longer patterns match nothing.
pub const MAX_PATTERN: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tok {
    Byte(u8),
    One,
    Star,
    DoubleStar,
}

fn tokens(pat: &[u8]) -> Vec<Tok> {
    let mut out = Vec::with_capacity(pat.len());
    let mut i = 0;
    while i < pat.len() {
        match pat[i] {
            b'*' if pat.get(i + 1) == Some(&b'*') => {
                out.push(Tok::DoubleStar);
                i += 2;
                while pat.get(i) == Some(&b'*') {
                    i += 1;
                }
                continue;
            }
            b'*' => out.push(Tok::Star),
            b'?' => out.push(Tok::One),
            b => out.push(Tok::Byte(b)),
        }
        i += 1;
    }
    out
}

/// True if `pat` matches the whole of `text`.
pub fn glob_match(pat: &[u8], text: &[u8], slash_aware: bool) -> bool {
    if pat.len() > MAX_PATTERN {
        return false;
    }
    let toks = tokens(pat);
    // row[j]: tokens[..i] match text[..j].
    let mut row = vec![false; text.len() + 1];
    row[0] = true;
    for t in &toks {
        let mut next = vec![false; text.len() + 1];
        match *t {
            Tok::Star | Tok::DoubleStar => {
                let crosses = *t == Tok::DoubleStar || !slash_aware;
                next[0] = row[0];
                for j in 1..=text.len() {
                    next[j] = row[j] || (next[j - 1] && (crosses || text[j - 1] != b'/'));
                }
            }
            Tok::One => {
                for j in 1..=text.len() {
                    next[j] = row[j - 1] && !(slash_aware && text[j - 1] == b'/');
                }
            }
            Tok::Byte(b) => {
                for j in 1..=text.len() {
                    next[j] = row[j - 1] && text[j - 1] == b;
                }
            }
        }
        row = next;
    }
    row[text.len()]
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn single_component() {
        assert!(glob_match(b"*.conf", b"x86_64-linux-gnu.conf", true));
        assert!(glob_match(b"?.conf", b"a.conf", true));
        assert!(!glob_match(b"*.conf", b"conf.bak", true));
        assert!(glob_match(b"*", b"", true));
        assert!(!glob_match(b"a", b"", true));
    }

    #[test]
    fn slash_handling() {
        assert!(!glob_match(b"usr/*", b"usr/lib/libx.so", true));
        assert!(glob_match(b"usr/**", b"usr/lib/libx.so", true));
        assert!(glob_match(b"**/libx.so", b"usr/lib/libx.so", true));
        assert!(glob_match(b"usr/*/libx.so", b"usr/lib/libx.so", true));
        assert!(!glob_match(b"usr/?ib", b"usr//ib", true));
        assert!(glob_match(b"usr/*", b"usr/lib/libx.so", false));
    }

    #[test]
    fn hostile_patterns_stay_fast() {
        let pat = b"*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let text = [b'a'; 255];
        assert!(!glob_match(pat, &text, true));
        assert!(!glob_match(&[b'*'; 2000], b"x", true));
    }
}
