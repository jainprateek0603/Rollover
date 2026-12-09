//! SafeRoot path resolution on arbitrary in-memory trees.
//!
//! Input: lines `d PATH`, `f PATH`, `o PATH` (other), `l PATH TARGET` define the tree; the
//! last line is the path to resolve. Checks that resolution terminates and that every
//! result is a normalised relative path naming a non-link entry of the tree.
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use rollover_fs::{Lookup, Node, resolve_in_root};

struct Mem(BTreeMap<Vec<u8>, Node>);

impl Lookup for Mem {
    fn node(&self, rel: &[u8]) -> Node {
        if rel.is_empty() {
            return Node::Dir;
        }
        self.0.get(rel).cloned().unwrap_or(Node::Missing)
    }
}

fn normalise(p: &[u8]) -> Vec<u8> {
    let parts: Vec<&[u8]> = p
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b"." && *c != b"..")
        .collect();
    parts.join(&b'/')
}

fuzz_target!(|data: &[u8]| {
    let lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    let Some((query, defs)) = lines.split_last() else {
        return;
    };
    let mut tree = BTreeMap::new();
    for l in defs.iter().take(64) {
        let mut it = l.splitn(3, |&b| b == b' ');
        let (Some(kind), Some(path)) = (it.next(), it.next()) else {
            continue;
        };
        let path = normalise(path);
        if path.is_empty() {
            continue;
        }
        let node = match kind {
            b"d" => Node::Dir,
            b"f" => Node::File,
            b"o" => Node::Other,
            b"l" => Node::Symlink(it.next().unwrap_or(b"").to_vec()),
            _ => continue,
        };
        tree.insert(path, node);
    }
    let mem = Mem(tree);
    if let Ok(r) = resolve_in_root(&mem, query) {
        assert!(r.first() != Some(&b'/'));
        if !r.is_empty() {
            for c in r.split(|&b| b == b'/') {
                assert!(!c.is_empty() && c != b"." && c != b"..", "{r:?}");
            }
        }
        assert!(
            !matches!(mem.node(&r), Node::Missing | Node::Symlink(_)),
            "{r:?}"
        );
    }
});
