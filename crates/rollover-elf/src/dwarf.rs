//! DWARF assist for RO-LIB-002 (docs/RULES.md): which external functions of a library
//! pass time types (`time_t`, `struct timespec`, `struct timeval`, `struct stat`, ...)
//! across their interface.
//!
//! Only `.debug_info` units with ordinary (uncompressed) sections are read, with limits
//! on units, entries and type depth; a limit marks the summary truncated.

use std::collections::{HashMap, HashSet};

use gimli::{AttributeValue, EndianSlice, RunTimeEndian, UnitOffset};
use rollover_model::{DwarfFunction, DwarfSummary};

const MAX_UNITS: usize = 10_000;
const MAX_ENTRIES: usize = 2_000_000;
const MAX_FUNCTIONS: usize = 50_000;
const MAX_DEPTH: usize = 8;

/// Typedef names that are time types.
const TIME_TYPEDEFS: [&str; 8] = [
    "time_t",
    "__time_t",
    "__time64_t",
    "suseconds_t",
    "__suseconds_t",
    "__suseconds64_t",
    "__kernel_old_time_t",
    "__kernel_time64_t",
];

/// Structure names whose layout depends on the width of `time_t`.
const TIME_STRUCTS: [&str; 12] = [
    "timespec",
    "timeval",
    "stat",
    "stat64",
    "itimerspec",
    "itimerval",
    "timex",
    "timeb",
    "utimbuf",
    "__timespec64",
    "__timeval64",
    "rusage",
];

struct Die {
    tag: gimli::DwTag,
    name: Option<String>,
    ty: Option<UnitOffset>,
    children: Vec<UnitOffset>,
    external: bool,
    declaration: bool,
}

type Slice<'a> = EndianSlice<'a, RunTimeEndian>;

fn time_types(
    dies: &HashMap<UnitOffset, Die>,
    at: UnitOffset,
    depth: usize,
    seen: &mut HashSet<UnitOffset>,
    out: &mut Vec<String>,
) {
    if depth > MAX_DEPTH || !seen.insert(at) {
        return;
    }
    let Some(d) = dies.get(&at) else { return };
    match d.tag {
        gimli::DW_TAG_typedef => {
            if let Some(n) = &d.name {
                if TIME_TYPEDEFS.contains(&n.as_str()) {
                    out.push(n.clone());
                    return;
                }
            }
        }
        gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type => {
            if let Some(n) = &d.name {
                if TIME_STRUCTS.contains(&n.as_str()) {
                    out.push(format!("struct {n}"));
                    return;
                }
            }
            for c in &d.children {
                if let Some(m) = dies.get(c) {
                    if let Some(t) = m.ty {
                        time_types(dies, t, depth + 1, seen, out);
                    }
                }
            }
            return;
        }
        _ => {}
    }
    if let Some(t) = d.ty {
        time_types(dies, t, depth + 1, seen, out);
    }
}

fn attr_str(
    dwarf: &gimli::Dwarf<Slice<'_>>,
    unit: &gimli::Unit<Slice<'_>>,
    v: AttributeValue<Slice<'_>>,
) -> Option<String> {
    let s = dwarf.attr_string(unit, v).ok()?;
    Some(String::from_utf8_lossy(s.slice()).into_owned())
}

/// Reads the summary. `section` returns the bytes of a section by name.
pub fn summary<'a>(
    little: bool,
    section: impl Fn(&str) -> Option<&'a [u8]>,
) -> Option<DwarfSummary> {
    section(".debug_info")?;
    let endian = if little {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let load = |id: gimli::SectionId| -> Result<Slice<'a>, gimli::Error> {
        Ok(EndianSlice::new(section(id.name()).unwrap_or(&[]), endian))
    };
    let dwarf = gimli::Dwarf::load(load).ok()?;
    let mut functions: HashMap<String, Vec<String>> = HashMap::new();
    let mut truncated = false;
    let mut entries_seen = 0usize;
    let mut units = dwarf.units();
    let mut n_units = 0;
    while let Ok(Some(header)) = units.next() {
        n_units += 1;
        if n_units > MAX_UNITS {
            truncated = true;
            break;
        }
        let Ok(unit) = dwarf.unit(header) else {
            truncated = true;
            continue;
        };
        let mut dies: HashMap<UnitOffset, Die> = HashMap::new();
        let mut stack: Vec<UnitOffset> = Vec::new();
        let mut cursor = unit.entries();
        let mut depth: isize = 0;
        loop {
            let Ok(next) = cursor.next_dfs() else {
                truncated = true;
                break;
            };
            let Some((delta, entry)) = next else { break };
            entries_seen += 1;
            if entries_seen > MAX_ENTRIES {
                truncated = true;
                break;
            }
            depth += delta;
            let depth_u = usize::try_from(depth.max(0)).unwrap_or(0);
            stack.truncate(depth_u);
            let off = entry.offset();
            let mut die = Die {
                tag: entry.tag(),
                name: None,
                ty: None,
                children: Vec::new(),
                external: false,
                declaration: false,
            };
            let mut attrs = entry.attrs();
            while let Ok(Some(a)) = attrs.next() {
                match a.name() {
                    gimli::DW_AT_name => die.name = attr_str(&dwarf, &unit, a.value()),
                    gimli::DW_AT_type => {
                        if let AttributeValue::UnitRef(r) = a.value() {
                            die.ty = Some(r);
                        }
                    }
                    gimli::DW_AT_external => {
                        die.external = matches!(a.value(), AttributeValue::Flag(true));
                    }
                    gimli::DW_AT_declaration => {
                        die.declaration = matches!(a.value(), AttributeValue::Flag(true));
                    }
                    _ => {}
                }
            }
            if let Some(parent) = stack.last() {
                if let Some(p) = dies.get_mut(parent) {
                    p.children.push(off);
                }
            }
            dies.insert(off, die);
            stack.push(off);
        }
        for d in dies.values() {
            if d.tag != gimli::DW_TAG_subprogram || !d.external || d.declaration {
                continue;
            }
            let Some(name) = &d.name else { continue };
            let mut found = Vec::new();
            let mut seen = HashSet::new();
            if let Some(t) = d.ty {
                time_types(&dies, t, 0, &mut seen, &mut found);
            }
            for c in &d.children {
                if let Some(p) = dies.get(c) {
                    if p.tag == gimli::DW_TAG_formal_parameter {
                        if let Some(t) = p.ty {
                            seen.clear();
                            time_types(&dies, t, 0, &mut seen, &mut found);
                        }
                    }
                }
            }
            if functions.len() >= MAX_FUNCTIONS && !functions.contains_key(name) {
                truncated = true;
                continue;
            }
            functions.entry(name.clone()).or_default().extend(found);
        }
        if truncated && entries_seen > MAX_ENTRIES {
            break;
        }
    }
    let mut functions: Vec<DwarfFunction> = functions
        .into_iter()
        .map(|(name, mut t)| {
            t.sort();
            t.dedup();
            DwarfFunction {
                name,
                time_types: t,
            }
        })
        .collect();
    functions.sort();
    Some(DwarfSummary {
        functions,
        truncated,
    })
}
