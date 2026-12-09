//! `rollover diff`: compares two JSON reports (for example a firmware and its upgrade).
//!
//! Works on the serialised reports (`rollover.report/1`), so reports written by other
//! Rollover versions with the same schema compare as long as the fields used here exist.
//! The result lists the system context of both sides (C libraries, distribution,
//! kernels, components), object counts by time ABI and status, findings per rule, the
//! findings that appear or disappear (by rule and subject) and the objects whose time ABI
//! changed (matched by path).

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::sanitize;

/// Schema id of the diff JSON.
pub const DIFF_SCHEMA: &str = "rollover.diff/1";
/// Most entries listed per change list (the counts are always complete).
pub const MAX_LISTED: usize = 200;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Side {
    pub input: String,
    pub rootfs: Option<String>,
    pub libc: Vec<String>,
    pub distro: Option<String>,
    pub kernel: Vec<String>,
    pub components: Vec<String>,
    pub objects: u64,
    pub highest_risk: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Change {
    pub old: u64,
    pub new: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct FindingKey {
    pub rule: String,
    /// Object path, or `(system)` for findings about the input as a whole.
    pub subject: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct AbiChange {
    pub path: String,
    pub old: String,
    pub new: String,
}

#[derive(Debug, Serialize)]
pub struct Diff {
    pub schema: &'static str,
    pub old: Side,
    pub new: Side,
    pub time_abi: BTreeMap<String, Change>,
    pub status: BTreeMap<String, Change>,
    pub findings_by_rule: BTreeMap<String, Change>,
    pub findings_added: u64,
    pub findings_removed: u64,
    pub added: Vec<FindingKey>,
    pub removed: Vec<FindingKey>,
    pub objects_added: u64,
    pub objects_removed: u64,
    pub time_abi_changed: u64,
    pub time_abi_changes: Vec<AbiChange>,
}

fn s(v: &Value) -> Option<String> {
    v.as_str().map(sanitize)
}

fn side(r: &Value) -> Side {
    let sys = &r["system"];
    let libc = sys["libc"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|l| {
                    let cap = match l["time64_capable"].as_bool() {
                        Some(true) => "time64",
                        Some(false) => "no time64",
                        None => "time64 unknown",
                    };
                    format!(
                        "{} {} ({}, {} objects)",
                        s(&l["family"]).unwrap_or_default(),
                        s(&l["version"]).unwrap_or_else(|| "?".into()),
                        cap,
                        l["users"].as_u64().unwrap_or(0)
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let distro = sys["distro"].as_object().map(|d| {
        format!(
            "{} {}",
            d.get("id").and_then(s).unwrap_or_default(),
            d.get("version_id").and_then(s).unwrap_or_default()
        )
        .trim_end()
        .to_string()
    });
    let kernel = sys["kernel"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|k| s(&k["version"]).unwrap_or_default())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default();
    let components = sys["components"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| {
                    format!(
                        "{} {}",
                        s(&c["name"]).unwrap_or_default(),
                        s(&c["version"]).unwrap_or_default()
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    Side {
        input: s(&r["input"]["path"]["text"]).unwrap_or_default(),
        rootfs: s(&r["input"]["rootfs"]["text"]),
        libc,
        distro,
        kernel,
        components,
        objects: r["summary"]["objects"].as_u64().unwrap_or(0),
        highest_risk: s(&r["summary"]["highest_risk"]),
    }
}

fn counts(v: &Value) -> BTreeMap<String, u64> {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, n)| (k.clone(), n.as_u64().unwrap_or(0)))
                .collect()
        })
        .unwrap_or_default()
}

fn changes(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> BTreeMap<String, Change> {
    a.keys()
        .chain(b.keys())
        .map(|k| {
            (
                k.clone(),
                Change {
                    old: a.get(k).copied().unwrap_or(0),
                    new: b.get(k).copied().unwrap_or(0),
                },
            )
        })
        .collect()
}

/// Unsuppressed findings of a report as (rule, subject) keys, with multiplicity.
fn finding_keys(r: &Value) -> BTreeMap<FindingKey, u64> {
    let mut m = BTreeMap::new();
    let mut add = |f: &Value, subject: &str| {
        if !f["suppressed"].is_null() {
            return;
        }
        let k = FindingKey {
            rule: s(&f["rule"]).unwrap_or_default(),
            subject: subject.to_string(),
        };
        *m.entry(k).or_insert(0) += 1;
    };
    for f in r["findings"].as_array().into_iter().flatten() {
        add(f, "(system)");
    }
    for o in r["objects"].as_array().into_iter().flatten() {
        let p = s(&o["path"]["text"]).unwrap_or_default();
        for f in o["findings"].as_array().into_iter().flatten() {
            add(f, &p);
        }
    }
    m
}

fn objects(r: &Value) -> BTreeMap<String, String> {
    r["objects"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|o| {
            (
                s(&o["path"]["text"]).unwrap_or_default(),
                s(&o["time_abi"]).unwrap_or_default(),
            )
        })
        .collect()
}

/// Compares two reports. Errors when either is not a Rollover report.
pub fn diff_reports(old: &Value, new: &Value) -> Result<Diff, String> {
    for (name, r) in [("old", old), ("new", new)] {
        if r["schema"].as_str() != Some(rollover_model::REPORT_SCHEMA) {
            return Err(format!(
                "{name} report: schema is not {}",
                rollover_model::REPORT_SCHEMA
            ));
        }
    }
    let rules = |r: &Value| {
        let mut m = BTreeMap::new();
        for (k, n) in finding_keys(r) {
            *m.entry(k.rule).or_insert(0) += n;
        }
        m
    };
    let (fa, fb) = (finding_keys(old), finding_keys(new));
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let (mut n_added, mut n_removed) = (0u64, 0u64);
    for k in fa.keys().chain(fb.keys()).collect::<BTreeSet<_>>() {
        let (a, b) = (
            fa.get(k).copied().unwrap_or(0),
            fb.get(k).copied().unwrap_or(0),
        );
        let mk = || FindingKey {
            rule: k.rule.clone(),
            subject: k.subject.clone(),
        };
        if b > a {
            n_added += b - a;
            if added.len() < MAX_LISTED {
                added.push(mk());
            }
        } else if a > b {
            n_removed += a - b;
            if removed.len() < MAX_LISTED {
                removed.push(mk());
            }
        }
    }
    let (oa, ob) = (objects(old), objects(new));
    let mut changed = Vec::new();
    let mut n_changed = 0u64;
    for (p, a) in &oa {
        if let Some(b) = ob.get(p) {
            if a != b {
                n_changed += 1;
                if changed.len() < MAX_LISTED {
                    changed.push(AbiChange {
                        path: p.clone(),
                        old: a.clone(),
                        new: b.clone(),
                    });
                }
            }
        }
    }
    Ok(Diff {
        schema: DIFF_SCHEMA,
        old: side(old),
        new: side(new),
        time_abi: changes(
            &counts(&old["summary"]["by_time_abi"]),
            &counts(&new["summary"]["by_time_abi"]),
        ),
        status: changes(
            &counts(&old["summary"]["by_status"]),
            &counts(&new["summary"]["by_status"]),
        ),
        findings_by_rule: changes(&rules(old), &rules(new)),
        findings_added: n_added,
        findings_removed: n_removed,
        added,
        removed,
        objects_added: ob.keys().filter(|p| !oa.contains_key(*p)).count() as u64,
        objects_removed: oa.keys().filter(|p| !ob.contains_key(*p)).count() as u64,
        time_abi_changed: n_changed,
        time_abi_changes: changed,
    })
}

fn pair(a: &[String], b: &[String]) -> String {
    let j = |v: &[String]| {
        if v.is_empty() {
            "-".to_string()
        } else {
            v.join(", ")
        }
    };
    if a == b {
        format!("{} (unchanged)", j(a))
    } else {
        format!("{} -> {}", j(a), j(b))
    }
}

/// Human-readable diff.
pub fn diff_text(d: &Diff) -> String {
    let mut out = String::new();
    let opt = |o: &Option<String>| o.clone().map(|x| vec![x]).unwrap_or_default();
    out.push_str(&format!(
        "Rollover diff: {} -> {}\n",
        d.old.input, d.new.input
    ));
    if d.old.rootfs.is_some() || d.new.rootfs.is_some() {
        out.push_str(&format!(
            "Root file system: {}\n",
            pair(&opt(&d.old.rootfs), &opt(&d.new.rootfs))
        ));
    }
    out.push_str(&format!("C library: {}\n", pair(&d.old.libc, &d.new.libc)));
    out.push_str(&format!(
        "Distribution: {}\n",
        pair(&opt(&d.old.distro), &opt(&d.new.distro))
    ));
    out.push_str(&format!("Kernel: {}\n", pair(&d.old.kernel, &d.new.kernel)));
    out.push_str(&format!(
        "Components: {}\n",
        pair(&d.old.components, &d.new.components)
    ));
    out.push_str(&format!(
        "Objects: {} -> {} ({} added, {} removed, {} changed time ABI)\n",
        d.old.objects, d.new.objects, d.objects_added, d.objects_removed, d.time_abi_changed
    ));
    let line = |m: &BTreeMap<String, Change>| {
        m.iter()
            .map(|(k, c)| format!("{k} {} -> {}", c.old, c.new))
            .collect::<Vec<_>>()
            .join(", ")
    };
    out.push_str(&format!("Time ABI: {}\n", line(&d.time_abi)));
    out.push_str(&format!("Status: {}\n", line(&d.status)));
    out.push_str(&format!(
        "Highest risk: {}\n",
        pair(&opt(&d.old.highest_risk), &opt(&d.new.highest_risk))
    ));
    out.push_str(&format!(
        "Findings: {} added, {} removed\n",
        d.findings_added, d.findings_removed
    ));
    for (rule, c) in &d.findings_by_rule {
        if c.old != c.new {
            out.push_str(&format!("  {rule}: {} -> {}\n", c.old, c.new));
        }
    }
    if !d.time_abi_changes.is_empty() {
        out.push_str("Objects whose time ABI changed");
        if d.time_abi_changed as usize > d.time_abi_changes.len() {
            out.push_str(&format!(" (first {})", d.time_abi_changes.len()));
        }
        out.push_str(":\n");
        for c in d.time_abi_changes.iter().take(50) {
            out.push_str(&format!("  {}: {} -> {}\n", c.path, c.old, c.new));
        }
        if d.time_abi_changes.len() > 50 {
            out.push_str(&format!(
                "  ... {} more in the JSON output\n",
                d.time_abi_changed - 50
            ));
        }
    }
    out
}
