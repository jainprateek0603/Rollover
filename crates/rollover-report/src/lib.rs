//! Report rendering: JSON (canonical), HTML and text, plus the rule reference.
//!
//! Every human view is rendered from the [`Report`] model. Text output replaces control
//! characters in firmware-derived strings so file names cannot drive the terminal; HTML
//! escapes them as well (docs/THREAT-MODEL.md T6).
#![forbid(unsafe_code)]

mod diff;
mod html;
mod sarif;

pub use diff::{diff_reports, diff_text};
pub use html::{BLIND_SPOTS, evidence_text, to_html};
pub use sarif::to_sarif;

use std::fmt::Write as _;

use rollover_model::{Finding, ObjectReport, Report, Risk, RuleInfo, Status};

/// The canonical JSON report, pretty-printed, with a trailing newline.
pub fn to_json(report: &Report) -> String {
    let mut s = serde_json::to_string_pretty(report).expect("report serialises");
    s.push('\n');
    s
}

/// Replaces control characters (C0, DEL, C1) with `?`.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn risk(f: &Finding) -> String {
    let conf = f
        .confidence
        .map_or("-".to_owned(), |c| format!("{c:?}").to_lowercase());
    format!("{}/{}", f.risk.name(), conf)
}

fn symbols(f: &Finding) -> String {
    let names: Vec<String> = f
        .evidence
        .iter()
        .filter_map(|e| match e {
            rollover_model::Evidence::Import { symbol, .. } => Some(sanitize(&symbol.lossy())),
            rollover_model::Evidence::StringRef { text, .. } => {
                Some(format!("\"{}\"", sanitize(text)))
            }
            rollover_model::Evidence::Dependency { to, .. } => {
                Some(format!("-> {}", sanitize(&to.text)))
            }
            _ => None,
        })
        .collect();
    if names.len() > 6 {
        format!("{}, ... ({} more)", names[..6].join(", "), names.len() - 6)
    } else {
        names.join(", ")
    }
}

fn object_line(out: &mut String, o: &ObjectReport) {
    let _ = writeln!(
        out,
        "  {}  [{}{}]",
        sanitize(&o.path.text),
        o.time_abi.name(),
        o.abi.as_ref().map(|a| format!(", {a}")).unwrap_or_default()
    );
    for f in &o.findings {
        let s = symbols(f);
        let _ = writeln!(
            out,
            "      {} {} ({}{}){}",
            f.rule,
            f.title,
            risk(f),
            if f.suppressed.is_some() {
                ", suppressed"
            } else {
                ""
            },
            if s.is_empty() {
                String::new()
            } else {
                format!(": {s}")
            }
        );
    }
}

/// Lines describing the firmware image (extraction, chunks, roots, kernels, file
/// systems) and the components and time-zone data of the root; firmware-derived text is
/// sanitised.
pub fn context_lines(r: &Report) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(root) = &r.input.rootfs {
        out.push(format!("Root file system: {}", sanitize(&root.text)));
    }
    if let Some(im) = &r.image {
        out.extend(context_lines_for_image(im));
    }
    for c in &r.system.components {
        out.push(format!(
            "Component: {} {} at {}{}",
            sanitize(&c.name),
            sanitize(&c.version),
            sanitize(&c.path.text),
            if c.features.is_empty() {
                String::new()
            } else {
                format!(" (with {})", sanitize(&c.features.join(", ")))
            }
        ));
    }
    if let Some(z) = &r.system.zoneinfo {
        let v: Vec<String> = z
            .by_version
            .iter()
            .map(|(k, n)| format!("version {k}: {n}"))
            .collect();
        out.push(format!(
            "Time zones: {} TZif files under {} ({})",
            z.files,
            sanitize(&z.directory.text),
            v.join(", ")
        ));
    }
    // Every line once more, so no field can carry a control character through.
    out.iter().map(|l| sanitize(l)).collect()
}

/// Lines describing a firmware image: extraction, root candidates, kernels, file systems.
pub fn context_lines_for_image(im: &rollover_model::ImageInfo) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let e = &im.extraction;
    out.push(format!(
        "Image: {} bytes, sha256 {}; {}: {} ({}); {} chunks, {} unknown stretches ({} bytes), {} problems",
        im.size,
        &im.sha256[..16.min(im.sha256.len())],
        sanitize(&im.extractor),
        e.status,
        sanitize(&e.detail),
        im.chunks.len(),
        im.unknown_chunks,
        im.unknown_bytes,
        im.problems.len()
    ));
    for c in &im.roots {
        out.push(format!(
            "Root candidate: {} ({}; {} entries){}",
            sanitize(&c.path.text),
            sanitize(&c.reason),
            c.entries,
            if c.analysed { ", analysed" } else { "" }
        ));
    }
    for k in &im.kernels {
        out.push(format!(
            "Kernel image: {} in {} ({}{})",
            sanitize(&k.version),
            sanitize(&k.path.text),
            match (&k.class, &k.class_from) {
                (Some(c), Some(f)) => format!("{}-bit from {}", c.bits(), sanitize(f)),
                _ => "word size unknown".into(),
            },
            match k.config.as_ref().and_then(|c| c.compat_32bit_time) {
                Some(true) => ", CONFIG_COMPAT_32BIT_TIME=y",
                Some(false) => ", CONFIG_COMPAT_32BIT_TIME not set",
                None => "",
            }
        ));
    }
    for f in &im.filesystems {
        out.push(format!(
            "File system: {} in {} at offset {} ({}; from {})",
            f.kind.name(),
            sanitize(&f.file.text),
            f.offset,
            sanitize(&f.detail),
            sanitize(&f.source)
        ));
    }
    out.iter().map(|l| sanitize(l)).collect()
}

/// Terminal and CI-log summary.
pub fn to_text(r: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Rollover {} report for {}",
        r.tool.version,
        sanitize(&r.input.path.text)
    );
    let _ = writeln!(
        out,
        "Knowledge base {} ({})",
        r.kb.version,
        &r.kb.sha256[..12.min(r.kb.sha256.len())]
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "System");
    if r.system.libc.is_empty() {
        let _ = writeln!(out, "  C library: none found in the input");
    }
    for l in &r.system.libc {
        let cap = match l.time64_capable {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        let _ = writeln!(
            out,
            "  C library: {} {} at {} (time64: {cap}; bound by {} objects)",
            l.family.name(),
            l.version.as_deref().unwrap_or("(version unknown)"),
            l.path.as_ref().map_or("?".into(), |p| sanitize(&p.text)),
            l.users
        );
    }
    if let Some(d) = &r.system.distro {
        let _ = writeln!(
            out,
            "  Distribution: {} {}",
            sanitize(&d.id),
            sanitize(d.version_id.as_deref().unwrap_or(""))
        );
    }
    for k in &r.system.kernel {
        let _ = writeln!(
            out,
            "  Kernel: {} ({}-bit, from {})",
            sanitize(&k.version),
            k.class.bits(),
            sanitize(&k.source.text)
        );
    }
    for l in context_lines(r) {
        let _ = writeln!(out, "  {l}");
    }
    let _ = writeln!(out);

    let s = &r.summary;
    let count = |st: Status| s.by_status.get(&st).copied().unwrap_or(0);
    let _ = writeln!(
        out,
        "Objects: {} ELF objects ({} files): {} at risk, {} to review, {} no issue found, {} not analysable",
        s.objects,
        r.statistics.elf_files,
        count(Status::AtRisk),
        count(Status::Review),
        count(Status::NoIssueFound),
        count(Status::NotAnalysable)
    );
    let abis: Vec<String> = s
        .by_time_abi
        .iter()
        .map(|(k, v)| format!("{} {v}", k.name()))
        .collect();
    let _ = writeln!(out, "Time ABI: {}", abis.join(", "));
    let _ = writeln!(out);

    let shown: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.rule != "RO-META-002")
        .collect();
    if !shown.is_empty() {
        let _ = writeln!(out, "System findings");
        for f in shown {
            let _ = writeln!(out, "  {} {} ({})", f.rule, f.title, risk(f));
        }
        let _ = writeln!(out);
    }
    for (st, title) in [(Status::AtRisk, "At risk"), (Status::Review, "Review")] {
        let objs: Vec<&ObjectReport> = r.objects.iter().filter(|o| o.status == st).collect();
        if objs.is_empty() {
            continue;
        }
        let _ = writeln!(out, "{title}");
        for o in objs {
            object_line(&mut out, o);
        }
        let _ = writeln!(out);
    }
    let na: Vec<&ObjectReport> = r
        .objects
        .iter()
        .filter(|o| o.status == Status::NotAnalysable)
        .collect();
    if !na.is_empty() {
        let mut reasons = std::collections::BTreeMap::new();
        for o in &na {
            let k = o.unknown_reason.map_or("unknown".to_owned(), |r| {
                serde_json::to_value(r)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            });
            *reasons.entry(k).or_insert(0u64) += 1;
        }
        let parts: Vec<String> = reasons.iter().map(|(k, v)| format!("{k} {v}")).collect();
        let _ = writeln!(out, "Not analysable: {} ({})", na.len(), parts.join(", "));
    }
    if s.suppressed > 0 {
        let _ = writeln!(
            out,
            "Suppressed: {} findings (see the configuration; kept in the JSON report)",
            s.suppressed
        );
    }
    if !r.issues.is_empty() {
        let _ = writeln!(
            out,
            "Issues: {} files could not be analysed (listed in the JSON report)",
            r.issues.len()
        );
    }
    let _ = writeln!(
        out,
        "Blind spots (RO-META-002): dlopen()/LD_PRELOAD, custom 32-bit time storage, far-future arithmetic, protocol fields."
    );
    let _ = writeln!(
        out,
        "Highest risk: {}",
        s.highest_risk
            .filter(|r| *r > Risk::Info)
            .map_or("none above info", |r| r.name())
    );
    out
}

/// `rollover explain` text for one rule.
/// The published rule reference (`docs/rule-reference.md` on the default branch).
pub const RULE_REFERENCE_URL: &str =
    "https://github.com/jainprateek0603/Rollover/blob/main/docs/rule-reference.md";

/// Anchor of a rule's `## <ID>` heading in the rendered rule reference: GitHub lower-cases
/// the heading and keeps letters, digits and hyphens (rule IDs have nothing else).
pub fn rule_anchor(id: &str) -> String {
    id.to_lowercase()
}

/// Link to a rule in the published rule reference.
pub fn rule_url(id: &str) -> String {
    format!("{RULE_REFERENCE_URL}#{}", rule_anchor(id))
}

pub fn explain(r: &RuleInfo) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}  {}", r.id, r.title);
    let _ = writeln!(
        out,
        "Risk: {}   Confidence: {}   Rollover: {}   Ships in: {}",
        r.risk.name(),
        r.confidence
            .map_or("-".into(), |c| format!("{c:?}").to_lowercase()),
        rollover_name(r.rollover),
        r.ships_in
    );
    let _ = writeln!(out, "\nTrigger: {}", r.trigger);
    if let Some(f) = r.failure_mode {
        let _ = writeln!(out, "\nFailure mode: {f}");
    }
    if let Some(f) = r.remediation {
        let _ = writeln!(out, "\nRemediation: {f}");
    }
    if let Some(f) = r.limits {
        let _ = writeln!(out, "\nLimits: {f}");
    }
    let _ = writeln!(out, "\nMore: {}", rule_url(r.id));
    out
}

fn rollover_name(r: Option<rollover_model::Rollover>) -> String {
    r.map_or("-".into(), |d| {
        serde_json::to_value(d)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    })
}

/// Rule reference in Markdown, generated from the rule metadata (`docs/rule-reference.md`
/// is this output for the built-in catalogue).
pub fn rules_markdown(rules: &[RuleInfo]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Rule reference");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Generated by `rollover rules --format markdown` from the rule metadata in"
    );
    let _ = writeln!(
        out,
        "`crates/rollover-analysis/src/catalogue.rs`; do not edit by hand. The design and the"
    );
    let _ = writeln!(
        out,
        "sources behind each rule are in [RULES.md](RULES.md) and [RESEARCH.md](RESEARCH.md)."
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| ID | Title | Risk | Confidence | Rollover | Ships in |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|");
    for r in rules {
        let _ = writeln!(
            out,
            "| [{id}](#{anchor}) | {} | {} | {} | {} | {} |",
            r.title,
            r.risk.name(),
            r.confidence
                .map_or("-".into(), |c| format!("{c:?}").to_lowercase()),
            rollover_name(r.rollover),
            r.ships_in,
            id = r.id,
            anchor = rule_anchor(r.id),
        );
    }
    for r in rules {
        let _ = writeln!(out);
        let _ = writeln!(out, "## {}", r.id);
        let _ = writeln!(out);
        let _ = writeln!(out, "**{}**", r.title);
        let _ = writeln!(out);
        let _ = writeln!(out, "- Trigger: {}", r.trigger);
        if let Some(f) = r.failure_mode {
            let _ = writeln!(out, "- Failure mode: {f}");
        }
        if let Some(f) = r.remediation {
            let _ = writeln!(out, "- Remediation: {f}");
        }
        if let Some(f) = r.limits {
            let _ = writeln!(out, "- Limits: {f}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_replaced() {
        assert_eq!(sanitize("bin/a\u{1b}[31m\u{7}\u{9b}x"), "bin/a?[31m??x");
        assert_eq!(sanitize("plain/ü"), "plain/ü");
    }
}
