//! SARIF 2.1.0 output for code-scanning dashboards (docs/ARCHITECTURE.md 10).
//!
//! One run; the driver lists every rule of the catalogue; one result per finding.
//! Findings on an object are located at its path, relative to the analysed root
//! (`uriBaseId` `ROOTFS`); system findings at the file their evidence names, else at the
//! input. Levels: High -> `error`, Medium -> `warning`, Low and Info -> `note`.
//! Suppressed findings carry an external suppression with the configured reason.

use rollover_model::{Evidence, Finding, Report, Risk, RuleInfo};
use serde_json::{Value, json};

/// The SARIF schema the output follows.
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

fn level(r: Risk) -> &'static str {
    match r {
        Risk::High => "error",
        Risk::Medium => "warning",
        Risk::Low | Risk::Info => "note",
    }
}

fn kebab<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Percent-encodes a relative path for a SARIF URI (RFC 3986 unreserved characters and
/// `/` stay as they are).
pub fn uri_path(p: &str) -> String {
    let mut s = String::new();
    for &b in p.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s.trim_start_matches('/').to_string()
}

fn location(uri: &str, base: &str) -> Value {
    json!({"physicalLocation": {"artifactLocation": {"uri": uri_path(uri), "uriBaseId": base}}})
}

fn system_location(f: &Finding, input: &str, report: &Report) -> Value {
    let image_kernel = |p: &rollover_model::PathText| {
        report
            .image
            .as_ref()
            .is_some_and(|im| im.kernels.iter().any(|k| &k.path == p))
    };
    for e in &f.evidence {
        match e {
            Evidence::File { path, .. } | Evidence::Component { path, .. } => {
                return location(&path.text, "ROOTFS");
            }
            Evidence::Libc { path: Some(p), .. } => return location(&p.text, "ROOTFS"),
            Evidence::Kernel { source, .. } if !image_kernel(source) => {
                return location(&source.text, "ROOTFS");
            }
            Evidence::FileSystem { file, .. } | Evidence::Kernel { source: file, .. } => {
                // `image` names the input itself.
                return if file.text == "image" && file.base64.is_none() {
                    location(input, "INPUT")
                } else {
                    location(&file.text, "EXTRACTION")
                };
            }
            _ => {}
        }
    }
    location(input, "INPUT")
}

fn result(f: &Finding, idx: usize, loc: Value) -> Value {
    let mut text = f.title.clone();
    let ev: Vec<String> = f
        .evidence
        .iter()
        .take(5)
        .map(crate::evidence_text)
        .collect();
    if !ev.is_empty() {
        text.push_str(": ");
        text.push_str(&ev.join("; "));
    }
    let mut r = json!({
        "ruleId": f.rule,
        "ruleIndex": idx,
        "level": level(f.risk),
        "message": {"text": crate::sanitize(&text)},
        "locations": [loc],
        "properties": {
            "risk": kebab(&f.risk),
            "confidence": kebab(&f.confidence),
            "rollover": kebab(&f.rollover),
        },
    });
    if let Some(reason) = &f.suppressed {
        r["suppressions"] = json!([{"kind": "external", "justification": reason}]);
    }
    r
}

/// The SARIF log for a report, pretty-printed with a trailing newline.
pub fn to_sarif(report: &Report, rules: &[RuleInfo]) -> String {
    let index = |id: &str| rules.iter().position(|r| r.id == id).unwrap_or(0);
    let driver_rules: Vec<Value> = rules
        .iter()
        .map(|r| {
            let mut help = String::new();
            if let Some(f) = r.failure_mode {
                help.push_str(f);
            }
            if let Some(m) = r.remediation {
                if !help.is_empty() {
                    help.push(' ');
                }
                help.push_str("Remediation: ");
                help.push_str(m);
            }
            if help.is_empty() {
                help.push_str(r.trigger);
            }
            json!({
                "id": r.id,
                "name": r.id.replace('-', ""),
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.trigger},
                "help": {"text": help},
                "defaultConfiguration": {"level": level(r.risk)},
                "properties": {
                    "risk": kebab(&r.risk),
                    "confidence": kebab(&r.confidence),
                    "rollover": kebab(&r.rollover),
                },
            })
        })
        .collect();
    let input = report
        .input
        .path
        .text
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or("input")
        .to_string();
    let mut results = Vec::new();
    for o in &report.objects {
        for f in &o.findings {
            results.push(result(f, index(f.rule), location(&o.path.text, "ROOTFS")));
        }
    }
    for f in report.findings.iter().filter(|f| f.rule != "RO-META-002") {
        results.push(result(f, index(f.rule), system_location(f, &input, report)));
    }
    let log = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "rollover",
                "version": report.tool.version,
                "informationUri": "https://github.com/jainprateek0603/rollover",
                "rules": driver_rules,
            }},
            "originalUriBaseIds": {
                "ROOTFS": {"description": {"text": "the analysed root file system"}},
                "EXTRACTION": {"description": {"text": "the extraction directory of the image"}},
                "INPUT": {"description": {"text": "the directory holding the input"}},
            },
            "results": results,
        }],
    });
    let mut s = serde_json::to_string_pretty(&log).expect("SARIF serialises");
    s.push('\n');
    s
}
