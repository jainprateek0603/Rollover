//! HTML report: one self-contained file rendered from the [`Report`] with askama
//! (docs/ARCHITECTURE.md section 10, docs/THREAT-MODEL.md T6).
//!
//! Every value from the input goes through askama's HTML escaping (the templates use no
//! `|safe`), after control characters are replaced. The page carries a Content Security
//! Policy of `default-src 'none'; style-src 'unsafe-inline'` and no JavaScript, so even a
//! mistake in escaping could not load or run anything.

use askama::Template;
use rollover_model::{Evidence, Finding, Report, Risk, Status};

use crate::sanitize;

/// One finding, ready for display.
pub(crate) struct FindingView {
    rule: String,
    title: String,
    risk: &'static str,
    confidence: String,
    rollover: String,
    evidence: Vec<String>,
    failure_mode: Option<String>,
    remediation: Option<String>,
    suppressed: Option<String>,
}

struct LibcRow {
    family: &'static str,
    version: String,
    abi: String,
    time64: &'static str,
    users: u64,
    path: String,
}

struct ObjectRow {
    path: String,
    abi: String,
    libc: String,
    time_abi: &'static str,
    status: &'static str,
    deps: String,
}

struct Group {
    risk: &'static str,
    items: Vec<(String, FindingView)>,
}

struct Page {
    input: String,
    tool_version: String,
    kb_version: String,
    kb_sha: String,
    duration: Option<String>,
    headline: String,
    status_counts: Vec<(&'static str, u64)>,
    abi_counts: Vec<(&'static str, u64)>,
    suppressed: u64,
    libc: Vec<LibcRow>,
    distro: Option<String>,
    kernels: Vec<String>,
    context: Vec<String>,
    system_findings: Vec<FindingView>,
    groups: Vec<Group>,
    objects: Vec<ObjectRow>,
    issues: Vec<(String, String, String)>,
    blind_spots: Vec<&'static str>,
}

#[derive(Template)]
#[template(path = "report.html")]
struct ReportPage {
    p: Page,
}

fn kebab<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// One line of text per evidence item; firmware-derived text is sanitised.
pub fn evidence_text(e: &Evidence) -> String {
    let s = |t: &str| sanitize(t);
    match e {
        Evidence::Import {
            symbol,
            version,
            category,
        } => format!(
            "imports {}{}{}",
            s(&symbol.lossy()),
            version
                .as_ref()
                .map(|v| format!("@{}", s(&v.lossy())))
                .unwrap_or_default(),
            category
                .map(|c| format!(" ({})", c.name()))
                .unwrap_or_default()
        ),
        Evidence::Abi {
            abi,
            libc,
            libc_version,
        } => format!(
            "ABI {}{}{}",
            s(abi),
            libc.map(|l| format!(", {}", l.name())).unwrap_or_default(),
            libc_version
                .as_ref()
                .map(|v| format!(" {}", s(v)))
                .unwrap_or_default()
        ),
        Evidence::StringRef { text, offset } => {
            format!("string \"{}\" at offset {offset:#x}", s(text))
        }
        Evidence::Runtime { runtime } => format!("runtime {}", s(&kebab(runtime))),
        Evidence::Kb { key, source } => format!("knowledge base {}: {}", s(key), s(source)),
        Evidence::Kernel { version, source } => {
            format!("kernel {} (from {})", s(version), s(&source.text))
        }
        Evidence::Libc {
            family,
            version,
            path,
            detail,
        } => format!(
            "C library {}{}{}: {}",
            family.name(),
            version
                .as_ref()
                .map(|v| format!(" {}", s(v)))
                .unwrap_or_default(),
            path.as_ref()
                .map(|p| format!(" at {}", s(&p.text)))
                .unwrap_or_default(),
            s(detail)
        ),
        Evidence::File { path, detail } => format!("{}: {}", s(&path.text), s(detail)),
        Evidence::Dependency { from, to, symbols } => {
            let names: Vec<String> = symbols.iter().map(|x| s(&x.lossy())).collect();
            format!(
                "{} binds {} from {}{}",
                s(&from.text),
                if names.is_empty() {
                    "no symbols".to_owned()
                } else {
                    format!("{} symbols", names.len())
                },
                s(&to.text),
                if names.is_empty() {
                    String::new()
                } else {
                    format!(": {}", names.join(", "))
                }
            )
        }
        Evidence::Note { text } => s(text),
        Evidence::FileSystem {
            fs,
            file,
            offset,
            detail,
        } => format!(
            "{} file system in {} at offset {offset}: {}",
            fs.name(),
            s(&file.text),
            s(detail)
        ),
        Evidence::Component {
            name,
            version,
            path,
            detail,
        } => format!(
            "{} {} in {}: {}",
            s(name),
            s(version),
            s(&path.text),
            s(detail)
        ),
        Evidence::Dynamic {
            probe,
            outcome,
            expected,
            observed,
            log,
        } => format!(
            "dynamic probe {} {}: expected {}, observed {}{}",
            s(probe),
            kebab(outcome),
            s(expected),
            s(observed),
            if log.is_empty() {
                String::new()
            } else {
                format!(" ({})", s(log))
            }
        ),
    }
}

fn finding_view(f: &Finding) -> FindingView {
    FindingView {
        rule: f.rule.to_owned(),
        title: sanitize(&f.title),
        risk: f.risk.name(),
        confidence: f
            .confidence
            .map_or("-".to_owned(), |c| format!("{c:?}").to_lowercase()),
        rollover: f.rollover.map_or("-".to_owned(), |r| kebab(&r)),
        evidence: f.evidence.iter().map(evidence_text).collect(),
        failure_mode: f.failure_mode.as_deref().map(sanitize),
        remediation: f.remediation.as_deref().map(sanitize),
        suppressed: f.suppressed.as_deref().map(sanitize),
    }
}

/// The blind spots every report states (RO-META-002).
pub const BLIND_SPOTS: [&str; 5] = [
    "Libraries loaded with dlopen() and objects injected with LD_PRELOAD are not part of the linking model.",
    "Time kept in custom 32-bit fields (file formats, databases, protocols) is invisible to symbol analysis.",
    "Far-future arithmetic (certificates, schedules, timeouts computed past 2038) is not checked.",
    "Imports that are never called (dead code) still count.",
    "Statically linked programs without a recognised runtime are not analysed (RO-ABI-011).",
];

/// The self-contained HTML report.
pub fn to_html(r: &Report) -> String {
    let s = &r.summary;
    let count = |st: Status| s.by_status.get(&st).copied().unwrap_or(0);
    let headline = format!(
        "{} of {} ELF objects at risk, {} to review; highest risk: {}",
        count(Status::AtRisk),
        s.objects,
        count(Status::Review),
        s.highest_risk
            .filter(|r| *r > Risk::Info)
            .map_or("none above info", |r| r.name())
    );
    let mut groups = Vec::new();
    for risk in [Risk::High, Risk::Medium, Risk::Low, Risk::Info] {
        let items: Vec<(String, FindingView)> = r
            .objects
            .iter()
            .flat_map(|o| {
                o.findings
                    .iter()
                    .filter(move |f| f.risk == risk)
                    .map(move |f| (sanitize(&o.path.text), finding_view(f)))
            })
            .collect();
        if !items.is_empty() {
            groups.push(Group {
                risk: risk.name(),
                items,
            });
        }
    }
    let page = Page {
        input: sanitize(&r.input.path.text),
        tool_version: r.tool.version.to_owned(),
        kb_version: sanitize(&r.kb.version),
        kb_sha: r.kb.sha256.chars().take(12).collect(),
        duration: r.run.as_ref().map(|x| format!("{} ms", x.duration_ms)),
        headline,
        status_counts: [
            Status::AtRisk,
            Status::Review,
            Status::NoIssueFound,
            Status::NotAnalysable,
        ]
        .into_iter()
        .map(|st| (st.name(), count(st)))
        .collect(),
        abi_counts: s.by_time_abi.iter().map(|(k, v)| (k.name(), *v)).collect(),
        suppressed: s.suppressed,
        libc: r
            .system
            .libc
            .iter()
            .map(|l| LibcRow {
                family: l.family.name(),
                version: l.version.as_deref().map_or("unknown".into(), sanitize),
                abi: l.abi.as_deref().map_or("-".into(), sanitize),
                time64: match l.time64_capable {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unknown",
                },
                users: l.users,
                path: l.path.as_ref().map_or("-".into(), |p| sanitize(&p.text)),
            })
            .collect(),
        distro: r.system.distro.as_ref().map(|d| {
            sanitize(&format!(
                "{} {}",
                d.pretty_name.as_deref().unwrap_or(&d.id),
                d.version_id.as_deref().unwrap_or("")
            ))
            .trim_end()
            .to_owned()
        }),
        kernels: r
            .system
            .kernel
            .iter()
            .map(|k| {
                format!(
                    "{} ({}-bit, from {})",
                    sanitize(&k.version),
                    k.class.bits(),
                    sanitize(&k.source.text)
                )
            })
            .collect(),
        context: crate::context_lines(r),
        system_findings: r
            .findings
            .iter()
            .filter(|f| f.rule != "RO-META-002")
            .map(finding_view)
            .collect(),
        groups,
        objects: r
            .objects
            .iter()
            .map(|o| ObjectRow {
                path: sanitize(&o.path.text),
                abi: o.abi.as_deref().map_or("-".into(), sanitize),
                libc: o.libc.map_or("-", |l| l.name()).to_owned(),
                time_abi: o.time_abi.name(),
                status: o.status.name(),
                deps: o.link.as_ref().map_or(String::new(), |l| {
                    l.dependencies
                        .iter()
                        .map(|d| {
                            format!(
                                "{} -> {}",
                                sanitize(&d.name.lossy()),
                                d.path
                                    .as_ref()
                                    .map_or("not found".to_owned(), |p| sanitize(&p.text))
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                }),
            })
            .collect(),
        issues: r
            .issues
            .iter()
            .map(|i| (sanitize(&i.path.text), kebab(&i.kind), sanitize(&i.detail)))
            .collect(),
        blind_spots: BLIND_SPOTS.to_vec(),
    };
    let mut out = ReportPage { p: page }.render().expect("template renders");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}
