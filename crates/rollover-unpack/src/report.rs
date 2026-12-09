//! unblob's JSON report (`--report`, docs/RESEARCH.md 11): a list of task results, each
//! with the path unblob processed and typed reports (`__typename__`). Rollover keeps the
//! chunks (`ChunkReport`: handler name and offsets), the unknown stretches
//! (`UnknownChunkReport`) and the problems (reports with a `severity`, extraction
//! problems, skipped extractions), including those nested in a chunk's
//! `extraction_reports`.

use std::path::Path;

use rollover_model::{Chunk, ExtractionProblem};
use serde::Deserialize;

use crate::{MAX_REPORT, report_path};

/// Most chunks and problems kept from one report.
pub const MAX_ITEMS: usize = 100_000;

#[derive(Debug, Default, Clone)]
pub struct ParsedReport {
    pub chunks: Vec<Chunk>,
    pub unknown: Vec<Chunk>,
    pub problems: Vec<ExtractionProblem>,
    /// Why the report could not be read, if it could not.
    pub error: Option<String>,
}

#[derive(Deserialize)]
struct TaskResult {
    task: Task,
    #[serde(default)]
    reports: Vec<Item>,
}

#[derive(Deserialize)]
struct Task {
    path: String,
}

#[derive(Deserialize)]
struct Item {
    #[serde(rename = "__typename__", default)]
    typename: String,
    handler_name: Option<String>,
    start_offset: Option<u64>,
    end_offset: Option<u64>,
    severity: Option<String>,
    #[serde(default)]
    extraction_reports: Vec<Item>,
    // Problem details (whichever the report type has).
    problem: Option<String>,
    resolution: Option<String>,
    path: Option<String>,
    link: Option<String>,
    target: Option<String>,
    command: Option<String>,
    exit_code: Option<i64>,
    reason: Option<String>,
    dependencies: Option<Vec<String>>,
    handler: Option<String>,
}

fn clean(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if t.chars().count() > 300 {
        t.chars().take(300).collect::<String>() + "..."
    } else {
        t
    }
}

fn problem_detail(i: &Item) -> String {
    let mut parts = Vec::new();
    if let Some(s) = &i.severity {
        parts.push(format!("severity {s}"));
    }
    if let Some(p) = &i.problem {
        parts.push(p.clone());
    }
    if let Some(r) = &i.resolution {
        parts.push(format!("resolution: {r}"));
    }
    if let (Some(l), Some(t)) = (&i.link, &i.target) {
        parts.push(format!("link {} -> {t}", report_path(l).text));
    }
    if let Some(c) = &i.command {
        parts.push(format!("command {c}"));
    }
    if let Some(e) = i.exit_code {
        // Python reports death by signal as a negative exit code.
        parts.push(match e {
            -25 => "killed by SIGXFSZ (file-size limit reached)".to_string(),
            -24 => "killed by SIGXCPU (CPU-time limit reached)".to_string(),
            -9 => "killed by SIGKILL".to_string(),
            e => format!("exit code {e}"),
        });
    }
    if let Some(r) = &i.reason {
        parts.push(r.clone());
    }
    if let Some(d) = &i.dependencies {
        parts.push(format!("missing {}", d.join(", ")));
    }
    if let Some(h) = &i.handler {
        parts.push(format!("handler {h}"));
    }
    if let Some(p) = &i.path {
        parts.push(format!("path {}", report_path(p).text));
    }
    clean(&parts.join("; "))
}

fn is_problem(i: &Item) -> bool {
    i.severity.is_some()
        || i.typename.ends_with("Problem")
        || i.typename == "ExtractionSkippedReport"
}

fn visit(file: &str, i: &Item, out: &mut ParsedReport) {
    let f = report_path(file);
    match (i.typename.as_str(), i.start_offset, i.end_offset) {
        ("ChunkReport", Some(s), Some(e)) if out.chunks.len() < MAX_ITEMS => {
            out.chunks.push(Chunk {
                file: f.clone(),
                start: s,
                end: e,
                handler: clean(i.handler_name.as_deref().unwrap_or("unknown")),
            });
        }
        ("UnknownChunkReport", Some(s), Some(e)) if out.unknown.len() < MAX_ITEMS => {
            out.unknown.push(Chunk {
                file: f.clone(),
                start: s,
                end: e,
                handler: "unknown".into(),
            });
        }
        _ => {
            if is_problem(i) && out.problems.len() < MAX_ITEMS {
                out.problems.push(ExtractionProblem {
                    kind: clean(&i.typename),
                    file: f.clone(),
                    detail: problem_detail(i),
                });
            }
        }
    }
    for n in &i.extraction_reports {
        visit(file, n, out);
    }
}

/// Parses a report. Output is sorted for reproducibility.
pub fn parse_report(data: &[u8]) -> Result<ParsedReport, String> {
    let tasks: Vec<TaskResult> =
        serde_json::from_slice(data).map_err(|e| format!("unblob report is not valid: {e}"))?;
    let mut out = ParsedReport::default();
    for t in &tasks {
        for i in &t.reports {
            visit(&t.task.path, i, &mut out);
        }
    }
    out.chunks.sort();
    out.chunks.dedup();
    out.unknown.sort();
    out.unknown.dedup();
    out.problems.sort();
    out.problems.dedup();
    Ok(out)
}

/// Reads and parses the report file; problems reading it end up in `error`.
pub fn read_report(path: &Path) -> ParsedReport {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => {
            return ParsedReport {
                error: Some("unblob report is not a regular file".into()),
                ..Default::default()
            };
        }
        Err(_) => {
            return ParsedReport {
                error: Some("unblob wrote no report".into()),
                ..Default::default()
            };
        }
    };
    if meta.len() > MAX_REPORT {
        return ParsedReport {
            error: Some(format!(
                "unblob report of {} bytes exceeds the {MAX_REPORT}-byte limit; not read",
                meta.len()
            )),
            ..Default::default()
        };
    }
    match std::fs::read(path)
        .map_err(|e| e.to_string())
        .and_then(|d| parse_report(&d))
    {
        Ok(r) => r,
        Err(e) => ParsedReport {
            error: Some(e),
            ..Default::default()
        },
    }
}
