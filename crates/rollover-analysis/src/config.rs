//! `rollover.toml`: limits, report options and suppressions (docs/ARCHITECTURE.md 11).
//!
//! The file is the analyst's, never read from the scanned tree. Unknown keys are errors,
//! so a typo cannot silently disable a limit or a suppression.
//!
//! ```toml
//! [limits]
//! max_file_size = "256M"   # or a number of bytes
//! max_entries = 1000000
//! max_depth = 64
//!
//! [report]
//! formats = ["json", "html"]
//! fail_on = "medium"       # high | medium | low | never
//! reproducible = true
//!
//! [unpack]                 # firmware images (sandboxed unblob)
//! unblob = "/opt/unblob/bin/unblob"
//! wall_time = 600          # seconds
//! max_output = "4G"
//! max_entries = 200000
//! max_file_size = "1G"
//! depth = 10
//!
//! [[suppress]]
//! rule = "RO-ABI-005"
//! path = "usr/lib/legacy/**"   # optional; without it the rule is suppressed everywhere
//! reason = "interval timeouts only; reviewed 2026-12"
//! ```

use serde::Deserialize;

use rollover_model::{Finding, ObjectReport, SuppressionUse};

use crate::catalogue::rule_info;
use crate::glob::glob_match;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    High,
    Medium,
    Low,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Text,
    Json,
    Html,
    Sarif,
}

/// A size: a number of bytes or a string with a K, M or G suffix.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum Size {
    Bytes(u64),
    Text(String),
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    max_file_size: Option<Size>,
    max_entries: Option<u64>,
    max_depth: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportOptions {
    pub formats: Option<Vec<OutputFormat>>,
    pub fail_on: Option<FailOn>,
    pub reproducible: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnpack {
    unblob: Option<String>,
    bwrap: Option<String>,
    prlimit: Option<String>,
    #[serde(default)]
    extra_read_only: Vec<String>,
    wall_time: Option<u64>,
    max_output: Option<Size>,
    max_entries: Option<u64>,
    max_file_size: Option<Size>,
    depth: Option<u32>,
    processes: Option<u32>,
}

/// Firmware unpacking options (`[unpack]`); `None` keeps the default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackOptions {
    /// unblob executable (default: `unblob` from `PATH`).
    pub unblob: Option<String>,
    /// bubblewrap executable (default: `bwrap` from `PATH`).
    pub bwrap: Option<String>,
    /// prlimit executable (default: `prlimit` from `PATH`).
    pub prlimit: Option<String>,
    /// Host directories bound read-only into the sandbox (extractors outside `/usr`).
    pub extra_read_only: Vec<String>,
    /// Wall-clock limit of the extraction in seconds.
    pub wall_time: Option<u64>,
    /// Total size of the extraction output.
    pub max_output: Option<u64>,
    /// Entries in the extraction output.
    pub max_entries: Option<u64>,
    /// Largest file the extractors may write.
    pub max_file_size: Option<u64>,
    /// unblob recursion depth.
    pub depth: Option<u32>,
    /// unblob worker processes.
    pub processes: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    /// Rule ID, e.g. `RO-ABI-005`.
    pub rule: String,
    /// Glob over paths relative to the root (`*`, `?`, `**`); see [`crate::glob`].
    pub path: Option<String>,
    /// Why the finding does not apply; mandatory and non-empty.
    pub reason: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    limits: RawLimits,
    #[serde(default)]
    report: ReportOptions,
    #[serde(default)]
    suppress: Vec<Suppression>,
    #[serde(default)]
    unpack: RawUnpack,
}

/// Limits from the configuration; `None` keeps the default or command-line value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub max_file_size: Option<u64>,
    pub max_entries: Option<u64>,
    pub max_depth: Option<u32>,
}

/// A validated configuration.
#[derive(Clone, Debug, Default)]
pub struct Config {
    pub limits: Limits,
    pub report: ReportOptions,
    pub suppressions: Vec<Suppression>,
    pub unpack: UnpackOptions,
}

fn size(what: &str, s: Option<Size>) -> Result<Option<u64>, String> {
    match s {
        None => Ok(None),
        Some(Size::Bytes(0)) => Err(format!("{what} must be positive")),
        Some(Size::Bytes(n)) => Ok(Some(n)),
        Some(Size::Text(t)) => parse_size(&t).map(Some).map_err(|e| format!("{what}: {e}")),
    }
}

/// Parses a size such as `65536`, `64K`, `256M` or `1G`.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.char_indices().last() {
        Some((i, 'K' | 'k')) => (&s[..i], 1u64 << 10),
        Some((i, 'M' | 'm')) => (&s[..i], 1 << 20),
        Some((i, 'G' | 'g')) => (&s[..i], 1 << 30),
        _ => (s, 1),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("invalid size {s:?} (examples: 65536, 64K, 256M, 1G)"))
}

impl Config {
    /// Parses and validates configuration text.
    pub fn parse(text: &str) -> Result<Config, String> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        let max_file_size = match raw.limits.max_file_size {
            None => None,
            Some(Size::Bytes(0)) => return Err("limits.max_file_size must be positive".into()),
            Some(Size::Bytes(n)) => Some(n),
            Some(Size::Text(t)) => {
                Some(parse_size(&t).map_err(|e| format!("limits.max_file_size: {e}"))?)
            }
        };
        if raw.limits.max_entries == Some(0) {
            return Err("limits.max_entries must be positive".into());
        }
        for (i, s) in raw.suppress.iter().enumerate() {
            let n = i + 1;
            if rule_info(&s.rule).is_none() {
                return Err(format!("suppress #{n}: unknown rule {:?}", s.rule));
            }
            if s.reason.trim().is_empty() {
                return Err(format!(
                    "suppress #{n} ({}): reason must not be empty",
                    s.rule
                ));
            }
            if let Some(p) = &s.path {
                if p.is_empty() || p.len() > crate::glob::MAX_PATTERN {
                    return Err(format!(
                        "suppress #{n} ({}): path must be 1 to {} bytes",
                        s.rule,
                        crate::glob::MAX_PATTERN
                    ));
                }
            }
        }
        let u = raw.unpack;
        for (what, v) in [
            ("unpack.wall_time", u.wall_time),
            ("unpack.max_entries", u.max_entries),
            ("unpack.depth", u.depth.map(u64::from)),
            ("unpack.processes", u.processes.map(u64::from)),
        ] {
            if v == Some(0) {
                return Err(format!("{what} must be positive"));
            }
        }
        let unpack = UnpackOptions {
            unblob: u.unblob,
            bwrap: u.bwrap,
            prlimit: u.prlimit,
            extra_read_only: u.extra_read_only,
            wall_time: u.wall_time,
            max_output: size("unpack.max_output", u.max_output)?,
            max_entries: u.max_entries,
            max_file_size: size("unpack.max_file_size", u.max_file_size)?,
            depth: u.depth,
            processes: u.processes,
        };
        Ok(Config {
            limits: Limits {
                max_file_size,
                max_entries: raw.limits.max_entries,
                max_depth: raw.limits.max_depth,
            },
            report: raw.report,
            suppressions: raw.suppress,
            unpack,
        })
    }
}

impl Suppression {
    fn matches(&self, f: &Finding, paths: Option<&[&str]>) -> bool {
        if f.rule != self.rule {
            return false;
        }
        match (&self.path, paths) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(p), Some(paths)) => {
                let p = p.trim_start_matches('/');
                paths
                    .iter()
                    .any(|x| glob_match(p.as_bytes(), x.as_bytes(), true))
            }
        }
    }
}

/// Marks matching findings as suppressed (the first matching suppression gives the
/// reason) and reports how many findings each suppression matched.
pub fn apply(
    suppressions: &[Suppression],
    objects: &mut [ObjectReport],
    system: &mut [Finding],
) -> Vec<SuppressionUse> {
    let mut counts = vec![0u64; suppressions.len()];
    let mut mark = |f: &mut Finding, paths: Option<&[&str]>| {
        if let Some((i, s)) = suppressions
            .iter()
            .enumerate()
            .find(|(_, s)| s.matches(f, paths))
        {
            f.suppressed = Some(s.reason.clone());
            counts[i] += 1;
        }
    };
    for f in system.iter_mut() {
        mark(f, None);
    }
    for o in objects.iter_mut() {
        let paths: Vec<String> = std::iter::once(&o.path)
            .chain(&o.same_content)
            .map(|p| p.text.clone())
            .collect();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        for f in &mut o.findings {
            mark(f, Some(&refs));
        }
    }
    suppressions
        .iter()
        .zip(counts)
        .map(|(s, matched)| SuppressionUse {
            rule: s.rule.clone(),
            path: s.path.clone(),
            reason: s.reason.clone(),
            matched,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_config_parses() {
        let c = Config::parse(
            r#"
[limits]
max_file_size = "64M"
max_entries = 5000
max_depth = 10

[report]
formats = ["json", "html"]
fail_on = "medium"
reproducible = true

[[suppress]]
rule = "RO-ABI-005"
path = "usr/lib/**"
reason = "reviewed"

[[suppress]]
rule = "RO-BASE-001"
reason = "known baseline"
"#,
        )
        .unwrap();
        assert_eq!(c.limits.max_file_size, Some(64 << 20));
        assert_eq!(c.limits.max_entries, Some(5000));
        assert_eq!(c.report.fail_on, Some(FailOn::Medium));
        assert_eq!(
            c.report.formats,
            Some(vec![OutputFormat::Json, OutputFormat::Html])
        );
        assert_eq!(c.suppressions.len(), 2);
        assert_eq!(
            Config::parse("[limits]\nmax_file_size = 4096")
                .unwrap()
                .limits
                .max_file_size,
            Some(4096)
        );
    }

    #[test]
    fn invalid_configs_are_rejected() {
        for (text, needle) in [
            ("[limits]\nmax_filesize = 1", "unknown field"),
            (
                "[[suppress]]\nrule = \"RO-ABI-001\"\nreason = \"  \"",
                "reason",
            ),
            ("[[suppress]]\nrule = \"RO-ABI-001\"", "reason"),
            (
                "[[suppress]]\nrule = \"RO-XYZ-1\"\nreason = \"x\"",
                "unknown rule",
            ),
            ("[report]\nfail_on = \"critical\"", "unknown variant"),
            ("[limits]\nmax_file_size = \"12Q\"", "invalid size"),
            ("[limits]\nmax_file_size = 0", "positive"),
            (
                "[[suppress]]\nrule = \"RO-ABI-001\"\npath = \"\"\nreason = \"x\"",
                "path",
            ),
        ] {
            let e = Config::parse(text).unwrap_err();
            assert!(e.contains(needle), "{text:?}: {e}");
        }
    }

    #[test]
    fn sizes_parse() {
        assert_eq!(parse_size("65536"), Ok(65536));
        assert_eq!(parse_size("64K"), Ok(65536));
        assert_eq!(parse_size("256M"), Ok(256 << 20));
        assert_eq!(parse_size("1g"), Ok(1 << 30));
        assert!(parse_size("0").is_err());
        assert!(parse_size("M").is_err());
        assert!(parse_size("99999999999999G").is_err());
    }
}

#[cfg(test)]
mod example {
    /// The example file in the repository root parses.
    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../rollover.toml.example");
        let c = super::Config::parse(text).unwrap();
        assert_eq!(c.suppressions.len(), 2);
    }
}
