//! The `rollover` command-line tool (docs/ARCHITECTURE.md section 11).
//!
//! Exit codes: 0 nothing at or above `--fail-on`; 1 unsuppressed findings at or above it;
//! 2 usage or configuration error; 3 the analysis could not run.
#![forbid(unsafe_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rollover_analysis::config::{self, Config, OutputFormat, parse_size};
use rollover_analysis::{RULES, ScanOptions, rule_info, scan};
use rollover_fs::WalkLimits;
use rollover_kb::Kb;
use rollover_model::{Report, Risk};

// Wired in so the dependency rules of docs/ARCHITECTURE.md section 6 are exercised.
use rollover_elf as _;

/// Find 2036/2038 time bombs in firmware you cannot rebuild.
#[derive(Debug, Parser)]
#[command(name = "rollover", version = rollover_model::TOOL_VERSION)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    High,
    Medium,
    Low,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RulesFormat {
    Text,
    Markdown,
    Json,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Directory (root file system) or ELF file.
    path: PathBuf,
    /// Output format; repeat for several (requires -o). Default: text.
    #[arg(long = "format", value_enum)]
    formats: Vec<Format>,
    /// Write report.<format> files into this directory instead of standard output.
    #[arg(short = 'o', long = "output")]
    output: Option<PathBuf>,
    /// Exit with status 1 when an unsuppressed finding of this risk or higher exists.
    /// Default: high.
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
    /// Worker threads (default: number of CPUs).
    #[arg(long)]
    jobs: Option<usize>,
    /// Largest ELF file read, e.g. 256M, 1G, 65536. Default: 256M.
    #[arg(long, value_parser = parse_size)]
    max_file_size: Option<u64>,
    /// Knowledge-base directory replacing the embedded one.
    #[arg(long)]
    kb: Option<PathBuf>,
    /// Configuration file: limits, report options, suppressions (see rollover.toml.example).
    #[arg(long)]
    config: Option<PathBuf>,
    /// Omit start time and duration so identical inputs give identical reports.
    #[arg(long)]
    reproducible: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyse a root file system directory or a single ELF file.
    Scan(ScanArgs),
    /// Describe a rule.
    Explain {
        /// Rule ID, e.g. RO-ABI-001.
        rule: String,
    },
    /// List every rule (the rule reference).
    Rules {
        #[arg(long, value_enum, default_value = "text")]
        format: RulesFormat,
    },
    /// Print the JSON Schema of the report.
    Schema,
    /// Inspect the knowledge base.
    Kb {
        #[command(subcommand)]
        action: KbAction,
        /// Knowledge-base directory replacing the embedded one.
        #[arg(long, global = true)]
        kb: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum KbAction {
    /// List entry keys.
    List,
    /// Show one entry as JSON.
    Show { key: String },
    /// Validate the knowledge base and print its version and hash.
    Verify,
}

fn load_kb(dir: Option<&Path>) -> Result<Kb, ExitCode> {
    match dir {
        Some(d) => Kb::load_dir(d),
        None => Kb::embedded(),
    }
    .map_err(|e| {
        eprintln!("rollover: {e}");
        ExitCode::from(2)
    })
}

fn load_config(path: Option<&Path>) -> Result<Config, ExitCode> {
    let Some(path) = path else {
        return Ok(Config::default());
    };
    let text = std::fs::read_to_string(path).map_err(|e| {
        eprintln!("rollover: {}: {e}", path.display());
        ExitCode::from(2)
    })?;
    Config::parse(&text).map_err(|e| {
        eprintln!("rollover: {}: {e}", path.display());
        ExitCode::from(2)
    })
}

fn exit_for(report: &Report, fail_on: FailOn) -> ExitCode {
    let threshold = match fail_on {
        FailOn::High => Risk::High,
        FailOn::Medium => Risk::Medium,
        FailOn::Low => Risk::Low,
        FailOn::Never => return ExitCode::SUCCESS,
    };
    if report.summary.highest_risk.is_some_and(|r| r >= threshold) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn render(report: &Report, f: Format) -> String {
    match f {
        Format::Text => rollover_report::to_text(report),
        Format::Json => rollover_report::to_json(report),
        Format::Html => rollover_report::to_html(report),
    }
}

fn run_scan(a: ScanArgs) -> ExitCode {
    let cfg = match load_config(a.config.as_deref()) {
        Ok(c) => c,
        Err(c) => return c,
    };
    // Command-line values win over the configuration file, which wins over defaults.
    let mut formats: Vec<Format> = if a.formats.is_empty() {
        cfg.report
            .formats
            .iter()
            .flatten()
            .map(|f| match f {
                OutputFormat::Text => Format::Text,
                OutputFormat::Json => Format::Json,
                OutputFormat::Html => Format::Html,
            })
            .collect()
    } else {
        a.formats
    };
    if formats.is_empty() {
        formats.push(Format::Text);
    }
    let mut seen = Vec::new();
    formats.retain(|f| {
        let new = !seen.contains(f);
        seen.push(*f);
        new
    });
    let fail_on = a.fail_on.unwrap_or(match cfg.report.fail_on {
        Some(config::FailOn::High) | None => FailOn::High,
        Some(config::FailOn::Medium) => FailOn::Medium,
        Some(config::FailOn::Low) => FailOn::Low,
        Some(config::FailOn::Never) => FailOn::Never,
    });
    let output = a.output.as_deref();
    if formats.len() > 1 && output.is_none() {
        eprintln!("rollover: several output formats need -o DIR");
        return ExitCode::from(2);
    }
    let kb = match load_kb(a.kb.as_deref()) {
        Ok(k) => k,
        Err(c) => return c,
    };
    let pool = match rayon::ThreadPoolBuilder::new()
        .num_threads(a.jobs.unwrap_or(0))
        .build()
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rollover: cannot start worker threads: {e}");
            return ExitCode::from(3);
        }
    };
    let defaults = WalkLimits::default();
    let opts = ScanOptions {
        max_file_size: a
            .max_file_size
            .or(cfg.limits.max_file_size)
            .unwrap_or(256 << 20),
        walk: WalkLimits {
            max_entries: cfg.limits.max_entries.unwrap_or(defaults.max_entries),
            max_depth: cfg.limits.max_depth.unwrap_or(defaults.max_depth),
        },
        reproducible: a.reproducible || cfg.report.reproducible == Some(true),
        suppressions: cfg.suppressions,
    };
    let path = &a.path;
    let report = match pool.install(|| scan(path, &kb, &opts)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rollover: cannot analyse {}: {e}", path.display());
            return ExitCode::from(3);
        }
    };
    match output {
        Some(dir) => {
            if let Err(e) = std::fs::create_dir_all(dir) {
                eprintln!("rollover: {}: {e}", dir.display());
                return ExitCode::from(3);
            }
            for f in &formats {
                let name = match f {
                    Format::Text => "report.txt",
                    Format::Json => "report.json",
                    Format::Html => "report.html",
                };
                if let Err(e) = std::fs::write(dir.join(name), render(&report, *f)) {
                    eprintln!("rollover: {}: {e}", dir.join(name).display());
                    return ExitCode::from(3);
                }
            }
        }
        None => {
            let text = render(&report, formats[0]);
            if std::io::stdout().write_all(text.as_bytes()).is_err() {
                return ExitCode::from(3);
            }
        }
    }
    exit_for(&report, fail_on)
}

fn rules_text(format: RulesFormat) -> String {
    match format {
        RulesFormat::Markdown => rollover_report::rules_markdown(RULES),
        RulesFormat::Json => {
            let mut s = serde_json::to_string_pretty(RULES).expect("rules serialise");
            s.push('\n');
            s
        }
        RulesFormat::Text => RULES
            .iter()
            .map(|r| format!("{}\t{}\t{}\n", r.id, r.risk.name(), r.title))
            .collect(),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Explain { rule } => match rule_info(&rule) {
            Some(info) => {
                print!("{}", rollover_report::explain(info));
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("rollover: unknown rule {rule:?}");
                ExitCode::from(2)
            }
        },
        Command::Rules { format } => {
            print!("{}", rules_text(format));
            ExitCode::SUCCESS
        }
        Command::Schema => {
            print!("{}", rollover_model::report_schema_json());
            ExitCode::SUCCESS
        }
        Command::Kb { action, kb } => {
            let kb = match load_kb(kb.as_deref()) {
                Ok(k) => k,
                Err(c) => return c,
            };
            match action {
                KbAction::List => {
                    for (k, v) in kb.keys() {
                        println!("{k}\t{v}");
                    }
                    ExitCode::SUCCESS
                }
                KbAction::Show { key } => match kb.show(&key) {
                    Some(e) => {
                        println!("{}", serde_json::to_string_pretty(&e).expect("serialises"));
                        ExitCode::SUCCESS
                    }
                    None => {
                        eprintln!(
                            "rollover: no knowledge-base entry {key:?} (see `rollover kb list`)"
                        );
                        ExitCode::from(2)
                    }
                },
                KbAction::Verify => {
                    println!(
                        "knowledge base {} ok: {} ABIs, {} glibc and {} musl symbol maps ({} / {}), sha256 {}",
                        kb.version,
                        kb.abis.len(),
                        kb.glibc.entries.len(),
                        kb.musl.entries.len(),
                        kb.glibc_ref,
                        kb.musl_ref,
                        kb.sha256
                    );
                    ExitCode::SUCCESS
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// `docs/rule-reference.md` must match the rule metadata. Regenerate with
    /// `cargo run -p rollover-cli -- rules --format markdown > docs/rule-reference.md`.
    #[test]
    fn rule_reference_is_up_to_date() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/rule-reference.md");
        let have = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            have == rules_text(RulesFormat::Markdown),
            "docs/rule-reference.md is out of date; regenerate it with `rollover rules --format markdown`"
        );
    }
}
