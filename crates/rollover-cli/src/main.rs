//! The `rollover` command-line tool (docs/ARCHITECTURE.md section 11).
//!
//! Exit codes: 0 nothing at or above `--fail-on`; 1 findings at or above it; 2 usage or
//! configuration error; 3 the analysis could not run.
#![forbid(unsafe_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use rollover_analysis::{ScanOptions, rule_info, scan};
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    High,
    Medium,
    Low,
    Never,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyse a root file system directory or a single ELF file.
    Scan {
        /// Directory (root file system) or ELF file.
        path: PathBuf,
        /// Output format; repeat for several (requires -o).
        #[arg(long = "format", value_enum, default_value = "text")]
        formats: Vec<Format>,
        /// Write report.<format> files into this directory instead of standard output.
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// Exit with status 1 when a finding of this risk or higher exists.
        #[arg(long, value_enum, default_value = "high")]
        fail_on: FailOn,
        /// Worker threads (default: number of CPUs).
        #[arg(long)]
        jobs: Option<usize>,
        /// Largest ELF file read, e.g. 256M, 1G, 65536.
        #[arg(long, default_value = "256M", value_parser = parse_size)]
        max_file_size: u64,
        /// Knowledge-base directory replacing the embedded one.
        #[arg(long)]
        kb: Option<PathBuf>,
        /// Omit start time and duration so identical inputs give identical JSON.
        #[arg(long)]
        reproducible: bool,
    },
    /// Describe a rule.
    Explain {
        /// Rule ID, e.g. RO-ABI-001.
        rule: String,
    },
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

fn parse_size(s: &str) -> Result<u64, String> {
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
    }
}

#[allow(clippy::too_many_arguments)]
fn run_scan(
    path: &Path,
    mut formats: Vec<Format>,
    output: Option<&Path>,
    fail_on: FailOn,
    jobs: Option<usize>,
    max_file_size: u64,
    kb_dir: Option<&Path>,
    reproducible: bool,
) -> ExitCode {
    let mut seen = Vec::new();
    formats.retain(|f| {
        let new = !seen.contains(f);
        seen.push(*f);
        new
    });
    if formats.len() > 1 && output.is_none() {
        eprintln!("rollover: several --format values need -o DIR");
        return ExitCode::from(2);
    }
    let kb = match load_kb(kb_dir) {
        Ok(k) => k,
        Err(c) => return c,
    };
    let pool = match rayon::ThreadPoolBuilder::new()
        .num_threads(jobs.unwrap_or(0))
        .build()
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rollover: cannot start worker threads: {e}");
            return ExitCode::from(3);
        }
    };
    let opts = ScanOptions {
        max_file_size,
        walk: WalkLimits::default(),
        reproducible,
    };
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
                };
                if let Err(e) = std::fs::write(dir.join(name), render(&report, *f)) {
                    eprintln!("rollover: {}: {e}", dir.join(name).display());
                    return ExitCode::from(3);
                }
            }
        }
        None => {
            let text = render(&report, formats.first().copied().unwrap_or(Format::Text));
            if std::io::stdout().write_all(text.as_bytes()).is_err() {
                return ExitCode::from(3);
            }
        }
    }
    exit_for(&report, fail_on)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan {
            path,
            formats,
            output,
            fail_on,
            jobs,
            max_file_size,
            kb,
            reproducible,
        } => run_scan(
            &path,
            formats,
            output.as_deref(),
            fail_on,
            jobs,
            max_file_size,
            kb.as_deref(),
            reproducible,
        ),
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
