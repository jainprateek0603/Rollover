//! The `rollover` command-line tool (docs/ARCHITECTURE.md section 11).
//!
//! Exit codes: 0 nothing at or above `--fail-on`; 1 unsuppressed findings at or above it;
//! 2 usage or configuration error; 3 the analysis could not run.
#![forbid(unsafe_code)]

mod confirm;
mod heur;
mod isolate;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rollover_analysis::config::{self, Config, OutputFormat, parse_size};
use rollover_analysis::{RULES, ScanOptions, rule_info, scan_target};
use rollover_fs::WalkLimits;
use rollover_kb::Kb;
use rollover_model::{InputInfo, InputKind, PathText, Report, Risk, RootCandidate};
use rollover_sandbox::{Limits, Sandbox};
use rollover_unpack::{UnpackConfig, Unpacked};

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
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DataFormat {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RulesFormat {
    Text,
    Markdown,
    Json,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Directory (root file system), ELF file or firmware image (any other file; unpacked
    /// with unblob in a sandbox).
    path: PathBuf,
    /// Root file system to analyse: a directory relative to PATH (directory input) or to
    /// the extraction directory (image input). Default for images: the largest root found.
    #[arg(long)]
    rootfs: Option<PathBuf>,
    /// Unpack images into this directory and keep it (created if absent, must be empty).
    /// Default: a temporary directory removed after the run.
    #[arg(long)]
    work_dir: Option<PathBuf>,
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
    /// Merge dynamic evidence: a `rollover confirm --format json` file (repeatable).
    #[arg(long = "evidence")]
    evidence: Vec<PathBuf>,
    /// Skip the heuristic stage (static binaries, syscall scan, uClibc-ng state,
    /// truncation, NTP and GPS constants).
    #[arg(long)]
    no_heuristics: bool,
    /// Require the bubblewrap sandbox for the heuristic workers: exit with status 3 when
    /// it cannot be created (by default the workers then run as plain processes).
    #[arg(long, conflicts_with_all = ["no_heuristics", "no_isolate"])]
    isolate: bool,
    /// Run the heuristic stage (Capstone, C code) inside the Rollover process instead of
    /// in worker processes. Only for trusted input.
    #[arg(long, conflicts_with = "no_heuristics")]
    no_isolate: bool,
    /// Seconds one file may take in a heuristic worker before the worker is killed and the
    /// file gets no heuristic facts.
    #[arg(long, default_value_t = 300)]
    isolate_timeout: u64,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyse a root file system directory, a single ELF file or a firmware image.
    Scan(ScanArgs),
    /// Unpack a firmware image with unblob in the sandbox and list what was found.
    Unpack {
        image: PathBuf,
        /// Output directory (created if absent, must be empty); kept afterwards.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: DataFormat,
        /// Configuration file ([unpack] section).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Compare two JSON reports (for example a firmware and its upgrade).
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: DataFormat,
    },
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
    /// Print a shell completion script (bash, zsh, fish, powershell or elvish).
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Run probes from a root file system under QEMU user mode in the execution sandbox
    /// (epoch, clock, filetime, ntp, bin:PATH).
    Confirm {
        /// Root file system directory.
        rootfs: PathBuf,
        /// Probe to run (repeatable): epoch, clock, filetime, ntp or bin:PATH.
        #[arg(long = "probe", required = true)]
        probes: Vec<String>,
        /// Virtual time of the clock probe: seconds since the epoch or
        /// YYYY-MM-DDTHH:MM:SSZ. Default: 2038-01-19T03:14:30Z.
        #[arg(long)]
        at: Option<String>,
        /// Directory searched first for qemu-<arch> (then PATH).
        #[arg(long)]
        qemu_dir: Option<PathBuf>,
        /// Wall-clock limit per guest run, in seconds.
        #[arg(long, default_value_t = 20)]
        timeout: u64,
        #[arg(long, value_enum, default_value = "text")]
        format: DataFormat,
        /// Write the result to this file instead of standard output.
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// Configuration file (bwrap and prlimit paths from [unpack]).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Print the heuristic facts of ELF files as JSON (maintainer tool).
    #[command(name = "__heur", hide = true)]
    HeurDump { files: Vec<PathBuf> },
    /// Worker process of the heuristic stage of `scan` (requests on standard input).
    #[command(name = "__heur-worker", hide = true)]
    HeurWorker {
        #[arg(long)]
        kb: Option<PathBuf>,
    },
    /// Fake NTP server used inside the confirm sandbox.
    #[command(name = "__ntp-serve", hide = true)]
    NtpServe {
        #[arg(long)]
        port: u16,
        #[arg(long, allow_hyphen_values = true)]
        at: i64,
        #[arg(long)]
        limit: u64,
        #[arg(last = true, required = true)]
        command: Vec<String>,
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
        Format::Sarif => rollover_report::to_sarif(report, RULES),
    }
}

/// A relative path made of normal components only (no `..`, no root).
fn checked_relative(p: &Path) -> Result<PathBuf, String> {
    if p.as_os_str().is_empty() {
        return Err("--rootfs must not be empty".into());
    }
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::Normal(n) => out.push(n),
            std::path::Component::CurDir => {}
            _ => {
                return Err(format!(
                    "--rootfs {} must be a relative path without ..",
                    p.display()
                ));
            }
        }
    }
    Ok(out)
}

/// `base/rel` when every component is a real directory (no symbolic link is followed).
fn real_subdir(base: &Path, rel: &Path) -> Result<PathBuf, String> {
    let mut cur = base.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(format!(
                    "{} is not a directory (symbolic links are not followed)",
                    cur.display()
                ));
            }
            Err(e) => return Err(format!("{}: {e}", cur.display())),
        }
    }
    Ok(cur)
}

fn is_elf_file(path: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    let mut head = [0u8; 4];
    let mut f = std::fs::File::open(path)?;
    let n = f.read(&mut head)?;
    Ok(n == 4 && rollover_fs::is_elf(&head))
}

fn sandbox_for(u: &config::UnpackOptions) -> Result<Sandbox, ExitCode> {
    let bwrap = u.bwrap.clone().unwrap_or_else(|| "bwrap".into());
    let prlimit = u.prlimit.clone().unwrap_or_else(|| "prlimit".into());
    Sandbox::new(bwrap.as_ref(), prlimit.as_ref()).map_err(|e| {
        eprintln!("rollover: {e}; refusing to unpack the image without it");
        ExitCode::from(3)
    })
}

fn unpack_config(u: &config::UnpackOptions) -> UnpackConfig {
    let d = UnpackConfig::default();
    let l = Limits::default();
    UnpackConfig {
        unblob: u.unblob.clone().map_or(d.unblob, Into::into),
        extra_read_only: u.extra_read_only.iter().map(PathBuf::from).collect(),
        limits: Limits {
            wall_time: u
                .wall_time
                .map_or(l.wall_time, std::time::Duration::from_secs),
            output_bytes: u.max_output.unwrap_or(l.output_bytes),
            output_entries: u.max_entries.unwrap_or(l.output_entries),
            file_size: u.max_file_size.unwrap_or(l.file_size),
            ..l
        },
        depth: u.depth.unwrap_or(d.depth),
        processes: u.processes.unwrap_or(d.processes),
    }
}

/// Creates `dir` if absent; it must then be empty.
fn prepare_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if rd.next().is_some() {
        return Err(format!("{} is not empty", dir.display()));
    }
    Ok(())
}

/// A temporary work directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        for n in 0..1000u32 {
            let d = base.join(format!("rollover-{}-{n}", std::process::id()));
            match std::fs::create_dir(&d) {
                Ok(()) => {
                    // Extracted firmware can hold secrets (THREAT-MODEL T13): owner only.
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
                    return Ok(TempDir(d));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::other("cannot create a temporary directory"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        rollover_unpack::remove_tree(&self.0);
    }
}

fn do_unpack(image: &Path, work: &Path, cfg: &Config) -> Result<Unpacked, ExitCode> {
    let sandbox = sandbox_for(&cfg.unpack)?;
    rollover_unpack::unpack(image, work, &sandbox, &unpack_config(&cfg.unpack)).map_err(|e| {
        eprintln!("rollover: cannot unpack {}: {e}", image.display());
        ExitCode::from(3)
    })
}

fn run_unpack(image: &Path, output: &Path, format: DataFormat, config: Option<&Path>) -> ExitCode {
    let cfg = match load_config(config) {
        Ok(c) => c,
        Err(c) => return c,
    };
    if let Err(e) = prepare_dir(output) {
        eprintln!("rollover: {e}");
        return ExitCode::from(2);
    }
    let u = match do_unpack(image, output, &cfg) {
        Ok(u) => u,
        Err(c) => return c,
    };
    let text = match format {
        DataFormat::Json => {
            let mut s = serde_json::to_string_pretty(&u.image).expect("serialises");
            s.push('\n');
            s
        }
        DataFormat::Text => {
            use std::os::unix::ffi::OsStrExt;
            let report_like = image_summary(&u, image.as_os_str().as_bytes());
            report_like.join("\n") + "\n"
        }
    };
    if std::io::stdout().write_all(text.as_bytes()).is_err() {
        return ExitCode::from(3);
    }
    match u.image.extraction.status.as_str() {
        "complete" | "partial" => ExitCode::SUCCESS,
        s => {
            eprintln!("rollover: extraction {s}: {}", u.image.extraction.detail);
            ExitCode::from(3)
        }
    }
}

fn image_summary(u: &Unpacked, image: &[u8]) -> Vec<String> {
    let mut lines = vec![format!(
        "Unpacked {} into {}",
        rollover_report::sanitize(&String::from_utf8_lossy(image)),
        u.extract_dir.display()
    )];
    let e = &u.image.extraction;
    lines.push(format!(
        "{}: {} ({}); {} bytes, {} entries extracted",
        rollover_report::sanitize(&u.image.extractor),
        e.status,
        rollover_report::sanitize(&e.detail),
        e.output_bytes,
        e.output_entries
    ));
    for c in &u.image.chunks {
        lines.push(format!(
            "Chunk: {} {}..{} in {}",
            rollover_report::sanitize(&c.handler),
            c.start,
            c.end,
            rollover_report::sanitize(&c.file.text)
        ));
    }
    for p in &u.image.problems {
        lines.push(format!(
            "Problem: {} in {}: {}",
            rollover_report::sanitize(&p.kind),
            rollover_report::sanitize(&p.file.text),
            rollover_report::sanitize(&p.detail)
        ));
    }
    let mut fake = rollover_report::context_lines_for_image(&u.image);
    lines.append(&mut fake);
    lines
}

fn run_diff(old: &Path, new: &Path, format: DataFormat) -> ExitCode {
    let read = |p: &Path| -> Result<serde_json::Value, String> {
        let meta = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if meta.len() > 2 << 30 {
            return Err(format!("{}: larger than 2 GiB", p.display()));
        }
        let data = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        serde_json::from_slice(&data).map_err(|e| format!("{}: {e}", p.display()))
    };
    let (a, b) = match (read(old), read(new)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("rollover: {e}");
            return ExitCode::from(2);
        }
    };
    let d = match rollover_report::diff_reports(&a, &b) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rollover: {e}");
            return ExitCode::from(2);
        }
    };
    let text = match format {
        DataFormat::Text => rollover_report::diff_text(&d),
        DataFormat::Json => {
            let mut s = serde_json::to_string_pretty(&d).expect("serialises");
            s.push('\n');
            s
        }
    };
    if std::io::stdout().write_all(text.as_bytes()).is_err() {
        return ExitCode::from(3);
    }
    ExitCode::SUCCESS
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
                OutputFormat::Sarif => Format::Sarif,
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
        suppressions: cfg.suppressions.clone(),
        dynamic: match confirm::load_evidence(&a.evidence) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("rollover: --evidence {e}");
                return ExitCode::from(2);
            }
        },
        heuristics: None,
    };
    // Kept alive while workers run: the empty directory bound as their /out.
    let mut _iso_dir: Option<TempDir> = None;
    let mut opts = opts;
    if !a.no_heuristics && !a.no_isolate {
        let dir = match TempDir::new() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("rollover: cannot create a work directory: {e}");
                return ExitCode::from(3);
            }
        };
        use std::os::unix::fs::PermissionsExt;
        // The sandboxed worker runs as uid 65534 and must be able to enter it.
        let _ = std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o755));
        let u = &cfg.unpack;
        let bwrap = u.bwrap.clone().unwrap_or_else(|| "bwrap".into());
        let prlimit = u.prlimit.clone().unwrap_or_else(|| "prlimit".into());
        let sandbox = Sandbox::new(bwrap.as_ref(), prlimit.as_ref()).map_err(|e| e.to_string());
        match isolate::start(
            a.kb.as_deref(),
            sandbox,
            std::time::Duration::from_secs(a.isolate_timeout.max(1)),
            &dir.0,
        ) {
            Ok(setup) if setup.sandboxed => opts.heuristics = Some(setup.handle),
            Ok(setup) if a.isolate => {
                eprintln!(
                    "rollover: --isolate: the sandbox for the heuristic workers is not available ({})",
                    setup.detail
                );
                return ExitCode::from(3);
            }
            Ok(setup) => {
                eprintln!(
                    "rollover: warning: heuristic workers run without the sandbox ({}); see --isolate",
                    setup.detail
                );
                opts.heuristics = Some(setup.handle);
            }
            Err(e) if a.isolate => {
                eprintln!("rollover: --isolate: {e}");
                return ExitCode::from(3);
            }
            Err(e) => {
                eprintln!(
                    "rollover: warning: heuristic workers cannot start ({e}); running the heuristic stage in-process"
                );
                opts.heuristics = Some(heur::handle(&kb));
            }
        }
        _iso_dir = Some(dir);
    } else if !a.no_heuristics {
        opts.heuristics = Some(heur::handle(&kb));
    }
    let path = &a.path;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("rollover: cannot analyse {}: {e}", path.display());
            return ExitCode::from(3);
        }
    };
    let rootfs = match a.rootfs.as_deref().map(checked_relative).transpose() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rollover: {e}");
            return ExitCode::from(2);
        }
    };
    use std::os::unix::ffi::OsStrExt;
    let path_text = PathText::from_bytes(path.as_os_str().as_bytes());
    let rel_text = |r: &Path| PathText::from_bytes(r.as_os_str().as_bytes());
    let elf = !meta.is_dir() && is_elf_file(path).unwrap_or(false);
    // Kept alive until the analysis has finished; removed on drop.
    let mut _temp: Option<TempDir> = None;
    let (target, input, image) = if meta.is_dir() {
        let target = match &rootfs {
            Some(r) => match real_subdir(path, r) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("rollover: --rootfs: {e}");
                    return ExitCode::from(2);
                }
            },
            None => path.clone(),
        };
        let input = InputInfo {
            path: path_text,
            kind: InputKind::Directory,
            rootfs: rootfs.as_deref().map(rel_text),
        };
        (target, input, None)
    } else if elf {
        if rootfs.is_some() || a.work_dir.is_some() {
            eprintln!(
                "rollover: --rootfs and --work-dir apply to directories and images, not to an ELF file"
            );
            return ExitCode::from(2);
        }
        let input = InputInfo {
            path: path_text,
            kind: InputKind::File,
            rootfs: None,
        };
        (path.clone(), input, None)
    } else {
        let work = match &a.work_dir {
            Some(w) => {
                if let Err(e) = prepare_dir(w) {
                    eprintln!("rollover: --work-dir: {e}");
                    return ExitCode::from(2);
                }
                w.clone()
            }
            None => match TempDir::new() {
                Ok(t) => {
                    let p = t.0.clone();
                    _temp = Some(t);
                    p
                }
                Err(e) => {
                    eprintln!("rollover: cannot create a work directory: {e}");
                    return ExitCode::from(3);
                }
            },
        };
        let mut u = match do_unpack(path, &work, &cfg) {
            Ok(u) => u,
            Err(c) => return c,
        };
        let chosen = match &rootfs {
            Some(r) => Some(r.clone()),
            None => u.image.roots.first().map(|c| PathBuf::from(&c.path.text)),
        };
        let target = match &chosen {
            Some(r) => match real_subdir(&u.extract_dir, r) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("rollover: --rootfs: {e}");
                    return ExitCode::from(2);
                }
            },
            None => u.extract_dir.clone(),
        };
        if chosen.is_some() {
            match rollover_unpack::detach_nested(&target, &work.join("nested")) {
                Ok(moved) => {
                    u.image.detached = moved.iter().take(1000).map(|p| rel_text(p)).collect();
                }
                Err(e) => {
                    eprintln!("rollover: cannot move nested extraction directories aside: {e}");
                    return ExitCode::from(3);
                }
            }
        }
        if let Some(r) = &chosen {
            let key = rel_text(r);
            match u.image.roots.iter_mut().find(|c| c.path.text == key.text) {
                Some(c) => c.analysed = true,
                None => u.image.roots.push(RootCandidate {
                    path: key,
                    analysed: true,
                    reason: "selected with --rootfs".into(),
                    entries: rollover_sandbox::measure(&target, u64::MAX, u64::MAX).entries,
                }),
            }
        }
        let input = InputInfo {
            path: path_text,
            kind: InputKind::Image,
            rootfs: Some(
                chosen
                    .as_deref()
                    .map_or_else(|| PathText::from_bytes(b"."), rel_text),
            ),
        };
        (target, input, Some(u.image))
    };
    let report = match pool.install(|| scan_target(&target, input, image, &kb, &opts)) {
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
                    Format::Sarif => "report.sarif",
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

fn heur_dump(files: &[PathBuf]) -> ExitCode {
    let kb = match load_kb(None) {
        Ok(k) => k,
        Err(c) => return c,
    };
    let engine = heur::engine(&kb);
    let all = rollover_model::HeurRequest {
        syscalls: true,
        fingerprint: true,
        symbol_calls: true,
        difftime: true,
        constants: true,
        truncation: true,
    };
    let mut out = serde_json::Map::new();
    for f in files {
        let data = match std::fs::read(f) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("rollover: {}: {e}", f.display());
                return ExitCode::from(3);
            }
        };
        let facts = engine.analyse(&data, &all);
        out.insert(
            f.display().to_string(),
            serde_json::to_value(facts).unwrap_or_default(),
        );
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::Value::Object(out)).unwrap_or_default()
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Unpack {
            image,
            output,
            format,
            config,
        } => run_unpack(&image, &output, format, config.as_deref()),
        Command::Diff { old, new, format } => run_diff(&old, &new, format),
        Command::Confirm {
            rootfs,
            probes,
            at,
            qemu_dir,
            timeout,
            format,
            output,
            config,
        } => {
            let cfg = match load_config(config.as_deref()) {
                Ok(c) => c,
                Err(c) => return c,
            };
            confirm::run(
                confirm::ConfirmArgs {
                    rootfs: &rootfs,
                    probes: &probes,
                    at: at.as_deref(),
                    qemu_dir: qemu_dir.as_deref(),
                    timeout,
                    json: format == DataFormat::Json,
                    output: output.as_deref(),
                    config: config.as_deref(),
                },
                &cfg,
            )
        }
        Command::NtpServe {
            port,
            at,
            limit,
            command,
        } => confirm::ntp_serve(port, at, limit, &command),
        Command::HeurDump { files } => heur_dump(&files),
        Command::HeurWorker { kb } => {
            let kb = match load_kb(kb.as_deref()) {
                Ok(k) => k,
                Err(c) => return c,
            };
            match isolate::serve(&heur::engine(&kb)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(3),
            }
        }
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
        Command::Completions { shell } => {
            use clap::CommandFactory;
            let mut out = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "rollover", &mut out);
            match std::io::stdout().write_all(&out) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(3),
            }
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
    /// `cargo run -p rollover -- rules --format markdown > docs/rule-reference.md`.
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
