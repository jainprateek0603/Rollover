//! `rollover confirm` and the hidden `rollover __ntp-serve` helper (docs/ARCHITECTURE.md
//! 12.1).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use rollover_analysis::config::Config;
use rollover_emu::{Confirmer, Options, Probe};
use rollover_model::{CONFIRM_SCHEMA, ConfirmReport, PathText, ProbeOutcome, TOOL_VERSION};
use rollover_report::sanitize;
use rollover_sandbox::Sandbox;

pub struct ConfirmArgs<'a> {
    pub rootfs: &'a Path,
    pub probes: &'a [String],
    pub at: Option<&'a str>,
    pub qemu_dir: Option<&'a Path>,
    pub timeout: u64,
    pub json: bool,
    pub output: Option<&'a Path>,
    pub config: Option<&'a Path>,
}

pub fn run(a: ConfirmArgs<'_>, cfg: &Config) -> ExitCode {
    let at = match a.at.map(rollover_emu::parse_time) {
        None => rollover_emu::DEFAULT_CLOCK_AT,
        Some(Some(t)) => t,
        Some(None) => {
            eprintln!("rollover: --at: expected seconds since the epoch or YYYY-MM-DDTHH:MM:SSZ");
            return ExitCode::from(2);
        }
    };
    let mut probes = Vec::new();
    for p in a.probes {
        match Probe::parse(p, at) {
            Some(x) => probes.push(x),
            None => {
                eprintln!("rollover: unknown probe {p:?} (epoch, clock, filetime, ntp, bin:PATH)");
                return ExitCode::from(2);
            }
        }
    }
    if probes.is_empty() {
        eprintln!("rollover: give at least one --probe");
        return ExitCode::from(2);
    }
    match std::fs::symlink_metadata(a.rootfs) {
        Ok(m) if m.is_dir() => {}
        _ => {
            eprintln!("rollover: {} is not a directory", a.rootfs.display());
            return ExitCode::from(2);
        }
    }
    let u = &cfg.unpack;
    let bwrap = u.bwrap.clone().unwrap_or_else(|| "bwrap".into());
    let prlimit = u.prlimit.clone().unwrap_or_else(|| "prlimit".into());
    let sandbox = match Sandbox::new(bwrap.as_ref(), prlimit.as_ref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rollover: {e}; refusing to execute firmware code without it");
            return ExitCode::from(3);
        }
    };
    let opts = Options {
        qemu_dir: a.qemu_dir.map(Path::to_path_buf),
        timeout: Duration::from_secs(a.timeout.max(1)),
        helper: std::env::current_exe().ok(),
        ..Options::default()
    };
    let _ = a.config;
    let mut c = match Confirmer::new(sandbox, a.rootfs, opts) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rollover: {e}; refusing to execute firmware code");
            return ExitCode::from(3);
        }
    };
    let results: Vec<_> = probes.iter().map(|p| c.probe(p)).collect();
    use std::os::unix::ffi::OsStrExt;
    let report = ConfirmReport {
        schema: CONFIRM_SCHEMA.into(),
        tool_version: TOOL_VERSION.into(),
        rootfs: PathText::from_bytes(a.rootfs.as_os_str().as_bytes()),
        qemu_version: c.qemu_version().map(str::to_owned),
        probes: results,
    };
    let text = if a.json {
        let mut s = serde_json::to_string_pretty(&report).expect("report serialises");
        s.push('\n');
        s
    } else {
        to_text(&report)
    };
    match a.output {
        Some(p) => {
            if let Err(e) = std::fs::write(p, &text) {
                eprintln!("rollover: {}: {e}", p.display());
                return ExitCode::from(3);
            }
        }
        None => print!("{text}"),
    }
    if report
        .probes
        .iter()
        .any(|p| p.outcome == ProbeOutcome::Fail)
    {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn to_text(r: &ConfirmReport) -> String {
    let mut s = format!(
        "rollover confirm {}\nroot: {}\n{}\n",
        r.tool_version,
        sanitize(&r.rootfs.text),
        r.qemu_version.as_deref().map(sanitize).unwrap_or_default()
    );
    for p in &r.probes {
        let outcome = match p.outcome {
            ProbeOutcome::Pass => "pass",
            ProbeOutcome::Fail => "FAIL",
            ProbeOutcome::Inconclusive => "inconclusive",
        };
        s.push_str(&format!(
            "\n{} ({}): {}\n  program: {} (argv[0] {}) under {}\n  expected: {}\n  observed: {}\n  {}\n",
            p.probe,
            p.rule,
            outcome,
            sanitize(&p.program.text),
            sanitize(&p.argv0),
            sanitize(&p.qemu),
            sanitize(&p.expected),
            sanitize(&p.observed),
            sanitize(&p.detail)
        ));
        for run in &p.runs {
            let calls: Vec<String> = run
                .syscalls
                .iter()
                .map(|c| format!("{} x{}", c.name, c.count))
                .collect();
            s.push_str(&format!(
                "  {} {}{}: {}{}\n",
                run.role,
                sanitize(&run.args.join(" ")),
                run.at.map(|t| format!(" at {t}")).unwrap_or_default(),
                run.limit
                    .clone()
                    .unwrap_or_else(|| run.exit.map_or("killed".into(), |c| format!("exit {c}"))),
                if calls.is_empty() {
                    String::new()
                } else {
                    format!("; time calls: {}", sanitize(&calls.join(", ")))
                }
            ));
        }
    }
    s
}

/// Reads `rollover confirm --format json` files for `scan --evidence`.
pub fn load_evidence(paths: &[PathBuf]) -> Result<Vec<rollover_model::ProbeResult>, String> {
    let mut out = Vec::new();
    for p in paths {
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let r: ConfirmReport =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        if r.schema != CONFIRM_SCHEMA {
            return Err(format!("{}: not a {CONFIRM_SCHEMA} file", p.display()));
        }
        out.extend(r.probes);
    }
    Ok(out)
}

/// `rollover __ntp-serve --port P --at T --limit S -- COMMAND...`: runs inside the
/// sandbox.
pub fn ntp_serve(port: u16, at: i64, limit: u64, command: &[String]) -> ExitCode {
    let Some((prog, args)) = command.split_first() else {
        return ExitCode::from(2);
    };
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args);
    match rollover_emu::ntp::serve_and_run(port, at, Duration::from_secs(limit), cmd) {
        Ok((status, rep)) => {
            eprintln!(
                "rollover-ntp requests={} replies={}",
                rep.requests, rep.replies
            );
            match status.and_then(|s| s.code()) {
                Some(c) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
                None => ExitCode::from(124),
            }
        }
        Err(e) => {
            eprintln!("rollover-ntp: {e}");
            ExitCode::from(3)
        }
    }
}
