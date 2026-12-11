//! Dynamic confirmation (`rollover confirm`, docs/ARCHITECTURE.md 12 and 12.1).
//!
//! Runs a root file system's own tools under QEMU user mode inside the execution sandbox
//! of [`rollover_sandbox`] (seccomp deny-list, uid 65534 inside and, when Rollover runs as
//! root, outside), with the host-side clock shim (`shim/rollover-timeshim.c`, embedded at
//! build time) giving the guest a virtual wall clock. The probes:
//!
//! | Probe | Program | Control (must work) | Test | Pass |
//! |---|---|---|---|---|
//! | `epoch` | `date -u -d @2147483647 +%Y` | prints `2038` | `@2147483648` | prints `2038` |
//! | `clock` | `date -u +%s` | at 2147480000 | at `--at` (default 2147483670) | prints the virtual time |
//! | `filetime` | `touch -d @N F`, then `stat -c %Y F` or `date -r F +%s` | N = 2147480000 | N = 2147483700 | reads N back |
//! | `ntp` | `ntpd -n -q -p 127.0.0.1:PORT` against [`ntp`] | server in era 0 (2030) | server in era 1 (2036-02-08) | the client sets a time near the server's |
//! | `bin:PATH` | `PATH --version` | - | at 2037-06-01 and 2039-06-01 | same exit status and output |
//!
//! A probe whose control run fails, whose program is missing or which hits a limit is
//! `inconclusive`. Everything the guest does stays inside a throwaway copy of the root.
#![forbid(unsafe_code)]

pub mod elf;
pub mod logs;
pub mod ntp;
pub mod rootfs;

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rollover_model::{PathText, ProbeOutcome, ProbeResult, ProbeRun};
use rollover_sandbox::{Bind, Job, Limits, SANDBOX_ID, Sandbox, SandboxError};

pub use rootfs::{CopyLimits, Tool};

/// The clock shim, compiled by `build.rs` (empty when no C compiler was available).
pub static SHIM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rollover-timeshim.so"));

/// 2038-01-19T03:14:07Z, the last second of a signed 32-bit `time_t`.
pub const T32_MAX: i64 = 2_147_483_647;
/// Default virtual time of the `clock` probe: 2038-01-19T03:14:30Z.
pub const DEFAULT_CLOCK_AT: i64 = 2_147_483_670;
/// Control time of the clock-shift probes: 2038-01-19T02:13:20Z.
pub const CONTROL_AT: i64 = 2_147_480_000;
/// Port of the fake NTP server inside the sandbox (unprivileged, so the sandbox needs no
/// capability).
pub const NTP_PORT: u16 = 12_300;

/// Seconds since the epoch of a UTC calendar date (proleptic Gregorian).
pub fn unix_from_civil(y: i64, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> i64 {
    // Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss)
}

/// Parses `--at`: seconds since the epoch (`2147483670`, `@2147483670`) or an RFC 3339
/// UTC time without fraction (`2038-01-19T03:14:30Z`).
pub fn parse_time(s: &str) -> Option<i64> {
    let t = s.strip_prefix('@').unwrap_or(s);
    if let Ok(v) = t.parse::<i64>() {
        return Some(v);
    }
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || !matches!(b[19], b'Z' | b'z')
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<u32>().ok();
    let (y, mo, d, h, mi, se) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(unix_from_civil(i64::from(y), mo, d, h, mi, se))
}

/// A probe to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Probe {
    Epoch,
    Clock {
        at: i64,
    },
    Filetime,
    Ntp,
    /// A program given as a path inside the root.
    Bin {
        path: PathBuf,
    },
}

impl Probe {
    /// Parses `epoch`, `clock`, `filetime`, `ntp` or `bin:PATH`.
    pub fn parse(s: &str, clock_at: i64) -> Option<Self> {
        Some(match s {
            "epoch" => Probe::Epoch,
            "clock" => Probe::Clock { at: clock_at },
            "filetime" => Probe::Filetime,
            "ntp" => Probe::Ntp,
            _ => Probe::Bin {
                path: PathBuf::from(s.strip_prefix("bin:")?),
            },
        })
    }

    pub fn name(&self) -> &'static str {
        match self {
            Probe::Epoch => "epoch",
            Probe::Clock { .. } => "clock",
            Probe::Filetime => "filetime",
            Probe::Ntp => "ntp",
            Probe::Bin { .. } => "bin",
        }
    }

    pub fn rule(&self) -> &'static str {
        match self {
            Probe::Epoch => "RO-DYN-001",
            Probe::Clock { .. } => "RO-DYN-002",
            Probe::Filetime => "RO-DYN-003",
            Probe::Ntp => "RO-DYN-004",
            Probe::Bin { .. } => "RO-DYN-005",
        }
    }
}

/// Why `confirm` cannot run at all (the CLI exits with status 3).
#[derive(Debug)]
pub enum EmuError {
    /// The clock shim was not built (no C compiler when Rollover was built).
    ShimMissing,
    /// The execution sandbox cannot be created or does not enforce its settings.
    Sandbox(SandboxError),
    /// The root file system cannot be copied.
    Root(String),
    Io(io::Error),
}

impl fmt::Display for EmuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EmuError::ShimMissing => write!(
                f,
                "the clock shim was not built (no C compiler when Rollover was built)"
            ),
            EmuError::Sandbox(e) => write!(f, "{e}"),
            EmuError::Root(s) => write!(f, "root file system: {s}"),
            EmuError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for EmuError {}

impl From<io::Error> for EmuError {
    fn from(e: io::Error) -> Self {
        EmuError::Io(e)
    }
}

impl From<SandboxError> for EmuError {
    fn from(e: SandboxError) -> Self {
        EmuError::Sandbox(e)
    }
}

/// Settings of a confirmation run.
#[derive(Clone, Debug)]
pub struct Options {
    /// Directory searched first for `qemu-<arch>` (then `PATH`).
    pub qemu_dir: Option<PathBuf>,
    /// Wall-clock limit per guest run (THREAT-MODEL T11; default 20 s).
    pub timeout: Duration,
    /// The `rollover` executable, run inside the sandbox as the fake NTP server
    /// (`rollover __ntp-serve`); `None` makes the `ntp` probe inconclusive.
    pub helper: Option<PathBuf>,
    pub copy: CopyLimits,
    /// Sandbox limits per guest run; `wall_time` is replaced by `timeout`, the output
    /// limits are raised by the size of the copied root.
    pub limits: Limits,
}

/// Default limits of the execution sandbox (THREAT-MODEL "Sandbox for confirm").
pub fn default_limits() -> Limits {
    Limits {
        wall_time: Duration::from_secs(20),
        output_bytes: 256 << 20,
        output_entries: 10_000,
        file_size: 64 << 20,
        cpu_seconds: 30,
        // QEMU reserves 4 GiB of address space for a 32-bit guest; with RLIMIT_AS of 2 or
        // 4 GiB QEMU 8.2.2 does not start (docs/SPIKE-QEMU-TIME.md).
        address_space: 8 << 30,
        open_files: 256,
        processes: 64,
        tmp_size: 64 << 20,
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            qemu_dir: None,
            timeout: Duration::from_secs(20),
            helper: None,
            copy: CopyLimits::default(),
            limits: default_limits(),
        }
    }
}

/// A prepared confirmation: the sandbox is known to work, the root is copied.
pub struct Confirmer {
    sandbox: Sandbox,
    opts: Options,
    /// Work directory (removed on drop): `root/` (the copy) and `logs/`, bound writable
    /// at `/work`.
    work: PathBuf,
    /// Read-only directory bound at `/rollover`: the shim, QEMU executables, the helper.
    aux: PathBuf,
    root: PathBuf,
    limits: Limits,
    runs: u32,
    qemu_version: Option<String>,
}

impl Drop for Confirmer {
    fn drop(&mut self) {
        remove_tree(&self.work);
        remove_tree(&self.aux);
    }
}

/// Removes a tree, making directories writable first where needed.
fn remove_tree(p: &Path) {
    if std::fs::remove_dir_all(p).is_ok() {
        return;
    }
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(m) = std::fs::symlink_metadata(&d) {
            if m.is_dir() {
                let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
                if let Ok(rd) = std::fs::read_dir(&d) {
                    stack.extend(rd.flatten().map(|e| e.path()));
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(p);
}

fn temp_dir(tag: &str) -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    for n in 0..1000u32 {
        let d = base.join(format!("rollover-{tag}-{}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("cannot create a temporary directory"))
}

/// Text from the guest: at most `max` bytes, control characters other than newline and
/// tab replaced.
fn clean(bytes: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(&bytes[..bytes.len().min(max)]);
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

/// Reads a file from the work directory, which the guest can write: a symbolic link
/// planted by the guest (`/work/logs/out-1 -> /etc/shadow`) must not make Rollover read a
/// host file into the report. Refuses anything but a regular file in a real directory.
/// The guest's processes are gone when this runs (the sandbox's PID namespace ends with
/// the run), so nothing changes between the check and the read.
fn read_capped(p: &Path, max: usize) -> Vec<u8> {
    use std::io::Read;
    let mut v = Vec::new();
    let file_ok = std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    let dir_ok = p
        .parent()
        .is_some_and(|d| std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir()));
    if !file_ok || !dir_ok {
        return v;
    }
    if let Ok(f) = std::fs::File::open(p) {
        let _ = f.take(max as u64).read_to_end(&mut v);
    }
    v
}

fn find_in(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|d| d.join(name))
        .find(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file()))
}

/// What a guest run produced.
struct RunOut {
    run: ProbeRun,
    shim: Vec<logs::ShimEvent>,
}

impl RunOut {
    fn ok(&self) -> bool {
        self.run.limit.is_none() && self.run.exit == Some(0)
    }
    fn out(&self) -> &str {
        self.run.stdout.trim()
    }
    fn observed(&self) -> String {
        if let Some(l) = &self.run.limit {
            return l.clone();
        }
        let out = self.out();
        if !out.is_empty() && self.run.exit == Some(0) {
            return out.to_owned();
        }
        let err = self.run.stderr.lines().next().unwrap_or("").trim();
        match self.run.exit {
            Some(c) => format!(
                "exit {c}{}",
                if err.is_empty() {
                    String::new()
                } else {
                    format!(": {err}")
                }
            ),
            None => "killed".into(),
        }
    }
}

impl Confirmer {
    /// Checks the shim and the sandbox (a test run with the seccomp filter and the user
    /// change must succeed) and copies `root` into a fresh work directory.
    pub fn new(sandbox: Sandbox, root: &Path, opts: Options) -> Result<Self, EmuError> {
        if SHIM.is_empty() {
            return Err(EmuError::ShimMissing);
        }
        let work = temp_dir("confirm")?;
        let aux = match temp_dir("confirm-aux") {
            Ok(a) => a,
            Err(e) => {
                remove_tree(&work);
                return Err(e.into());
            }
        };
        let mut c = Confirmer {
            sandbox,
            opts,
            work: work.clone(),
            aux,
            root: work.join("root"),
            limits: default_limits(),
            runs: 0,
            qemu_version: None,
        };
        c.prepare(root)?;
        Ok(c)
    }

    fn prepare(&mut self, root: &Path) -> Result<(), EmuError> {
        std::fs::set_permissions(&self.work, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&self.aux, std::fs::Permissions::from_mode(0o755))?;
        let shim = self.aux.join("rollover-timeshim.so");
        std::fs::write(&shim, SHIM)?;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755))?;
        if let Some(h) = &self.opts.helper {
            let dst = self.aux.join("rollover-helper");
            std::fs::copy(h, &dst)?;
            std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755))?;
        }
        let st = rootfs::copy_tree(root, &self.root, self.opts.copy)
            .map_err(|e| EmuError::Root(e.to_string()))?;
        std::fs::create_dir(self.work.join("logs"))?;
        if rollover_sandbox::running_as_root() {
            rootfs::chown_tree(&self.work, SANDBOX_ID, SANDBOX_ID)?;
        }
        let base = &self.opts.limits;
        self.limits = Limits {
            wall_time: self.opts.timeout,
            output_bytes: base.output_bytes.saturating_add(st.bytes),
            output_entries: base.output_entries.saturating_add(st.entries),
            ..base.clone()
        };
        // The sandbox must enforce the execution settings; refuse otherwise.
        let mut job = self.job("true".into(), Vec::new(), Vec::new(), "check");
        job.stderr = None;
        let r = self.sandbox.run(&job, &self.limits)?;
        if !r.success() {
            let log = String::from_utf8_lossy(&read_capped(&job.log, 4096)).into_owned();
            return Err(EmuError::Sandbox(SandboxError::Unavailable(format!(
                "execution sandbox test run failed: {}",
                log.trim()
            ))));
        }
        // Guest code must never set the host clock (THREAT-MODEL T15): a process in the
        // sandbox tries to set it to the current time (harmless if it worked); refuse
        // unless that is denied.
        self.check_clock_is_protected()
    }

    fn check_clock_is_protected(&self) -> Result<(), EmuError> {
        let Some(date) = rollover_sandbox::find_executable(std::ffi::OsStr::new("date")) else {
            return Err(EmuError::Sandbox(SandboxError::Missing(
                "date (coreutils) not found; it is needed to check that the sandbox protects the host clock".into(),
            )));
        };
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut job = self.job(
            date.into_os_string(),
            vec!["-u".into(), "-s".into(), format!("@{before}").into()],
            Vec::new(),
            "clock-check",
        );
        job.stderr = None;
        let r = self.sandbox.run(&job, &self.limits)?;
        if r.success() {
            return Err(EmuError::Sandbox(SandboxError::Unavailable(
                "a process in the execution sandbox could set the host clock".into(),
            )));
        }
        Ok(())
    }

    /// Host directory of the copied root (for tests and `--keep`).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// QEMU version line of the first QEMU used.
    pub fn qemu_version(&self) -> Option<&str> {
        self.qemu_version.as_deref()
    }

    fn job(
        &self,
        program: OsString,
        args: Vec<OsString>,
        env: Vec<(String, String)>,
        tag: &str,
    ) -> Job {
        let logs = self.work.join("logs");
        let mut job = Job::new(
            program,
            Bind {
                host: self.work.clone(),
                inside: "/work".into(),
            },
            logs.join(format!("out-{tag}")),
        );
        job.args = args;
        job.read_only = vec![Bind {
            host: self.aux.clone(),
            inside: "/rollover".into(),
        }];
        job.env = env;
        job.env.push(("LANG".into(), "C".into()));
        job.stderr = Some(logs.join(format!("err-{tag}")));
        job.seccomp = true;
        job.drop_root = true;
        job
    }

    /// Finds `qemu-<arch>` for a guest program and places it in the read-only directory.
    fn qemu_for(&mut self, target: &elf::Target, need_shim: bool) -> Result<String, String> {
        let name = target.qemu().ok_or_else(|| {
            format!(
                "no QEMU user-mode emulator for ELF machine {}",
                target.machine
            )
        })?;
        let staged = self.aux.join(name);
        if !staged.exists() {
            let mut dirs: Vec<PathBuf> = self.opts.qemu_dir.iter().cloned().collect();
            if let Some(p) = std::env::var_os("PATH") {
                dirs.extend(std::env::split_paths(&p));
            }
            let host = find_in(&dirs, name).ok_or_else(|| format!("{name} not found"))?;
            std::fs::copy(&host, &staged).map_err(|e| format!("{}: {e}", host.display()))?;
            if self.qemu_version.is_none() {
                if let Ok(o) = std::process::Command::new(&host).arg("--version").output() {
                    self.qemu_version = String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .next()
                        .map(str::to_owned);
                }
            }
        }
        if need_shim {
            let head = elf::head(&staged, 1 << 20).map_err(|e| e.to_string())?;
            if !elf::has_interp(&head) {
                return Err(format!(
                    "{name} is statically linked; the clock shim needs a dynamically linked QEMU (package qemu-user, not qemu-user-static)"
                ));
            }
        }
        Ok(name.to_owned())
    }

    /// Runs one guest program. `at`: virtual time; `ntp`: run under the fake NTP server
    /// serving that Unix time.
    fn run_guest(
        &mut self,
        tool: &Tool,
        args: &[&str],
        at: Option<i64>,
        ntp: Option<i64>,
        role: &str,
    ) -> Result<(RunOut, String), String> {
        self.run_guest_in(tool, args, at, ntp, role, None)
    }

    fn run_guest_in(
        &mut self,
        tool: &Tool,
        args: &[&str],
        at: Option<i64>,
        ntp: Option<i64>,
        role: &str,
        cwd: Option<&str>,
    ) -> Result<(RunOut, String), String> {
        let host_prog = rootfs::host_path(&self.root, &tool.program);
        let head =
            elf::head(&host_prog, 4096).map_err(|e| format!("{}: {e}", tool.program.display()))?;
        let target = elf::target(&head)
            .ok_or_else(|| format!("{} is not an ELF file", tool.program.display()))?;
        let qemu = self.qemu_for(&target, at.is_some() || ntp.is_some())?;
        self.runs += 1;
        let n = self.runs;
        let mut guest_prog = OsString::from("/work/root");
        guest_prog.push(tool.program.as_os_str());
        let mut qargs: Vec<OsString> = [
            "-L",
            "/work/root",
            "-U",
            "LD_PRELOAD",
            "-U",
            "ROLLOVER_TIME_AT",
            "-U",
            "ROLLOVER_SHIM_LOG",
            "-U",
            "ROLLOVER_SHIM_STATE",
            "-d",
            "strace",
            "-D",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        qargs.push(format!("/work/logs/strace-{n}.log").into());
        qargs.push("-0".into());
        qargs.push(tool.argv0.clone().into());
        qargs.push(guest_prog);
        qargs.extend(args.iter().map(OsString::from));
        let mut env = vec![
            (
                "LD_PRELOAD".to_owned(),
                "/rollover/rollover-timeshim.so".to_owned(),
            ),
            (
                "ROLLOVER_SHIM_LOG".to_owned(),
                format!("/work/logs/shim-{n}.log"),
            ),
            (
                "ROLLOVER_SHIM_STATE".to_owned(),
                format!("/work/logs/clock-{n}.state"),
            ),
        ];
        if let Some(t) = at {
            env.push(("ROLLOVER_TIME_AT".into(), t.to_string()));
        }
        let qemu_inside = OsString::from(format!("/rollover/{qemu}"));
        let job = match ntp {
            None => self.job(qemu_inside, qargs, env, &n.to_string()),
            Some(serve_at) => {
                let mut a: Vec<OsString> = vec![
                    "__ntp-serve".into(),
                    "--port".into(),
                    NTP_PORT.to_string().into(),
                    "--at".into(),
                    serve_at.to_string().into(),
                    "--limit".into(),
                    self.limits
                        .wall_time
                        .as_secs()
                        .saturating_sub(1)
                        .max(1)
                        .to_string()
                        .into(),
                    "--".into(),
                    qemu_inside,
                ];
                a.extend(qargs);
                self.job("/rollover/rollover-helper".into(), a, env, &n.to_string())
            }
        };
        let mut job = job;
        job.chdir = cwd.map(PathBuf::from);
        let rep = self
            .sandbox
            .run(&job, &self.limits)
            .map_err(|e| e.to_string())?;
        let logs = self.work.join("logs");
        let stdout = read_capped(&job.log, 64 << 10);
        let stderr = read_capped(job.stderr.as_ref().unwrap_or(&job.log), 64 << 10);
        let strace = read_capped(&logs.join(format!("strace-{n}.log")), 8 << 20);
        let shimlog = read_capped(&logs.join(format!("shim-{n}.log")), 1 << 20);
        let shim = logs::shim_events(&String::from_utf8_lossy(&shimlog));
        let run = ProbeRun {
            role: role.to_owned(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            at,
            exit: rep.status.and_then(|s| s.code()),
            limit: rep.limit.as_ref().map(ToString::to_string),
            stdout: clean(&stdout, 4096),
            stderr: clean(&stderr, 4096),
            clock_events: shim
                .iter()
                .filter(|e| e.kind != "start")
                .take(64)
                .map(|e| clean(e.text.as_bytes(), 256))
                .collect(),
            syscalls: logs::strace_counts(&String::from_utf8_lossy(&strace), target.is_32bit()),
        };
        Ok((RunOut { run, shim }, qemu))
    }

    /// Runs any program of the root (a guest path) with arguments in the execution
    /// sandbox, at host time; used by the escape tests.
    pub fn run_program(&mut self, program: &Path, args: &[&str]) -> Result<ProbeRun, String> {
        let tool = Tool {
            program: program.to_path_buf(),
            argv0: program
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        };
        self.run_guest(&tool, args, None, None, "run")
            .map(|(o, _)| o.run)
    }

    /// Runs one probe. Errors of the method (missing tool, QEMU) give `inconclusive`.
    pub fn probe(&mut self, probe: &Probe) -> ProbeResult {
        let mut res = ProbeResult {
            probe: probe.name().into(),
            rule: probe.rule().into(),
            program: PathText::from_bytes(b""),
            argv0: String::new(),
            qemu: String::new(),
            outcome: ProbeOutcome::Inconclusive,
            expected: String::new(),
            observed: String::new(),
            detail: String::new(),
            runs: Vec::new(),
        };
        if let Err(e) = self.probe_inner(probe, &mut res) {
            res.outcome = ProbeOutcome::Inconclusive;
            res.detail = e;
        }
        res
    }

    fn tool(&self, name: &str, res: &mut ProbeResult) -> Result<Tool, String> {
        let t = rootfs::find_tool(&self.root, name)
            .ok_or_else(|| format!("no `{name}` in {}", rootfs::TOOL_DIRS.join(", ")))?;
        if res.argv0.is_empty() {
            res.program = PathText::from_bytes(t.program.as_os_str().as_encoded_bytes());
            res.argv0 = t.argv0.clone();
        }
        Ok(t)
    }

    fn probe_inner(&mut self, probe: &Probe, res: &mut ProbeResult) -> Result<(), String> {
        let slack = self.limits.wall_time.as_secs() as i64 + 5;
        match probe {
            Probe::Epoch => {
                let date = self.tool("date", res)?;
                res.expected = "2038".into();
                let (c, q) = self.run_guest(
                    &date,
                    &["-u", "-d", "@2147483647", "+%Y"],
                    None,
                    None,
                    "control",
                )?;
                res.qemu = q;
                res.runs.push(c.run.clone());
                if c.out() != "2038" {
                    res.observed = c.observed();
                    res.detail = "control run (date -u -d @2147483647 +%Y) did not print 2038: this date does not accept -d @SECONDS".into();
                    return Ok(());
                }
                let (t, _) = self.run_guest(
                    &date,
                    &["-u", "-d", "@2147483648", "+%Y"],
                    None,
                    None,
                    "test",
                )?;
                res.runs.push(t.run.clone());
                res.observed = t.observed();
                (res.outcome, res.detail) = if t.run.limit.is_some() {
                    (ProbeOutcome::Inconclusive, "test run hit a limit".into())
                } else if t.ok() && t.out() == "2038" {
                    (
                        ProbeOutcome::Pass,
                        "2147483648 (2038-01-19T03:14:08Z) is formatted correctly".into(),
                    )
                } else {
                    (ProbeOutcome::Fail, "the first second after 2038-01-19T03:14:07Z cannot be represented or formatted".into())
                };
            }
            Probe::Clock { at } => {
                let date = self.tool("date", res)?;
                let at = *at;
                res.expected = format!("{at}..{}", at + slack);
                let (c, q) =
                    self.run_guest(&date, &["-u", "+%s"], Some(CONTROL_AT), None, "control")?;
                res.qemu = q;
                res.runs.push(c.run.clone());
                let in_range = |o: &RunOut, t: i64| {
                    o.ok()
                        && o.out()
                            .parse::<i64>()
                            .is_ok_and(|v| (t..=t + slack).contains(&v))
                };
                if !in_range(&c, CONTROL_AT) {
                    res.observed = c.observed();
                    res.detail = format!(
                        "control run at {CONTROL_AT} did not print the virtual time{}",
                        if c.shim.iter().any(|e| e.kind == "read") {
                            ""
                        } else {
                            " (the shim saw no clock read)"
                        }
                    );
                    return Ok(());
                }
                let (t, _) = self.run_guest(&date, &["-u", "+%s"], Some(at), None, "test")?;
                res.runs.push(t.run.clone());
                res.observed = t.observed();
                (res.outcome, res.detail) = if t.run.limit.is_some() {
                    (ProbeOutcome::Inconclusive, "test run hit a limit".into())
                } else if in_range(&t, at) {
                    (
                        ProbeOutcome::Pass,
                        "the program reads the shifted wall clock correctly".into(),
                    )
                } else {
                    (
                        ProbeOutcome::Fail,
                        "the program reads a wrong wall-clock time after the shift".into(),
                    )
                };
            }
            Probe::Filetime => {
                let touch = self.tool("touch", res)?;
                let (reader, rargs): (Tool, Vec<&str>) = match rootfs::find_tool(&self.root, "stat")
                {
                    Some(t) => (t, vec!["-c", "%Y"]),
                    None => (self.tool("date", res)?, vec!["-r"]),
                };
                // QEMU maps a guest path into the root only when it exists there.
                let tmp = self.root.join("tmp");
                if !tmp.is_dir() {
                    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
                }
                let file = tmp.join("rollover-filetime");
                std::fs::write(&file, b"").map_err(|e| e.to_string())?;
                if rollover_sandbox::running_as_root() {
                    for p in [&tmp, &file] {
                        std::os::unix::fs::lchown(p, Some(SANDBOX_ID), Some(SANDBOX_ID))
                            .map_err(|e| e.to_string())?;
                    }
                }
                // A relative name in the root's /tmp as working directory: QEMU 8.2.2 maps
                // absolute guest paths into the root (-L) for utimensat but not for statx.
                let guest_file = "rollover-filetime";
                let mut read_args = rargs.clone();
                read_args.push(guest_file);
                if reader.argv0 == "date" {
                    read_args.push("+%s");
                }
                res.expected = "2147483700".into();
                let mut step =
                    |me: &mut Self, n: i64, role: &str| -> Result<(RunOut, RunOut), String> {
                        let stamp = format!("@{n}");
                        let cwd = Some("/work/root/tmp");
                        let (a, q) = me.run_guest_in(
                            &touch,
                            &["-d", &stamp, guest_file],
                            None,
                            None,
                            role,
                            cwd,
                        )?;
                        me_qemu(res, q);
                        res.runs.push(a.run.clone());
                        let (b, _) = me.run_guest_in(&reader, &read_args, None, None, role, cwd)?;
                        res.runs.push(b.run.clone());
                        Ok((a, b))
                    };
                let (ca, cb) = step(self, CONTROL_AT, "control")?;
                if !(ca.ok() && cb.ok() && cb.out() == CONTROL_AT.to_string()) {
                    res.observed = if ca.ok() {
                        cb.observed()
                    } else {
                        ca.observed()
                    };
                    res.detail =
                        format!("control run (touch -d @{CONTROL_AT}, read back) did not work");
                    return Ok(());
                }
                let (ta, tb) = step(self, 2_147_483_700, "test")?;
                res.observed = if ta.ok() {
                    tb.observed()
                } else {
                    ta.observed()
                };
                (res.outcome, res.detail) = if ta.run.limit.is_some() || tb.run.limit.is_some() {
                    (ProbeOutcome::Inconclusive, "test run hit a limit".into())
                } else if ta.ok() && tb.ok() && tb.out() == "2147483700" {
                    (
                        ProbeOutcome::Pass,
                        "a file time after 2038 is stored and read back".into(),
                    )
                } else {
                    (
                        ProbeOutcome::Fail,
                        "a file time after 2038 is not stored or not read back".into(),
                    )
                };
                // Tell a stored-but-misprinted time from a lost one with a second reader.
                if res.outcome == ProbeOutcome::Fail && ta.ok() && reader.argv0 == "stat" {
                    if let Some(date) = rootfs::find_tool(&self.root, "date") {
                        let (d, _) = self.run_guest_in(
                            &date,
                            &["-r", guest_file, "+%s"],
                            None,
                            None,
                            "cross-check",
                            Some("/work/root/tmp"),
                        )?;
                        res.runs.push(d.run.clone());
                        if d.ok() && d.out() == "2147483700" {
                            res.detail = format!(
                                "the file time is stored (date -r reads 2147483700) but stat -c %Y prints {}",
                                tb.observed()
                            );
                        }
                    }
                }
            }
            Probe::Ntp => {
                let ntpd = self.tool("ntpd", res)?;
                if self.opts.helper.is_none() {
                    return Err("no helper executable for the fake NTP server".into());
                }
                let peer = format!("127.0.0.1:{NTP_PORT}");
                let args = ["-n", "-q", "-p", peer.as_str()];
                let serve1 = ntp::ERA1_START + 86_400; // 2036-02-08T06:28:16Z
                let serve0 = unix_from_civil(2030, 1, 1, 0, 0, 0);
                res.expected = format!("clock set to {serve1}..{}", serve1 + slack);
                let set_near = |o: &RunOut, t: i64| {
                    o.shim.iter().any(|e| {
                        e.kind == "set" && e.sec.is_some_and(|s| (t - 5..=t + slack).contains(&s))
                    })
                };
                let sets = |o: &RunOut| -> Vec<i64> {
                    o.shim
                        .iter()
                        .filter(|e| e.kind == "set")
                        .filter_map(|e| e.sec)
                        .collect()
                };
                let (c, q) =
                    self.run_guest(&ntpd, &args, Some(serve0 - 3600), Some(serve0), "control")?;
                res.qemu = q;
                res.runs.push(c.run.clone());
                if !set_near(&c, serve0) {
                    res.observed = format!("control: clock sets {:?}; {}", sets(&c), c.observed());
                    res.detail = format!(
                        "control run (server at {serve0}, NTP era 0) did not set the clock to the server's time"
                    );
                    return Ok(());
                }
                let (t, _) =
                    self.run_guest(&ntpd, &args, Some(serve1 - 3600), Some(serve1), "test")?;
                res.runs.push(t.run.clone());
                let s = sets(&t);
                res.observed = if s.is_empty() {
                    format!("no clock set; {}", t.observed())
                } else {
                    format!("clock set to {s:?}")
                };
                (res.outcome, res.detail) = if set_near(&t, serve1) {
                    (ProbeOutcome::Pass, "the client handles NTP era 1".into())
                } else if !s.is_empty() {
                    (
                        ProbeOutcome::Fail,
                        "the client set a time outside NTP era 1".into(),
                    )
                } else {
                    (
                        ProbeOutcome::Inconclusive,
                        "the client did not set the clock in era 1".into(),
                    )
                };
            }
            Probe::Bin { path } => {
                let guest = if path.is_absolute() {
                    path.clone()
                } else {
                    Path::new("/").join(path)
                };
                let real = rootfs::resolve(&self.root, &guest)
                    .filter(|r| {
                        std::fs::symlink_metadata(rootfs::host_path(&self.root, r))
                            .is_ok_and(|m| m.is_file())
                    })
                    .ok_or_else(|| format!("{} is not a file in the root", guest.display()))?;
                let tool = Tool {
                    program: real,
                    argv0: guest
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                };
                res.program = PathText::from_bytes(guest.as_os_str().as_encoded_bytes());
                res.argv0 = tool.argv0.clone();
                let a37 = unix_from_civil(2037, 6, 1, 0, 0, 0);
                let a39 = unix_from_civil(2039, 6, 1, 0, 0, 0);
                res.expected = "same exit status and output at 2037-06-01 and 2039-06-01".into();
                let (x, q) = self.run_guest(&tool, &["--version"], Some(a37), None, "2037")?;
                res.qemu = q;
                res.runs.push(x.run.clone());
                let (y, _) = self.run_guest(&tool, &["--version"], Some(a39), None, "2039")?;
                res.runs.push(y.run.clone());
                let same = x.run.exit == y.run.exit
                    && x.run.stdout == y.run.stdout
                    && x.run.stderr == y.run.stderr;
                res.observed = if same {
                    "identical".into()
                } else {
                    format!("2037: {}; 2039: {}", x.observed(), y.observed())
                };
                (res.outcome, res.detail) = if x.run.limit.is_some() || y.run.limit.is_some() {
                    (ProbeOutcome::Inconclusive, "a run hit a limit".into())
                } else if same {
                    (
                        ProbeOutcome::Pass,
                        "no difference (one code path; low specificity)".into(),
                    )
                } else {
                    (ProbeOutcome::Fail, "exit status or output differs (low specificity: output may legitimately contain the date)".into())
                };
            }
        }
        Ok(())
    }
}

fn me_qemu(res: &mut ProbeResult, q: String) {
    if res.qemu.is_empty() {
        res.qemu = q;
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn guest_symlinks_in_the_work_directory_are_not_followed() {
        let d = std::env::temp_dir().join(format!("rollover-readcap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("logs")).unwrap();
        let secret = d.join("secret");
        std::fs::write(&secret, b"host secret").unwrap();
        std::fs::write(d.join("logs/out-1"), b"guest output").unwrap();
        std::os::unix::fs::symlink(&secret, d.join("logs/out-2")).unwrap();
        std::os::unix::fs::symlink(&d, d.join("linkdir")).unwrap();
        assert_eq!(
            super::read_capped(&d.join("logs/out-1"), 100),
            b"guest output"
        );
        assert!(super::read_capped(&d.join("logs/out-2"), 100).is_empty());
        assert!(super::read_capped(&d.join("linkdir/secret"), 100).is_empty());
        assert_eq!(super::read_capped(&d.join("logs/out-1"), 5), b"guest");
        let _ = std::fs::remove_dir_all(&d);
    }
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(unix_from_civil(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(unix_from_civil(2038, 1, 19, 3, 14, 7), T32_MAX);
        assert_eq!(unix_from_civil(2038, 1, 19, 3, 14, 30), DEFAULT_CLOCK_AT);
        assert_eq!(unix_from_civil(2036, 2, 7, 6, 28, 16), ntp::ERA1_START);
        assert_eq!(unix_from_civil(1900, 1, 1, 0, 0, 0), -ntp::NTP_UNIX_OFFSET);
    }

    #[test]
    fn times_and_probes_parse() {
        assert_eq!(parse_time("2038-01-19T03:14:30Z"), Some(DEFAULT_CLOCK_AT));
        assert_eq!(parse_time("@5"), Some(5));
        assert_eq!(parse_time("2038-13-19T03:14:30Z"), None);
        assert_eq!(parse_time("yesterday"), None);
        assert_eq!(Probe::parse("clock", 7), Some(Probe::Clock { at: 7 }));
        assert_eq!(
            Probe::parse("bin:/usr/sbin/x", 0),
            Some(Probe::Bin {
                path: "/usr/sbin/x".into()
            })
        );
        assert_eq!(Probe::parse("other", 0), None);
    }

    #[test]
    fn shim_is_embedded() {
        // build.rs compiles the shim when a C compiler is present (always in CI).
        if SHIM.is_empty() {
            eprintln!("shim not built");
            return;
        }
        assert!(elf::has_interp(SHIM) || elf::target(SHIM).is_some());
    }

    #[test]
    fn clean_replaces_control_characters() {
        assert_eq!(clean(b"a\x1b[31mb\n", 100), "a\u{fffd}[31mb\n");
        assert_eq!(clean(b"abcdef", 3), "abc");
    }
}
