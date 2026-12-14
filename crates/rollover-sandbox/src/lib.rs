//! Sandbox for the external tools Rollover runs on untrusted input (docs/THREAT-MODEL.md
//! T9, docs/ARCHITECTURE.md 13).
//!
//! A [`Sandbox`] wraps one command in [bubblewrap](https://github.com/containers/bubblewrap)
//! and [`prlimit`](https://man7.org/linux/man-pages/man1/prlimit.1.html):
//!
//! - new user, IPC, PID, network (loopback only), UTS and, where the kernel allows it,
//!   cgroup namespaces; uid and gid 65534 inside; every capability dropped; a new session
//!   (no terminal injection); bubblewrap always sets `PR_SET_NO_NEW_PRIVS`;
//! - a minimal read-only view of the host: `/usr` and the `/bin`, `/sbin`, `/lib*` entries
//!   (bound or recreated as the symlinks they are), `/etc/ld.so.cache` and
//!   `/etc/alternatives`, plus the read-only paths a job names; no home directories, no
//!   other part of `/etc`, a fresh `/proc` and minimal `/dev`;
//! - one writable host directory for the job's output and a private `/tmp` of limited
//!   size; everything else, including the sandbox's own root directory, is read-only;
//! - a cleared environment;
//! - resource limits per process (`RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_CPU`,
//!   `RLIMIT_AS`, `RLIMIT_NPROC`) and, from outside, a watchdog that measures the output
//!   directory and the wall-clock time and kills the sandbox when a limit is passed.
//!
//! [`Sandbox::new`] checks that such a sandbox can actually be created (it runs `true`
//! inside one) and fails otherwise; callers must then refuse to run the tool. There is no
//! unsandboxed fallback.
//!
//! The output limits are enforced by polling, so a fast writer can overshoot them by what
//! it writes between two measurements. The interval adapts ([`next_poll_interval`]): from
//! [`MIN_POLL_INTERVAL`] while a measurement is cheap or the output grows fast toward a
//! limit, up to [`POLL_INTERVAL`] for large, slowly growing trees. `RLIMIT_FSIZE` bounds
//! every single file. The kernel exempts the root user from `RLIMIT_NPROC`; since the sandbox user maps
//! to the user running Rollover, the process limit only applies when Rollover does not run
//! as root (the PID namespace and the wall-clock kill still contain a fork flood).
//!
//! Jobs that execute untrusted code (`rollover confirm`, docs/THREAT-MODEL.md T10) also
//! set [`Job::seccomp`] (the deny-list of [`seccomp`]) and [`Job::drop_root`]: when
//! Rollover runs as root, bubblewrap is then started through `setpriv` as uid and gid
//! 65534 outside as well, so that `RLIMIT_NPROC` applies and the sandbox user owns
//! nothing of root's.
#![forbid(unsafe_code)]

pub mod seccomp;

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Longest time between two measurements of the output directory and the elapsed time.
pub const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Shortest time between two measurements (see [`next_poll_interval`]).
pub const MIN_POLL_INTERVAL: Duration = Duration::from_millis(2);

/// User and group id inside the sandbox (`nobody`).
pub const SANDBOX_ID: u32 = 65534;

/// Search path inside the sandbox (before any job-specific directories).
pub const SANDBOX_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Resource limits of one sandboxed run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Wall-clock time of the whole run.
    pub wall_time: Duration,
    /// Total apparent size of the regular files in the output directory.
    pub output_bytes: u64,
    /// Number of entries (files, directories, links, ...) in the output directory.
    pub output_entries: u64,
    /// Largest file any process may write (`RLIMIT_FSIZE`).
    pub file_size: u64,
    /// CPU seconds per process (`RLIMIT_CPU`).
    pub cpu_seconds: u64,
    /// Address space per process (`RLIMIT_AS`).
    pub address_space: u64,
    /// Open files per process (`RLIMIT_NOFILE`).
    pub open_files: u64,
    /// Processes of the sandbox user (`RLIMIT_NPROC`).
    pub processes: u64,
    /// Size of the private `/tmp`.
    pub tmp_size: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            wall_time: Duration::from_secs(600),
            output_bytes: 4 << 30,
            output_entries: 200_000,
            file_size: 1 << 30,
            cpu_seconds: 600,
            address_space: 4 << 30,
            open_files: 1024,
            processes: 256,
            tmp_size: 512 << 20,
        }
    }
}

/// A read-only bind of a host path at the same path inside the sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub host: PathBuf,
    pub inside: PathBuf,
}

/// One command to run in the sandbox.
#[derive(Clone, Debug)]
pub struct Job {
    /// Program path inside the sandbox (or a name looked up in the sandbox's `PATH`).
    pub program: OsString,
    pub args: Vec<OsString>,
    /// Extra read-only binds (input files, the tool's installation).
    pub read_only: Vec<Bind>,
    /// The writable output directory; it must exist and is watched for the output limits.
    pub output: Bind,
    /// Directories prepended to the sandbox's `PATH`.
    pub path_prepend: Vec<PathBuf>,
    /// Extra environment variables (the environment is otherwise cleared).
    pub env: Vec<(String, String)>,
    /// Host file that receives the command's standard output (and standard error unless
    /// [`Job::stderr`] is set).
    pub log: PathBuf,
    /// Host file for standard error, separate from [`Job::log`].
    pub stderr: Option<PathBuf>,
    /// Install the system-call deny-list ([`seccomp`]); the run fails when the host
    /// architecture has none.
    pub seccomp: bool,
    /// When Rollover runs as root, start bubblewrap as uid/gid 65534 (via `setpriv`).
    /// The output directory must then be writable by that user.
    pub drop_root: bool,
    /// Working directory inside the sandbox (default `/tmp`).
    pub chdir: Option<PathBuf>,
}

impl Job {
    /// A job with default options: no separate standard error, no seccomp filter, no
    /// change of the outside user.
    pub fn new(program: impl Into<OsString>, output: Bind, log: PathBuf) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            read_only: Vec::new(),
            output,
            path_prepend: Vec::new(),
            env: Vec::new(),
            log,
            stderr: None,
            seccomp: false,
            drop_root: false,
            chdir: None,
        }
    }
}

/// True when this process runs with effective uid 0.
pub fn running_as_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Which limit stopped a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitHit {
    WallTime(Duration),
    OutputBytes(u64),
    OutputEntries(u64),
}

impl fmt::Display for LimitHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LimitHit::WallTime(d) => write!(f, "wall-clock limit of {} s reached", d.as_secs()),
            LimitHit::OutputBytes(n) => write!(f, "output size limit of {n} bytes reached"),
            LimitHit::OutputEntries(n) => write!(f, "output entry limit of {n} reached"),
        }
    }
}

/// Result of a sandboxed run.
#[derive(Clone, Debug)]
pub struct RunReport {
    /// Exit status of bubblewrap (which passes on the command's status); `None` when the
    /// watchdog killed the sandbox.
    pub status: Option<ExitStatus>,
    pub limit: Option<LimitHit>,
    pub elapsed: Duration,
    /// Output directory size and entry count at the end (as far as readable).
    pub output_bytes: u64,
    pub output_entries: u64,
}

impl RunReport {
    /// True when the command exited with status 0 and no limit was hit.
    pub fn success(&self) -> bool {
        self.limit.is_none() && self.status.is_some_and(|s| s.success())
    }
}

/// Why the sandbox cannot be used.
#[derive(Debug)]
pub enum SandboxError {
    /// A helper program is missing.
    Missing(String),
    /// The sandbox could not be created on this system (user namespaces disabled, old
    /// bubblewrap, ...); the detail carries bubblewrap's message.
    Unavailable(String),
    /// The job is malformed (output directory missing, ...).
    Job(String),
    Io(io::Error),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxError::Missing(s) => write!(f, "sandbox unavailable: {s}"),
            SandboxError::Unavailable(s) => write!(f, "sandbox unavailable: {s}"),
            SandboxError::Job(s) => write!(f, "sandbox job: {s}"),
            SandboxError::Io(e) => write!(f, "sandbox: {e}"),
        }
    }
}

impl std::error::Error for SandboxError {}

impl From<io::Error> for SandboxError {
    fn from(e: io::Error) -> Self {
        SandboxError::Io(e)
    }
}

/// Finds an executable: a path containing `/` is taken as is, a bare name is searched in
/// the host's `PATH`.
pub fn find_executable(name: &OsStr) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.components().count() > 1 || p.is_absolute() {
        return is_executable(p).then(|| p.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|c| is_executable(c))
}

fn is_executable(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Paths of the host system that every sandbox sees read-only.
fn system_binds() -> Vec<String> {
    let mut args = Vec::new();
    for name in ["usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32"] {
        let host = Path::new("/").join(name);
        let Ok(meta) = std::fs::symlink_metadata(&host) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(&host) {
                args.push("--symlink".into());
                args.push(target.to_string_lossy().into_owned());
                args.push(host.to_string_lossy().into_owned());
            }
        } else if meta.is_dir() {
            let h = host.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), h.clone(), h]);
        }
    }
    for f in ["/etc/ld.so.cache", "/etc/alternatives"] {
        args.extend(["--ro-bind-try".into(), f.into(), f.into()]);
    }
    args
}

/// A sandbox known to work on this system.
#[derive(Clone, Debug)]
pub struct Sandbox {
    bwrap: PathBuf,
    prlimit: PathBuf,
    /// `setpriv` (util-linux), used by [`Job::drop_root`] jobs when running as root.
    setpriv: Option<PathBuf>,
}

impl Sandbox {
    /// Locates bubblewrap and prlimit (names are searched in `PATH`) and checks that a
    /// sandbox can be created by running `true` in one. Errors mean the caller must not
    /// run the tool.
    pub fn new(bwrap: &OsStr, prlimit: &OsStr) -> Result<Self, SandboxError> {
        let b = find_executable(bwrap).ok_or_else(|| {
            SandboxError::Missing(format!(
                "bubblewrap ({}) not found; install it (package `bubblewrap`)",
                bwrap.to_string_lossy()
            ))
        })?;
        let p = find_executable(prlimit).ok_or_else(|| {
            SandboxError::Missing(format!(
                "prlimit ({}) not found; install util-linux",
                prlimit.to_string_lossy()
            ))
        })?;
        let sb = Self {
            bwrap: b,
            prlimit: p,
            setpriv: find_executable(OsStr::new("setpriv")),
        };
        sb.probe()?;
        Ok(sb)
    }

    fn probe(&self) -> Result<(), SandboxError> {
        let dir = probe_dir()?;
        let job = Job::new(
            "true",
            Bind {
                host: dir.clone(),
                inside: "/out".into(),
            },
            dir.join("log"),
        );
        let limits = Limits {
            wall_time: Duration::from_secs(30),
            ..Limits::default()
        };
        let result = self.run(&job, &limits);
        let log = std::fs::read_to_string(&job.log).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let r = result?;
        if r.success() {
            Ok(())
        } else {
            let detail = log.trim();
            Err(SandboxError::Unavailable(if detail.is_empty() {
                format!("bubblewrap test run failed ({:?})", r.status)
            } else {
                format!("bubblewrap test run failed: {detail}")
            }))
        }
    }

    /// The bubblewrap command line for a job (without spawning it).
    pub fn command(&self, job: &Job, limits: &Limits) -> Command {
        self.command_with(job, limits, None)
    }

    fn command_with(&self, job: &Job, limits: &Limits, seccomp_fd: Option<i32>) -> Command {
        let id = SANDBOX_ID.to_string();
        let mut c = match (&self.setpriv, job.drop_root && running_as_root()) {
            (Some(sp), true) => {
                let mut c = Command::new(sp);
                c.args(["--reuid", &id, "--regid", &id, "--clear-groups", "--"])
                    .arg(&self.bwrap);
                c
            }
            _ => Command::new(&self.bwrap),
        };
        if let Some(fd) = seccomp_fd {
            c.arg("--seccomp").arg(fd.to_string());
        }
        c.args([
            "--unshare-user",
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--uid",
            &id,
            "--gid",
            &id,
            "--hostname",
            "rollover-sandbox",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
        ]);
        c.args(system_binds());
        c.args(["--proc", "/proc", "--dev", "/dev"]);
        c.arg("--size")
            .arg(limits.tmp_size.to_string())
            .args(["--tmpfs", "/tmp"]);
        for b in &job.read_only {
            c.arg("--ro-bind").arg(&b.host).arg(&b.inside);
        }
        c.arg("--bind")
            .arg(&job.output.host)
            .arg(&job.output.inside);
        // The sandbox's own root is a throwaway tmpfs; make it read-only too, so only
        // `/tmp` and the output directory are writable.
        c.args(["--remount-ro", "/"]);
        let mut path = OsString::new();
        for d in &job.path_prepend {
            path.push(d);
            path.push(":");
        }
        path.push(SANDBOX_PATH);
        c.arg("--setenv").arg("PATH").arg(path);
        for (k, v) in [
            ("HOME", "/tmp"),
            ("TMPDIR", "/tmp"),
            ("LANG", "C.UTF-8"),
            ("TZ", "UTC"),
        ] {
            c.args(["--setenv", k, v]);
        }
        for (k, v) in &job.env {
            c.arg("--setenv").arg(k).arg(v);
        }
        c.arg("--chdir")
            .arg(job.chdir.as_deref().unwrap_or(Path::new("/tmp")))
            .arg("--");
        c.arg(&self.prlimit)
            .arg(format!("--fsize={}", limits.file_size))
            .arg(format!("--nofile={}", limits.open_files))
            .arg(format!("--cpu={}", limits.cpu_seconds))
            .arg(format!("--as={}", limits.address_space))
            .arg(format!("--nproc={}", limits.processes))
            .arg("--")
            .arg(&job.program)
            .args(&job.args);
        c
    }

    /// Starts a long-lived job with piped standard input and output and standard error
    /// discarded, for a worker that exchanges requests with Rollover (`--isolate`).
    /// [`Job::log`] and [`Job::stderr`] are ignored. There is no watchdog: the caller
    /// enforces time limits and kills the child (bubblewrap's `--die-with-parent` and the
    /// PID namespace take the worker with it). [`Limits::wall_time`] and the output limits
    /// are not applied.
    pub fn spawn_piped(&self, job: &Job, limits: &Limits) -> Result<Child, SandboxError> {
        if job.drop_root && running_as_root() && self.setpriv.is_none() {
            return Err(SandboxError::Missing(
                "setpriv not found; install util-linux".into(),
            ));
        }
        let filter = self.seccomp_file(job)?;
        let fd = filter.as_ref().map(|f| f.as_raw_fd());
        let mut cmd = self.command_with(job, limits, fd);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let spawned = cmd.spawn();
        drop(filter);
        Ok(spawned?)
    }

    /// The filter travels to bubblewrap as an inherited, read-only descriptor of an
    /// unlinked file.
    fn seccomp_file(&self, job: &Job) -> Result<Option<File>, SandboxError> {
        if !job.seccomp {
            return Ok(None);
        }
        let bytes = seccomp::filter().ok_or_else(|| {
            SandboxError::Unavailable(format!(
                "no system-call filter for this host architecture ({})",
                std::env::consts::ARCH
            ))
        })?;
        Ok(Some(inheritable_file(&bytes)?))
    }

    /// Runs a job under the watchdog. Errors are setup failures; a command that fails or
    /// hits a limit is reported in the [`RunReport`].
    pub fn run(&self, job: &Job, limits: &Limits) -> Result<RunReport, SandboxError> {
        if !job.output.host.is_dir() {
            return Err(SandboxError::Job(format!(
                "output directory {} does not exist",
                job.output.host.display()
            )));
        }
        if job.drop_root && running_as_root() && self.setpriv.is_none() {
            return Err(SandboxError::Missing(
                "setpriv not found; install util-linux".into(),
            ));
        }
        let filter = self.seccomp_file(job)?;
        let fd = filter.as_ref().map(|f| f.as_raw_fd());
        // prlimit must be reachable inside: it lives under the bound system directories.
        let log = File::create(&job.log)?;
        let mut cmd = self.command_with(job, limits, fd);
        let err = match &job.stderr {
            Some(p) => Stdio::from(File::create(p)?),
            None => Stdio::from(log.try_clone()?),
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(err);
        let start = Instant::now();
        let spawned = cmd.spawn();
        drop(filter);
        let mut child = spawned?;
        let mut limit = None;
        let mut last: Option<(Instant, Measure)> = None;
        let mut interval = MIN_POLL_INTERVAL;
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break Some(s);
            }
            let elapsed = start.elapsed();
            if elapsed >= limits.wall_time {
                limit = Some(LimitHit::WallTime(limits.wall_time));
            } else {
                let t0 = Instant::now();
                let m = measure(&job.output.host, limits.output_bytes, limits.output_entries);
                if m.bytes > limits.output_bytes {
                    limit = Some(LimitHit::OutputBytes(limits.output_bytes));
                } else if m.entries > limits.output_entries {
                    limit = Some(LimitHit::OutputEntries(limits.output_entries));
                }
                let growth = last.map(|(t, prev)| {
                    let d = Measure {
                        bytes: m.bytes.saturating_sub(prev.bytes),
                        entries: m.entries.saturating_sub(prev.entries),
                    };
                    (d, t0.duration_since(t))
                });
                interval = next_poll_interval(m, t0.elapsed(), growth, limits);
                last = Some((t0, m));
            }
            if limit.is_some() {
                kill(&mut child);
                break None;
            }
            std::thread::sleep(interval.min(limits.wall_time.saturating_sub(elapsed)));
        };
        let m = measure(&job.output.host, u64::MAX, u64::MAX);
        Ok(RunReport {
            status,
            limit,
            elapsed: start.elapsed(),
            output_bytes: m.bytes,
            output_entries: m.entries,
        })
    }
}

/// Time until the watchdog's next measurement of the output directory.
///
/// `now` is the last measurement and `cost` the time it took; `growth` is how much the
/// output grew since the measurement before it, and over which time. The watchdog polls
/// about ten times the measurement's cost apart (so it uses at most a tenth of a CPU and
/// polls often while the tree is small), and never longer than it takes the output, at
/// its last observed rate, to fill a quarter of the remaining headroom to either limit,
/// less the time the next measurement takes. The result lies between
/// [`MIN_POLL_INTERVAL`] and [`POLL_INTERVAL`].
pub fn next_poll_interval(
    now: Measure,
    cost: Duration,
    growth: Option<(Measure, Duration)>,
    limits: &Limits,
) -> Duration {
    let mut t = cost.saturating_mul(10);
    if let Some((d, over)) = growth {
        let secs = over.as_secs_f64();
        if secs > 0.0 {
            for (grew, cur, cap) in [
                (d.entries, now.entries, limits.output_entries),
                (d.bytes, now.bytes, limits.output_bytes),
            ] {
                if grew > 0 {
                    let rate = grew as f64 / secs;
                    let headroom = cap.saturating_sub(cur) as f64;
                    // The output keeps growing while the next measurement runs.
                    let until = headroom / 4.0 / rate - cost.as_secs_f64();
                    t = t.min(Duration::from_secs_f64(
                        until.clamp(0.0, POLL_INTERVAL.as_secs_f64()),
                    ));
                }
            }
        }
    }
    t.clamp(MIN_POLL_INTERVAL, POLL_INTERVAL)
}

/// Kills bubblewrap. Its child (PID 1 of the sandbox's PID namespace) has a parent-death
/// signal (`--die-with-parent`), and the kernel kills every process of a PID namespace
/// when its first process exits.
fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Writes `bytes` to an unlinked temporary file and returns it opened read-only at
/// offset 0, without close-on-exec, so that a spawned bubblewrap inherits it.
fn inheritable_file(bytes: &[u8]) -> io::Result<File> {
    use std::io::Write;
    let dir = probe_dir()?;
    let path = dir.join("seccomp.bpf");
    let result = (|| {
        let mut w = File::create(&path)?;
        w.write_all(bytes)?;
        drop(w);
        File::open(&path)
    })();
    let _ = std::fs::remove_dir_all(&dir);
    let f = result?;
    rustix::io::fcntl_setfd(&f, rustix::io::FdFlags::empty())?;
    Ok(f)
}

fn probe_dir() -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    for n in 0..1000u32 {
        let d = base.join(format!("rollover-sandbox-probe-{}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("cannot create a probe directory"))
}

/// Size and entry count of a directory tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Measure {
    /// Sum of the apparent sizes of regular files.
    pub bytes: u64,
    /// Entries below the directory (not counting the directory itself).
    pub entries: u64,
}

/// Measures a tree without following symlinks. Stops early once either value exceeds its
/// cap. Unreadable directories are skipped.
pub fn measure(dir: &Path, cap_bytes: u64, cap_entries: u64) -> Measure {
    let mut m = Measure::default();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            m.entries += 1;
            if let Ok(ft) = e.file_type() {
                if ft.is_dir() {
                    stack.push(e.path());
                } else if ft.is_file() {
                    if let Ok(md) = e.metadata() {
                        m.bytes = m.bytes.saturating_add(md.len());
                    }
                }
            }
            if m.bytes > cap_bytes || m.entries > cap_entries {
                return m;
            }
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_bwrap_is_refused() {
        let e = Sandbox::new(OsStr::new("/nonexistent/bwrap"), OsStr::new("prlimit")).unwrap_err();
        assert!(matches!(e, SandboxError::Missing(_)), "{e}");
        assert!(e.to_string().starts_with("sandbox unavailable"));
    }

    #[test]
    fn poll_interval_adapts_to_cost_and_growth() {
        let limits = Limits {
            output_entries: 5_000,
            output_bytes: 1 << 30,
            ..Limits::default()
        };
        let m = |entries, bytes| Measure { bytes, entries };
        let ms = Duration::from_millis;
        // Cheap measurement, no growth known yet: poll at the shortest interval.
        assert_eq!(
            next_poll_interval(m(0, 0), Duration::from_micros(20), None, &limits),
            MIN_POLL_INTERVAL
        );
        // Expensive measurement of a slowly growing tree: the longest interval.
        assert_eq!(
            next_poll_interval(m(100, 0), ms(50), Some((m(1, 0), ms(100))), &limits),
            POLL_INTERVAL
        );
        // 1,000 entries in 100 ms with 4,000 left: a quarter of the headroom fills in
        // 100 ms, so only the cost rule (10 x 4 ms) applies.
        assert_eq!(
            next_poll_interval(m(1_000, 0), ms(4), Some((m(1_000, 0), ms(100))), &limits),
            ms(40)
        );
        // 100,000 entries/s with 2,000 left: a quarter of it fills in 5 ms, less the 1 ms
        // the next measurement takes.
        assert_eq!(
            next_poll_interval(m(3_000, 0), ms(1), Some((m(1_000, 0), ms(10))), &limits),
            ms(4)
        );
        // Fast byte growth near the byte limit decides as well; at the limit, the shortest.
        assert_eq!(
            next_poll_interval(
                m(10, 1 << 30),
                ms(4),
                Some((m(0, 1 << 20), ms(10))),
                &limits
            ),
            MIN_POLL_INTERVAL
        );
        // Shrinking output (an extractor deleting files) is no growth.
        assert_eq!(
            next_poll_interval(m(10, 0), ms(20), Some((m(0, 0), ms(10))), &limits),
            POLL_INTERVAL
        );
    }

    #[test]
    fn measure_counts_entries_and_bytes() {
        let d = std::env::temp_dir().join(format!("rollover-measure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/b/f"), vec![0u8; 1000]).unwrap();
        std::fs::write(d.join("g"), vec![0u8; 24]).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.join("link")).unwrap();
        let m = measure(&d, u64::MAX, u64::MAX);
        assert_eq!(
            m,
            Measure {
                bytes: 1024,
                entries: 5
            }
        );
        assert!(measure(&d, 10, u64::MAX).bytes > 10);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
