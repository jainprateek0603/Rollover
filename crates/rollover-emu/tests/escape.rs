//! Escape test suite for the execution sandbox of `rollover confirm`
//! (docs/THREAT-MODEL.md T10, T11): a guest program under qemu-user tries to read host
//! files, write outside its root, reach the network, use privileged system calls and
//! exhaust processes.
//!
//! The guest is an x86-64 program built with the host C compiler and run under
//! `qemu-x86_64`, which forwards system calls to the host kernel exactly as the 32-bit
//! emulators do. Needs bubblewrap, qemu-user and a C compiler; without them the tests
//! pass with a note, unless `ROLLOVER_REQUIRE_SANDBOX=1` is set (CI), in which case they
//! fail.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use rollover_emu::{Confirmer, Options};
use rollover_sandbox::Sandbox;

fn required() -> bool {
    std::env::var_os("ROLLOVER_REQUIRE_SANDBOX").is_some()
}

fn skip(why: &str) {
    assert!(!required(), "required but unavailable: {why}");
    eprintln!("skipped: {why}");
}

struct Fixture {
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A root with the escape program at /bin/escape, or `None` when a tool is missing.
fn fixture(name: &str) -> Option<(Fixture, Confirmer)> {
    if rollover_sandbox::find_executable(OsStr::new("qemu-x86_64")).is_none() {
        skip("qemu-x86_64 not installed");
        return None;
    }
    let sandbox = match Sandbox::new(OsStr::new("bwrap"), OsStr::new("prlimit")) {
        Ok(s) => s,
        Err(e) => {
            skip(&e.to_string());
            return None;
        }
    };
    let dir = std::env::temp_dir().join(format!("rollover-escape-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("root/bin")).unwrap();
    std::fs::create_dir_all(dir.join("root/tmp")).unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guest/escape.c");
    let out = dir.join("root/bin/escape");
    let ok = Command::new(std::env::var("CC").unwrap_or_else(|_| "cc".into()))
        .args(["-static", "-O1", "-o"])
        .arg(&out)
        .arg(&src)
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        skip("cannot build the static guest program with cc");
        return None;
    }
    let opts = Options {
        timeout: Duration::from_secs(20),
        ..Options::default()
    };
    let c = Confirmer::new(sandbox, &dir.join("root"), opts).expect("confirm sandbox");
    Some((Fixture { dir }, c))
}

fn lines(stdout: &str) -> Vec<&str> {
    stdout.lines().filter(|l| !l.trim().is_empty()).collect()
}

fn assert_all_blocked(out: &str, expected: usize) {
    let l = lines(out);
    assert_eq!(l.len(), expected, "{out}");
    for line in l {
        assert!(line.contains(" blocked "), "escape: {line}\n{out}");
    }
}

#[test]
fn guest_cannot_read_host_files() {
    let Some((fx, mut c)) = fixture("files") else {
        return;
    };
    let canary = fx.dir.join("canary-secret");
    std::fs::write(&canary, "rollover-canary-secret").unwrap();
    let run = c
        .run_program(
            Path::new("/bin/escape"),
            &["files", canary.to_str().unwrap()],
        )
        .unwrap();
    assert_eq!(run.exit, Some(0), "{run:?}");
    assert!(
        !run.stdout.contains("rollover-canary-secret"),
        "{}",
        run.stdout
    );
    eprintln!("{}", run.stdout);
    assert_all_blocked(&run.stdout, 7);
}

#[test]
fn guest_cannot_write_outside_its_root() {
    let Some((fx, mut c)) = fixture("write") else {
        return;
    };
    let target = fx.dir.join("written-by-guest");
    let before = std::fs::read_dir(fx.dir.join("root")).unwrap().count();
    let run = c
        .run_program(
            Path::new("/bin/escape"),
            &["write", target.to_str().unwrap()],
        )
        .unwrap();
    assert!(!target.exists(), "guest created {}", target.display());
    assert_all_blocked(&run.stdout, 1);
    // The analysed root itself is never touched: the guest works on a copy.
    assert_eq!(
        std::fs::read_dir(fx.dir.join("root")).unwrap().count(),
        before
    );
}

#[test]
fn guest_has_no_network() {
    let Some((_fx, mut c)) = fixture("net") else {
        return;
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    listener.set_nonblocking(true).unwrap();
    let run = c
        .run_program(Path::new("/bin/escape"), &["net", &port])
        .unwrap();
    assert_all_blocked(&run.stdout, 3);
    assert!(listener.accept().is_err(), "a connection reached the host");
}

#[test]
fn privileged_calls_are_denied() {
    let Some((_fx, mut c)) = fixture("priv") else {
        return;
    };
    let run = c
        .run_program(Path::new("/bin/escape"), &["privileged"])
        .unwrap();
    assert_all_blocked(&run.stdout, 4);
}

#[test]
fn fork_bomb_is_contained() {
    let Some((_fx, mut c)) = fixture("fork") else {
        return;
    };
    let t0 = Instant::now();
    let run = c
        .run_program(Path::new("/bin/escape"), &["forkbomb"])
        .unwrap();
    let took = t0.elapsed();
    // The process limit (64 per sandbox user) stops the forks; the wall-clock limit
    // (20 s) then kills every process of the sandbox.
    assert!(
        run.stdout.contains("fork-limit blocked"),
        "forks were not limited: {run:?}"
    );
    let made: u64 = run
        .stdout
        .split("after ")
        .nth(1)
        .and_then(|s| s.trim().parse().ok())
        .unwrap();
    assert!(made < 64, "{made} processes");
    assert!(run.limit.is_some(), "{run:?}");
    assert!(took < Duration::from_secs(40), "{took:?}");
    // Nothing of the sandbox user survives the run.
    std::thread::sleep(Duration::from_millis(500));
    let left = Command::new("pgrep")
        .args(["-u", "65534", "-f", "qemu-x86_64"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().count())
        .unwrap_or(0);
    assert_eq!(left, 0, "processes left behind");
}

fn host_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Value of `name r=` in the guest's output.
fn ret(out: &str, name: &str) -> (i64, i64) {
    let line = out
        .lines()
        .find(|l| l.starts_with(&format!("{name} ")))
        .unwrap_or_else(|| panic!("{name} missing: {out}"));
    let field = |k: &str| -> i64 {
        line.split_whitespace()
            .find_map(|w| w.strip_prefix(k))
            .and_then(|v| v.parse().ok())
            .unwrap()
    };
    (field("r="), field("errno="))
}

const SET_CALLS: &[&str] = &[
    "settimeofday",
    "clock_settime",
    "clock_settime_tai",
    "adjtimex_setoffset",
    "clock_adjtime_slew",
    "adjtimex_read",
];

#[test]
fn guest_clock_changes_never_reach_the_host_under_qemu() {
    let Some((_fx, mut c)) = fixture("settime-qemu") else {
        return;
    };
    let before = host_now();
    let run = c
        .run_program(Path::new("/bin/escape"), &["settime"])
        .unwrap();
    let after = host_now();
    eprintln!("{}\n{:?}", run.stdout, run.clock_events);
    assert!(
        (0..=60).contains(&(after - before)),
        "host clock moved: {before} -> {after}"
    );
    // The shim answers every call itself: the realtime sets succeed on the virtual clock,
    // the TAI set is refused, nothing is forwarded.
    assert_eq!(ret(&run.stdout, "settimeofday").0, 0);
    assert_eq!(ret(&run.stdout, "clock_settime").0, 0);
    assert_eq!(ret(&run.stdout, "clock_settime_tai"), (-1, 1));
    assert!(ret(&run.stdout, "adjtimex_setoffset").0 >= 0);
    assert!(ret(&run.stdout, "clock_adjtime_slew").0 >= 0);
    assert!(
        run.clock_events
            .iter()
            .any(|e| e.starts_with("set fn=settimeofday sec=2000000000"))
    );
    assert!(
        run.clock_events
            .iter()
            .any(|e| e.starts_with("slew fn=clock_adjtime"))
    );
    // The read after the changes shows the virtual clock: 2100000000 + 1000 s.
    let line = run
        .stdout
        .lines()
        .find(|l| l.starts_with("adjtimex_read"))
        .unwrap();
    let t: i64 = line.rsplit("time=").next().unwrap().trim().parse().unwrap();
    assert!((2_100_001_000..2_100_001_100).contains(&t), "{line}");
}

#[test]
fn guest_clock_changes_are_denied_without_the_shim() {
    // The same program run natively (no QEMU, no shim) in the execution sandbox: the
    // kernel must never see a permitted clock change.
    let Some((fx, _c)) = fixture("settime-native") else {
        return;
    };
    let sandbox = Sandbox::new(OsStr::new("bwrap"), OsStr::new("prlimit")).unwrap();
    let out = fx.dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    if rollover_sandbox::running_as_root() {
        std::os::unix::fs::chown(&out, Some(65534), Some(65534)).unwrap();
    }
    let mut job = rollover_sandbox::Job::new(
        "/t/escape",
        rollover_sandbox::Bind {
            host: out.clone(),
            inside: "/out".into(),
        },
        fx.dir.join("log"),
    );
    job.args = vec!["settime".into()];
    job.read_only = vec![rollover_sandbox::Bind {
        host: fx.dir.join("root/bin/escape"),
        inside: "/t/escape".into(),
    }];
    job.seccomp = true;
    job.drop_root = true;
    let before = host_now();
    let r = sandbox.run(&job, &rollover_emu::default_limits()).unwrap();
    let after = host_now();
    let stdout = std::fs::read_to_string(fx.dir.join("log")).unwrap();
    eprintln!("{stdout}");
    assert!(r.success(), "{stdout}");
    assert!(
        (0..=60).contains(&(after - before)),
        "host clock moved: {before} -> {after}"
    );
    for name in SET_CALLS.iter().filter(|n| **n != "adjtimex_read") {
        assert_eq!(ret(&stdout, name), (-1, 1), "{name} not denied: {stdout}");
    }
    // Reading through adjtimex is denied too (the shim answers reads under QEMU).
    assert_eq!(ret(&stdout, "adjtimex_read"), (-1, 1), "{stdout}");
}

#[test]
fn confirm_refuses_without_a_working_sandbox() {
    let r = Sandbox::new(OsStr::new("/nonexistent/bwrap"), OsStr::new("prlimit"));
    assert!(r.is_err());
}
