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

#[test]
fn confirm_refuses_without_a_working_sandbox() {
    let r = Sandbox::new(OsStr::new("/nonexistent/bwrap"), OsStr::new("prlimit"));
    assert!(r.is_err());
}
