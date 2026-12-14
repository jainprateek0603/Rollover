//! Behaviour of the sandbox on this machine (docs/THREAT-MODEL.md T9).
//!
//! These tests need bubblewrap and user namespaces. Without them they pass with a note on
//! standard error, unless `ROLLOVER_REQUIRE_SANDBOX=1` is set (the CI `unpack` job sets
//! it), in which case they fail.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rollover_sandbox::{Bind, Job, LimitHit, Limits, Sandbox, SandboxError};

fn sandbox() -> Option<Sandbox> {
    match Sandbox::new(OsStr::new("bwrap"), OsStr::new("prlimit")) {
        Ok(s) => Some(s),
        Err(e) => {
            assert!(
                std::env::var_os("ROLLOVER_REQUIRE_SANDBOX").is_none(),
                "sandbox required but unavailable: {e}"
            );
            eprintln!("skipped: {e}");
            None
        }
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("rollover-sbx-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("out")).unwrap();
        Dir(d)
    }
    fn out(&self) -> PathBuf {
        self.0.join("out")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sh(dir: &Dir, script: &str) -> Job {
    Job {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        read_only: Vec::new(),
        output: Bind {
            host: dir.out(),
            inside: "/out".into(),
        },
        path_prepend: Vec::new(),
        env: Vec::new(),
        log: dir.0.join("log"),
        stderr: None,
        seccomp: false,
        drop_root: false,
        chdir: None,
    }
}

fn log(dir: &Dir) -> String {
    std::fs::read_to_string(dir.0.join("log")).unwrap_or_default()
}

fn quick() -> Limits {
    Limits {
        wall_time: Duration::from_secs(20),
        ..Limits::default()
    }
}

#[test]
fn failing_bubblewrap_is_refused() {
    let d = Dir::new("fake");
    let fake = d.0.join("bwrap");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho 'bwrap: No permissions to create new namespace' >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let e = Sandbox::new(fake.as_os_str(), OsStr::new("prlimit")).unwrap_err();
    match e {
        SandboxError::Unavailable(m) => assert!(m.contains("No permissions"), "{m}"),
        SandboxError::Missing(m) => assert!(m.contains("prlimit"), "{m}"),
        other => panic!("unexpected {other}"),
    }
}

#[test]
fn runs_as_nobody_without_capabilities() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("id");
    let r = sb
        .run(
            &sh(&d, "id -u; id -g; grep CapEff /proc/self/status; hostname"),
            &quick(),
        )
        .unwrap();
    assert!(r.success(), "{}", log(&d));
    let out = log(&d);
    assert!(out.starts_with("65534\n65534\n"), "{out}");
    assert!(out.contains("CapEff:\t0000000000000000"), "{out}");
    assert!(out.contains("rollover-sandbox"), "{out}");
}

#[test]
fn no_network_but_loopback() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("net");
    let r = sb
        .run(
            &sh(&d, "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '"),
            &quick(),
        )
        .unwrap();
    assert!(r.success(), "{}", log(&d));
    assert_eq!(log(&d).trim(), "lo");
}

#[test]
fn host_files_are_hidden_and_system_is_read_only() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("ro");
    let secret = d.0.join("secret");
    std::fs::write(&secret, "x").unwrap();
    let script = format!(
        "test ! -e {s} && test ! -e /home && test ! -e /root && test ! -e /etc/passwd \
         && test ! -e /etc/shadow && ! touch /usr/rollover-probe 2>/dev/null \
         && ! touch /rollover-probe 2>/dev/null && touch /out/ok /tmp/ok && echo fine",
        s = secret.display()
    );
    let r = sb.run(&sh(&d, &script), &quick()).unwrap();
    assert!(r.success(), "{}", log(&d));
    assert!(log(&d).contains("fine"));
    assert!(d.out().join("ok").exists());
    assert!(!Path::new("/usr/rollover-probe").exists());
}

#[test]
fn read_only_binds_cannot_be_written() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("bind");
    let input = d.0.join("input");
    std::fs::write(&input, "data").unwrap();
    let mut job = sh(
        &d,
        "cat /in/input && ! sh -c 'echo x >> /in/input' 2>/dev/null && echo ro",
    );
    job.read_only.push(Bind {
        host: input.clone(),
        inside: "/in/input".into(),
    });
    let r = sb.run(&job, &quick()).unwrap();
    assert!(r.success(), "{}", log(&d));
    assert!(log(&d).contains("dataro"), "{}", log(&d));
    assert_eq!(std::fs::read_to_string(&input).unwrap(), "data");
}

#[test]
fn environment_is_cleared() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("env");
    let r = sb.run(&sh(&d, "env | sort"), &quick()).unwrap();
    assert!(r.success(), "{}", log(&d));
    let out = log(&d);
    let names: Vec<&str> = out.lines().filter_map(|l| l.split('=').next()).collect();
    for n in &names {
        assert!(
            [
                "HOME", "LANG", "PATH", "PWD", "TMPDIR", "TZ", "SHLVL", "_", "OLDPWD"
            ]
            .contains(n),
            "unexpected variable {n} in {out}"
        );
    }
}

#[test]
fn wall_clock_limit_kills_every_process() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("wall");
    let limits = Limits {
        wall_time: Duration::from_secs(1),
        ..Limits::default()
    };
    // A background child in its own process group, plus a foreground sleeper.
    let r = sb
        .run(&sh(&d, "(setsid sleep 47.25 &) ; sleep 47.5"), &limits)
        .unwrap();
    assert_eq!(r.limit, Some(LimitHit::WallTime(Duration::from_secs(1))));
    assert!(r.status.is_none());
    assert!(r.elapsed < Duration::from_secs(5), "{:?}", r.elapsed);
    // Give the kernel a moment to reap the namespace.
    std::thread::sleep(Duration::from_millis(300));
    for p in std::fs::read_dir("/proc").unwrap().flatten() {
        let cmd = std::fs::read(p.path().join("cmdline")).unwrap_or_default();
        let cmd = String::from_utf8_lossy(&cmd);
        assert!(
            !cmd.contains("47.25") && !cmd.contains("47.5"),
            "survivor: {cmd}"
        );
    }
}

#[test]
fn entry_limit_stops_a_file_flood() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("flood");
    let limits = Limits {
        output_entries: 2_000,
        ..quick()
    };
    let r = sb
        .run(
            &sh(&d, "i=0; while :; do : > /out/f$i; i=$((i+1)); done"),
            &limits,
        )
        .unwrap();
    assert_eq!(r.limit, Some(LimitHit::OutputEntries(2_000)));
    assert!(r.output_entries > 2_000);
}

#[test]
fn entry_limit_holds_against_a_fast_burst() {
    // `touch` with thousands of names creates files far faster than a shell loop (about
    // the rate of unsquashfs on a small-file SquashFS). With a fixed 100 ms poll this
    // overshot the limit by more than 100 % (docs/STATUS.md, 1.0.0-rc.1); the adaptive
    // watchdog must stop it close to the limit.
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("burst");
    let limits = Limits {
        output_entries: 5_000,
        ..quick()
    };
    let r = sb
        .run(
            &sh(
                &d,
                "for b in $(seq 1 100); do seq -f /out/b$b-%g 1 2000 | xargs touch; done",
            ),
            &limits,
        )
        .unwrap();
    assert_eq!(r.limit, Some(LimitHit::OutputEntries(5_000)));
    assert!(
        r.output_entries <= 7_500,
        "overshoot: {} entries for a limit of 5,000",
        r.output_entries
    );
}

#[test]
fn size_limit_stops_a_byte_flood() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("bytes");
    let limits = Limits {
        output_bytes: 32 << 20,
        file_size: 8 << 20,
        ..quick()
    };
    let r = sb
        .run(
            &sh(
                &d,
                "i=0; while :; do head -c 4194304 /dev/zero > /out/f$i; i=$((i+1)); done",
            ),
            &limits,
        )
        .unwrap();
    assert_eq!(r.limit, Some(LimitHit::OutputBytes(32 << 20)));
}

#[test]
fn file_size_limit_truncates_one_file() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("fsize");
    let limits = Limits {
        file_size: 1 << 20,
        ..quick()
    };
    let r = sb
        .run(&sh(&d, "head -c 10485760 /dev/zero > /out/big"), &limits)
        .unwrap();
    assert!(!r.success());
    let len = std::fs::metadata(d.out().join("big")).unwrap().len();
    assert!(len <= 1 << 20, "{len}");
}

#[test]
fn missing_output_directory_is_an_error() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("noout");
    let mut job = sh(&d, "true");
    job.output.host = d.0.join("missing");
    assert!(matches!(sb.run(&job, &quick()), Err(SandboxError::Job(_))));
}

#[test]
fn process_limit_stops_a_fork_flood() {
    let Some(sb) = sandbox() else { return };
    // The kernel exempts the root user from RLIMIT_NPROC, and the sandbox user maps to the
    // user running Rollover.
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    if status.lines().any(|l| l.starts_with("Uid:\t0\t")) {
        eprintln!("skipped: RLIMIT_NPROC does not apply when running as root");
        return;
    }
    let d = Dir::new("nproc");
    let limits = Limits {
        processes: 64,
        ..quick()
    };
    // Each child that starts leaves a marker file; failed forks end the shell.
    let r = sb
        .run(
            &sh(
                &d,
                "i=0; while [ $i -lt 200 ]; do (: > /out/p$i; sleep 3) & i=$((i+1)); done; wait",
            ),
            &limits,
        )
        .unwrap();
    assert!(r.limit.is_none(), "{}", log(&d));
    let started = std::fs::read_dir(d.out()).unwrap().count();
    assert!(started < 64, "{started} children started");
}

fn exec_job(d: &Dir, script: &str) -> Job {
    let mut job = sh(d, script);
    job.seccomp = true;
    job.drop_root = true;
    // With drop_root the output directory must be writable by the sandbox user.
    let _ = std::os::unix::fs::chown(&job.output.host, Some(65534), Some(65534));
    job
}

#[test]
fn seccomp_denies_tracing_namespaces_and_clock_setting() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("seccomp");
    // Each command must fail; `ok` marks those that unexpectedly succeed.
    let script = "true && echo allowed; \
        (unshare --user true 2>/dev/null && echo unshare-ok) || echo unshare-denied; \
        (strace -o /dev/null true 2>/dev/null && echo ptrace-ok) || echo ptrace-denied; \
        (date -s @2000000000 >/dev/null 2>&1 && echo settime-ok) || echo settime-denied";
    // Control run without the filter: what the same commands do in the plain sandbox.
    let control = sb.run(&sh(&d, script), &quick()).unwrap();
    assert!(control.success(), "{}", log(&d));
    let plain = log(&d);
    let r = sb.run(&exec_job(&d, script), &quick()).unwrap();
    let out = log(&d);
    eprintln!("without filter: {plain}\nwith filter: {out}");
    // The filter must deny what works without it.
    for (ok, denied) in [
        ("unshare-ok", "unshare-denied"),
        ("ptrace-ok", "ptrace-denied"),
    ] {
        if plain.contains(ok) {
            assert!(out.contains(denied), "{denied}: {out}");
        }
    }
    assert!(r.success(), "{out}");
    assert!(out.contains("allowed"), "{out}");
    for word in ["unshare-denied", "settime-denied"] {
        assert!(out.contains(word), "{word}: {out}");
    }
    // strace is not installed everywhere; when it is, ptrace must be denied.
    if Path::new("/usr/bin/strace").exists() {
        assert!(out.contains("ptrace-denied"), "{out}");
    }
}

#[test]
fn drop_root_applies_the_process_limit_even_for_root() {
    let Some(sb) = sandbox() else { return };
    let d = Dir::new("dropnproc");
    let limits = Limits {
        processes: 64,
        ..quick()
    };
    let r = sb
        .run(
            &exec_job(
                &d,
                "i=0; while [ $i -lt 200 ]; do (: > /out/p$i; sleep 3) & i=$((i+1)); done; wait",
            ),
            &limits,
        )
        .unwrap();
    assert!(r.limit.is_none(), "{}", log(&d));
    let started = std::fs::read_dir(d.out()).unwrap().count();
    assert!(started < 64, "{started} processes started, limit 64");
}
