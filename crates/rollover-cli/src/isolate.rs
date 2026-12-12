//! `--isolate`: the heuristic stage in separate worker processes (docs/THREAT-MODEL.md
//! T16, docs/ARCHITECTURE.md 14.2).
//!
//! Capstone is C code; a memory error in it is not caught by Rust's checks or by
//! `catch_unwind`. With `--isolate` the stage runs in worker processes started from this
//! executable (`rollover __heur-worker`). When bubblewrap works, every worker runs in the
//! sandbox of `rollover-sandbox` (no network, read-only minimal host view, uid 65534, all
//! capabilities dropped, the system-call deny-list, rlimits); otherwise it is a plain
//! child process that limits itself (address space, no core files, no new privileges).
//!
//! A worker serves one file at a time over its standard input and output and is reused
//! for the next file. When it crashes, hangs past the per-file time limit or answers
//! nonsense, it is killed, the file gets a note and no heuristic facts (`unknown`), and
//! the next file starts a fresh worker.
//!
//! Protocol (all integers little-endian): the worker first writes [`MAGIC`]. A request
//! is a flag byte (bits of [`HeurRequest`]), the data length as `u64` and the data; the
//! answer is a length as `u64` and the JSON of [`HeurFacts`].

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rollover_analysis::heuristics::{Heuristics, HeuristicsHandle};
use rollover_heur::Engine;
use rollover_model::{HeurFacts, HeurRequest};
use rollover_sandbox::{Bind, Job, Limits, Sandbox};

/// First bytes a worker writes when it is ready.
pub const MAGIC: &[u8; 8] = b"RHWORK01";
/// Largest answer accepted from a worker.
const MAX_ANSWER: u64 = 64 << 20;
/// Address space of a worker (the file, Capstone and the engine's tables).
const WORKER_AS: u64 = 4 << 30;
/// Time a worker may take to start.
const START_TIMEOUT: Duration = Duration::from_secs(30);

fn encode(req: &HeurRequest) -> u8 {
    u8::from(req.syscalls)
        | u8::from(req.fingerprint) << 1
        | u8::from(req.symbol_calls) << 2
        | u8::from(req.difftime) << 3
        | u8::from(req.constants) << 4
        | u8::from(req.truncation) << 5
}

fn decode(b: u8) -> HeurRequest {
    HeurRequest {
        syscalls: b & 1 != 0,
        fingerprint: b & 2 != 0,
        symbol_calls: b & 4 != 0,
        difftime: b & 8 != 0,
        constants: b & 16 != 0,
        truncation: b & 32 != 0,
    }
}

/// How workers are started.
#[derive(Clone, Debug)]
enum Launcher {
    Sandboxed { sandbox: Sandbox, empty: PathBuf },
    Plain,
}

/// The worker pool behind [`Heuristics`].
pub struct Isolated {
    exe: PathBuf,
    kb: Option<PathBuf>,
    launcher: Launcher,
    timeout: Duration,
    idle: Mutex<Vec<Worker>>,
}

/// What `--isolate` ended up using, for the message on standard error.
pub struct Setup {
    pub handle: HeuristicsHandle,
    pub sandboxed: bool,
    pub detail: String,
}

/// Starts the pool. `sandbox` is `Err` with the reason when bubblewrap is not usable;
/// workers then run as plain processes. Fails only when no worker can be started.
pub fn start(
    kb: Option<&Path>,
    sandbox: Result<Sandbox, String>,
    timeout: Duration,
    empty_dir: &Path,
) -> Result<Setup, String> {
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| format!("cannot locate the rollover executable: {e}"))?;
    let kb = kb
        .map(|k| k.canonicalize())
        .transpose()
        .map_err(|e| format!("--kb: {e}"))?;
    let mut detail = String::new();
    let mut pool = Isolated {
        exe,
        kb,
        launcher: Launcher::Plain,
        timeout,
        idle: Mutex::new(Vec::new()),
    };
    if let Ok(sb) = sandbox.as_ref() {
        pool.launcher = Launcher::Sandboxed {
            sandbox: sb.clone(),
            empty: empty_dir.to_path_buf(),
        };
        match pool.spawn() {
            Ok(w) => {
                pool.idle.lock().unwrap_or_else(|e| e.into_inner()).push(w);
                return Ok(Setup {
                    handle: HeuristicsHandle(Arc::new(pool)),
                    sandboxed: true,
                    detail,
                });
            }
            Err(e) => {
                detail = format!("sandboxed worker did not start ({e})");
                pool.launcher = Launcher::Plain;
            }
        }
    } else if let Err(e) = &sandbox {
        detail = e.clone();
    }
    let w = pool.spawn()?;
    pool.idle.lock().unwrap_or_else(|e| e.into_inner()).push(w);
    Ok(Setup {
        handle: HeuristicsHandle(Arc::new(pool)),
        sandboxed: false,
        detail,
    })
}

struct Worker {
    child: Child,
    requests: Sender<Vec<u8>>,
    answers: Receiver<io::Result<Vec<u8>>>,
}

impl Worker {
    fn kill(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Sends one request and waits for the answer.
    fn ask(&mut self, frame: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, String> {
        self.requests
            .send(frame)
            .map_err(|_| "worker input closed".to_string())?;
        match self.answers.recv_timeout(timeout) {
            Ok(Ok(a)) => Ok(a),
            Ok(Err(e)) => Err(self.reason(&e.to_string())),
            Err(RecvTimeoutError::Timeout) => {
                Err(format!("timed out after {} s", timeout.as_secs()))
            }
            Err(RecvTimeoutError::Disconnected) => Err(self.reason("worker output closed")),
        }
    }

    /// Adds the exit status when the worker has died.
    fn reason(&mut self, what: &str) -> String {
        std::thread::sleep(Duration::from_millis(20));
        match self.child.try_wait() {
            Ok(Some(s)) => format!("{what}; worker {s}"),
            _ => what.to_string(),
        }
    }
}

fn read_u64(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

impl Isolated {
    fn worker_args(&self, exe: &Path, kb: Option<&Path>) -> Vec<OsString> {
        let mut v: Vec<OsString> = vec![exe.into(), "__heur-worker".into()];
        if let Some(k) = kb {
            v.push("--kb".into());
            v.push(k.into());
        }
        v
    }

    fn spawn(&self) -> Result<Worker, String> {
        let mut child = match &self.launcher {
            Launcher::Plain => {
                let args = self.worker_args(&self.exe, self.kb.as_deref());
                Command::new(&args[0])
                    .args(&args[1..])
                    .env_clear()
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| format!("cannot start worker: {e}"))?
            }
            Launcher::Sandboxed { sandbox, empty } => {
                let exe_inside = PathBuf::from("/rollover/rollover");
                let kb_inside = self.kb.as_ref().map(|_| PathBuf::from("/rollover/kb"));
                let args = self.worker_args(&exe_inside, kb_inside.as_deref());
                let mut job = Job::new(
                    args[0].clone(),
                    Bind {
                        host: empty.clone(),
                        inside: "/out".into(),
                    },
                    PathBuf::new(),
                );
                job.args = args[1..].to_vec();
                job.read_only.push(Bind {
                    host: self.exe.clone(),
                    inside: exe_inside,
                });
                if let (Some(k), Some(i)) = (&self.kb, kb_inside) {
                    job.read_only.push(Bind {
                        host: k.clone(),
                        inside: i,
                    });
                }
                job.seccomp = true;
                job.drop_root = true;
                let limits = Limits {
                    file_size: 1 << 20,
                    cpu_seconds: 24 * 3600,
                    address_space: WORKER_AS,
                    open_files: 64,
                    processes: 256,
                    tmp_size: 1 << 20,
                    ..Limits::default()
                };
                sandbox
                    .spawn_piped(&job, &limits)
                    .map_err(|e| e.to_string())?
            }
        };
        let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("worker pipes missing".into());
        };
        let (req_tx, req_rx) = channel::<Vec<u8>>();
        let (ans_tx, ans_rx) = channel::<io::Result<Vec<u8>>>();
        std::thread::spawn(move || writer(&mut stdin, req_rx));
        std::thread::spawn(move || {
            let mut magic = [0u8; 8];
            let first = stdout.read_exact(&mut magic).and_then(|_| {
                if &magic == MAGIC {
                    Ok(Vec::new())
                } else {
                    Err(io::Error::other("worker sent no greeting"))
                }
            });
            let ok = first.is_ok();
            if ans_tx.send(first).is_err() || !ok {
                return;
            }
            loop {
                let r = read_u64(&mut stdout).and_then(|n| {
                    if n > MAX_ANSWER {
                        return Err(io::Error::other("answer too large"));
                    }
                    let mut v = vec![0u8; n as usize];
                    stdout.read_exact(&mut v)?;
                    Ok(v)
                });
                let stop = r.is_err();
                if ans_tx.send(r).is_err() || stop {
                    return;
                }
            }
        });
        let mut w = Worker {
            child,
            requests: req_tx,
            answers: ans_rx,
        };
        match w.answers.recv_timeout(START_TIMEOUT) {
            Ok(Ok(_)) => Ok(w),
            Ok(Err(e)) => {
                let r = w.reason(&e.to_string());
                w.kill();
                Err(r)
            }
            Err(_) => {
                let r = w.reason("worker did not start");
                w.kill();
                Err(r)
            }
        }
    }

    fn run(&self, data: &[u8], req: &HeurRequest) -> Result<HeurFacts, String> {
        let worker = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let mut worker = match worker {
            Some(w) => w,
            None => self.spawn()?,
        };
        let mut frame = Vec::with_capacity(data.len() + 9);
        frame.push(encode(req));
        frame.extend_from_slice(&(data.len() as u64).to_le_bytes());
        frame.extend_from_slice(data);
        match worker.ask(frame, self.timeout) {
            Ok(answer) => match serde_json::from_slice::<HeurFacts>(&answer) {
                Ok(f) => {
                    self.idle
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(worker);
                    Ok(f)
                }
                Err(e) => {
                    worker.kill();
                    Err(format!("unreadable answer: {e}"))
                }
            },
            Err(e) => {
                worker.kill();
                Err(e)
            }
        }
    }
}

fn writer(stdin: &mut ChildStdin, requests: Receiver<Vec<u8>>) {
    for frame in requests {
        if stdin.write_all(&frame).and_then(|_| stdin.flush()).is_err() {
            return;
        }
    }
}

impl Heuristics for Isolated {
    fn analyse(&self, data: &[u8], req: &HeurRequest) -> HeurFacts {
        match self.run(data, req) {
            Ok(f) => f,
            Err(e) => HeurFacts {
                notes: vec![format!(
                    "isolated heuristic worker failed ({e}); no heuristic facts for this file"
                )],
                ..HeurFacts::default()
            },
        }
    }
}

impl Drop for Isolated {
    fn drop(&mut self) {
        for w in self
            .idle
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            w.kill();
        }
    }
}

/// Limits the worker sets on itself, in or outside the sandbox.
fn restrict_self() {
    use rustix::process::{Resource, Rlimit, setrlimit};
    let cap = |r, v| {
        let _ = setrlimit(
            r,
            Rlimit {
                current: Some(v),
                maximum: Some(v),
            },
        );
    };
    cap(Resource::As, WORKER_AS);
    cap(Resource::Core, 0);
    cap(Resource::Fsize, 0);
    cap(Resource::Nofile, 16);
    let _ = rustix::thread::set_no_new_privs(true);
}

/// `rollover __heur-worker`: answers requests on standard input until it closes.
pub fn serve(engine: &Engine) -> io::Result<()> {
    restrict_self();
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    out.write_all(MAGIC)?;
    out.flush()?;
    loop {
        let mut flag = [0u8; 1];
        match input.read_exact(&mut flag) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let n = read_u64(&mut input)?;
        if n > WORKER_AS {
            return Err(io::Error::other("request too large"));
        }
        let mut data = vec![0u8; n as usize];
        input.read_exact(&mut data)?;
        let req = decode(flag[0]);
        let facts = match catch_unwind(AssertUnwindSafe(|| engine.analyse(&data, &req))) {
            Ok(f) => f,
            Err(_) => HeurFacts {
                notes: vec!["heuristic stage panicked; no heuristic facts for this file".into()],
                ..HeurFacts::default()
            },
        };
        drop(data);
        let json = serde_json::to_vec(&facts).map_err(io::Error::other)?;
        out.write_all(&(json.len() as u64).to_le_bytes())?;
        out.write_all(&json)?;
        out.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_flags_round_trip() {
        for b in 0..64u8 {
            assert_eq!(encode(&decode(b)), b);
        }
    }

    /// A pool of plain workers running a shell script instead of rollover.
    fn pool(tag: &str, script: &str) -> (Isolated, PathBuf) {
        let p =
            std::env::temp_dir().join(format!("rollover-isolate-{tag}-{}.sh", std::process::id()));
        // The script is written by a child process: a writable descriptor held by this
        // process would be inherited by workers that other test threads fork at the same
        // moment, and executing the script would then fail with ETXTBSY.
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"printf '#!/bin/sh\n%s\n' "$1" > "$2" && chmod 755 "$2""#)
            .arg("sh")
            .arg(script)
            .arg(&p)
            .status()
            .unwrap();
        assert!(status.success());
        let pool = Isolated {
            exe: p.clone(),
            kb: None,
            launcher: Launcher::Plain,
            timeout: Duration::from_secs(2),
            idle: Mutex::new(Vec::new()),
        };
        (pool, p)
    }

    fn note(pool: &Isolated) -> String {
        let f = pool.analyse(b"\x7fELF", &HeurRequest::default());
        assert_eq!(f.syscall_sites, 0);
        f.notes.join("; ")
    }

    #[test]
    fn a_worker_without_greeting_is_refused() {
        let (p, path) = pool("nogreet", "echo nonsense; exit 0");
        assert!(p.spawn().is_err());
        assert!(note(&p).contains("worker failed"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_crashing_worker_gives_a_note_and_is_replaced() {
        // Greets, then dies from SIGSEGV on the first request.
        let (p, path) = pool(
            "crash",
            "printf RHWORK01; head -c 1 >/dev/null; kill -SEGV $$",
        );
        for _ in 0..2 {
            let n = note(&p);
            assert!(n.contains("worker failed") && n.contains("signal"), "{n}");
        }
        assert!(p.idle.lock().unwrap().is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_hanging_worker_is_killed_at_the_time_limit() {
        let (p, path) = pool("hang", "printf RHWORK01; exec sleep 60");
        let start = std::time::Instant::now();
        let n = note(&p);
        assert!(n.contains("timed out"), "{n}");
        assert!(start.elapsed() < Duration::from_secs(10));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn oversized_or_garbled_answers_are_rejected() {
        // Length 2^63, then a valid length with invalid JSON.
        let (p, path) = pool(
            "huge",
            "printf RHWORK01; head -c 1 >/dev/null; printf '\\000\\000\\000\\000\\000\\000\\000\\200'; sleep 5",
        );
        let n = note(&p);
        assert!(n.contains("too large"), "{n}");
        let _ = std::fs::remove_file(path);
        let (p, path) = pool(
            "garbled",
            "printf RHWORK01; head -c 1 >/dev/null; printf '\\002\\000\\000\\000\\000\\000\\000\\000[x'; sleep 5",
        );
        let n = note(&p);
        assert!(n.contains("unreadable answer"), "{n}");
        let _ = std::fs::remove_file(path);
    }
}
