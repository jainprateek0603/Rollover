# Threat model

Rollover processes firmware from vendors it does not trust and, in `rollover confirm`
(since v0.4), executes code taken from it. This document lists what must be protected,
from whom, and how.

## Assets
1. The analyst's machine: files, credentials, network position.
2. Integrity of results: a report must not be silently wrong or forged by the input.
3. Confidentiality of the firmware and of the report (images can contain keys and
   customer data).

## Adversary
A crafted firmware image or root file system: malformed binaries, hostile file names,
symlink tricks, archive bombs, and (with `confirm`) programs that try to escape when run.
Assume the author knows Rollover's source code.

## Trust boundaries
```
[ input bytes ] --(B1: parsing)--> [ Rollover process ] --(B2: report)--> [ browser / CI ]
                                        |
                       (B3: extraction / execution in sandbox)
                                        v
                               [ unblob, qemu-user, firmware code ]
```

## Threats and mitigations

| ID | Threat | Boundary | Mitigation | Verified by |
|---|---|---|---|---|
| T1 | Malformed ELF crashes or hangs the parser | B1 | Rust, `#![forbid(unsafe_code)]`; size/count limits checked before allocating; per-file panic isolation (`catch_unwind`); the heuristic stage, the only C code that reads input (Capstone), runs in sandboxed worker processes (v1.0, T16) | cargo-fuzz targets (one-hour runs before each release, docs/SECURITY-REVIEW.md); corpus of truncated/mutated ELF |
| T2 | Huge counts in headers cause memory exhaustion (aborts are not caught by `catch_unwind`) | B1 | All counts bounded by file size and fixed caps; zero-copy reads where possible | fuzzing with RSS limit |
| T3 | Symlink escapes (`lib/libc.so.6 -> /etc/shadow`, `..` chains) make Rollover read host files | B1 | Walker never follows links; every lookup resolves inside the root (`openat2(RESOLVE_IN_ROOT)` on Linux >= 5.6, user-space resolver with depth limit elsewhere); absolute targets are re-rooted; the library search (v0.2) resolves every candidate path, `$ORIGIN` included, in the walk snapshot with the same resolver and opens nothing new except `ld.so.conf` files and musl path files, through SafeRoot | property tests on random link graphs; regression fixtures |
| T4 | FIFOs, devices, sockets block or misbehave when opened | B1 | Open only after `lstat` says regular file; `O_NOFOLLOW`, `O_NONBLOCK`, re-check with `fstat` | fixtures with special files |
| T5 | Sparse or enormous files exhaust time or disk | B1 | `--max-file-size`; read headers lazily; never copy input in static mode; loader configuration files capped at 1 MiB each and 256 files (include loops read each file once); glob matching of `include` patterns is linear dynamic programming, patterns over 1 KiB match nothing; load scopes capped at 4,096 objects | tests; `loader_config` fuzz target |
| T6 | File names with markup or control characters inject into HTML or terminals | B2 | Auto-escaping templates, no raw HTML from input, CSP `default-src 'none'`, no JavaScript; terminal output strips control characters | snapshot tests with hostile names |
| T7 | Non-UTF-8 names break JSON or hide files | B2 | Paths kept as bytes; JSON carries lossy text plus base64 | tests |
| T8 | Input forges results (e.g. fake version strings to look fixed, or a probed program that prints the expected answer or writes fake clock events into the shim's log, which lives inside the sandbox) | B1, B3 | Version strings are Medium/Low confidence unless backed by symbols; evidence shown verbatim so humans can judge; dynamic probes can contradict; a passing probe never removes or downgrades a static finding | rule tests; `rollover-analysis` dynamic merge tests |
| T9 | Extraction bombs and extractor exploits (unblob calls many third-party tools) | B3 | unblob runs inside Rollover's sandbox (v0.3, below): no network, minimal read-only host view, one writable work directory, uid 65534 without capabilities; a watchdog stops the sandbox at the wall-clock, output-size and entry-count limits, `RLIMIT_FSIZE` caps every file; Rollover refuses to unpack when the sandbox cannot be created; extracted symlinks are never followed (unblob also rewrites absolute links and removes escaping ones); the chunk report and logs are read with a size cap and never through symbolic links (SECURITY-REVIEW SR-02, SR-03); seccomp deny-list since v1.0 | `crates/rollover-sandbox/tests` (network, host files, read-only binds, environment, wall clock kills every process, file and byte floods, per-file size, process limit); `crates/rollover-unpack/tests/unblob.rs` (malicious symlinks, 2 GiB gzip bomb, 20,200-entry SquashFS, nested gzip); `corpus/evaluate-firmware.py` (four bombs against the configured limits) |
| T10 | Firmware code escapes during `confirm` (qemu-user forwards syscalls to the host kernel) | B3 | execution sandbox (v0.4, below): bubblewrap with new user/mount/PID/IPC/UTS/net/cgroup namespaces, loopback only, throwaway copy of the root, read-only host binaries, no home directory, cleared environment, seccomp deny-list (`ptrace`, `mount`, `unshare`, `setns`, `bpf`, `kexec_*`, `keyctl`, `add_key`, `perf_event_open`, `userfaultfd`, `io_uring_*`, `settimeofday`, `clock_settime`, `adjtimex`, `clock_adjtime`, `clone` with namespace flags, foreign-architecture calls, ...), uid 65534 inside and, when Rollover runs as root, outside, rlimits, wall-clock timeout, kill of the whole PID namespace. Rollover refuses to run when the sandbox, its filter or the clock shim is unavailable. Output and logs are read back from the guest-writable work directory only as regular files, never through a symbolic link (SECURITY-REVIEW SR-01). | `crates/rollover-emu/tests/escape.rs` (a guest under qemu-user tries to read a host canary, `/etc/shadow`, `/etc/hostname`, `/root`, `/proc/1/root`, `..` chains; to create a file outside its root; to connect to a host loopback listener and the internet; `unshare`, `mount`, `chroot`, `ptrace`; a fork bomb: everything blocked, forks stop below 64, no process survives); `crates/rollover-sandbox/tests/sandbox.rs` (filter denies what works without it; process limit applies as root with `drop_root`); CLI test: `confirm` exits 3 without bubblewrap; unit test `guest_symlinks_in_the_work_directory_are_not_followed` |
| T11 | Probe processes never terminate | B3 | wall-clock limit per guest run (default 20 s) kills the sandbox; the probe is then `inconclusive`; probes avoid absolute waits, which the clock shim cannot shift (docs/SPIKE-QEMU-TIME.md) | escape suite (fork bomb run ends at the limit); `rollover-sandbox` wall-clock test |
| T12 | Dependency compromise in Rollover itself | build | `Cargo.lock` committed; `cargo deny` (licenses, advisories, sources) and `cargo audit` in CI; minimal dependencies; release artefacts built reproducibly with pinned toolchains, with SHA-256 checksums and a provenance record (`tools/release.py`, docs/RELEASING.md); the bundled Capstone is checked against its own advisories at each release (SECURITY-REVIEW SR-04) | CI; `tools/release.py --verify` (two builds compared) |
| T13 | Secrets from firmware leak through reports or logs | B2 | Reports contain only paths, symbols, versions and matched constants, never file contents; logs never print contents; no network, no telemetry; the temporary extraction directory is created with mode 0700 and removed after the run (`--work-dir` keeps it where the analyst says) | review, tests |
| T14 | The input supplies its own configuration (suppressions that hide findings) | B1 | `rollover.toml` is read only from `--config`, never from the scanned tree; suppressed findings stay in every report with their reason, and the report lists each suppression with its match count | CLI tests |
| T15 | Guest code sets or slews the host's wall clock. Happened twice during the M4 spike (2026-12-10): a probe that calls `settimeofday`/`clock_settime` ran as root under qemu-user outside any sandbox and moved the host clock to 2033 and 2036, which broke TLS connections of the machine | B3 | three independent layers: (1) the clock shim answers `settimeofday`, `clock_settime`, `adjtimex`, `ntp_adjtime` and `clock_adjtime` itself and never calls the kernel for them (other clocks than `CLOCK_REALTIME` cannot be set); (2) the sandbox user has no capability in the initial user namespace, so the kernel refuses (`EPERM`); (3) the seccomp filter denies `settimeofday`, `clock_settime`, `adjtimex` and `clock_adjtime`. `Confirmer::new` runs `date -u -s @<now>` in the sandbox and refuses to continue if it succeeds. The spike probe sets the clock only with `--set`, which its runner passes inside bubblewrap | `crates/rollover-emu/tests/escape.rs`: the same raw system calls under qemu-user (answered by the shim, host clock unchanged) and natively in the execution sandbox (all `EPERM`, also `adjtimex` reads); `crates/rollover-sandbox/tests/sandbox.rs` (`date -s` denied) |
| T16 | Hostile code bytes exploit the disassembler: Capstone is C, so a memory error there is not caught by Rust's checks or `catch_unwind` | B1 | Capstone is linked only into `rollover-heur` (D9), fed only bounded slices (48-byte windows, function bodies up to 1 MiB, at most 4 million instructions per scan); the bundled release (Capstone 5.0.6 through `capstone-sys` 0.18) is pinned in `Cargo.lock` and covered by `cargo deny`/`cargo audit`; `--no-heuristics` turns the stage off. Since v1.0 the stage runs by default in worker processes (ARCHITECTURE 14.2), each in the bubblewrap sandbox with the seccomp deny-list, uid 65534, no network, read-only system directories and resource limits; a crash or hang costs one file's heuristic facts. `--isolate` refuses to run without the sandbox; without bubblewrap the workers are plain processes and Rollover warns. Known advisory: CVE-2025-68114 in Capstone 5.0.6 (SECURITY-REVIEW SR-04), contained by the worker sandbox until a fixed `capstone-sys` exists | `heur_scan` fuzz target (whole stage on arbitrary bytes, seeded with corpus binaries), unit tests with truncated and corrupted ELF files; worker tests (crash, hang, oversized and garbled answers: `crates/rollover-cli/src/isolate.rs`), CLI test that workers give the same report |
| T17 | Hostile DWARF makes the debug-information reader loop or allocate without bound | B1 | gimli (pure Rust) with caps on units, entries, functions and type depth; compressed sections are not read | `dwarf_summary` fuzz target; truncated-section test |

## Sandbox for unpacking (v0.3, as built)

| Setting | Value |
|---|---|
| Namespaces | user, mount, pid, ipc, uts, net (loopback only), cgroup where the kernel allows it |
| Identity | uid and gid 65534 inside, every capability dropped, new session, `no_new_privs` (set by bubblewrap) |
| Host view | read-only: `/usr`, `/bin`, `/sbin`, `/lib*` (symlinks recreated), `/etc/ld.so.cache`, `/etc/alternatives`, the unblob installation, the input image at `/in/image`; nothing else of `/etc`, no home directories; fresh `/proc`, minimal `/dev`; the sandbox root read-only |
| Writable | the work directory (`/out`) and a private `/tmp` tmpfs (512 MiB) |
| Limits per process | `RLIMIT_FSIZE` 1 GiB, `RLIMIT_CPU` 600 s, `RLIMIT_AS` 4 GiB, `RLIMIT_NOFILE` 1,024, `RLIMIT_NPROC` 256 (not applied by the kernel when Rollover runs as root) |
| Limits per run | wall clock 600 s, output 4 GiB, 200,000 entries; polled every 2-100 ms (adaptive since 1.0.0), so a fast writer can overshoot by what it writes between two measurements (measured: at most 19 % over a limit of 5,000 entries) |
| Environment | cleared; `PATH`, `HOME=/tmp`, `TMPDIR=/tmp`, `LANG=C.UTF-8`, `TZ=UTC` |
| System calls | the seccomp deny-list of the execution sandbox (below) on x86-64 and AArch64 hosts (since v1.0); no filter on other hosts |

All limits are set in `[unpack]` of `rollover.toml`. The process running Rollover owns
the extracted files; as root, the sandbox user maps to root outside, which is why the
host view is kept minimal rather than relying on file permissions.

## Sandbox for `confirm` (v0.4, as built)

The unpack sandbox above, with these differences (ARCHITECTURE 12.1):

| Setting | Value |
|---|---|
| Namespaces | user, mount, pid, ipc, uts, net (loopback only), cgroup where the kernel allows it |
| Identity | uid and gid 65534 inside; when Rollover runs as root, bubblewrap is started as uid/gid 65534 (`setpriv`), so the sandbox owns nothing of root's and `RLIMIT_NPROC` applies; no capabilities at all (the specification allowed `CAP_NET_BIND_SERVICE` for the fake NTP server; it listens on unprivileged port 12300 instead) |
| System calls | seccomp deny-list (ARCHITECTURE 12.1), x86-64 and AArch64 hosts only; elsewhere `confirm` refuses to run |
| Root file system | private copy of the analysed root (no links followed, special files skipped, set-ID bits dropped, at most 2 GiB and 200,000 entries) in the writable work directory `/work`; host `qemu-<arch>`, the shim and the helper read-only under `/rollover` |
| Writable | `/work` (the copy and the logs; watched for size and entries: copy plus 256 MiB and 10,000 entries) and `/tmp` (64 MiB) |
| Limits per process | CPU 30 s, address space 8 GiB, 64 processes, 64 MiB per file, 256 open files. The specification's 2 GiB address space is not possible: QEMU 8.2.2 reserves 4 GiB for a 32-bit guest and fails with 2 and 4 GiB (measured; starts with 6 GiB) |
| Time | wall-clock limit per guest run, default 20 s (`--timeout`) |
| Environment | cleared; `PATH`, `HOME=/tmp`, `TMPDIR=/tmp`, `TZ=UTC`, `LANG=C`, the shim's variables (removed from the guest's environment with QEMU's `-U`) |

## Legal and ethical use
- Analyse only firmware you are allowed to examine. Licence terms and anti-circumvention
  law differ by country; Rollover does not decrypt or bypass protection.
- Everything runs locally and offline.
- Coordinated disclosure: findings in third-party products should go to the vendor first.
