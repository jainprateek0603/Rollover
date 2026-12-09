# Threat model

Rollover processes firmware from vendors it does not trust and, in v2, executes code taken
from it. This document lists what must be protected, from whom, and how.

## Assets
1. The analyst's machine: files, credentials, network position.
2. Integrity of results: a report must not be silently wrong or forged by the input.
3. Confidentiality of the firmware and of the report (images can contain keys and
   customer data).

## Adversary
A crafted firmware image or root file system: malformed binaries, hostile file names,
symlink tricks, archive bombs, and (v2) programs that try to escape when run. Assume the
author knows Rollover's source code.

## Trust boundaries
```
[ input bytes ] --(B1: parsing)--> [ Rollover process ] --(B2: report)--> [ browser / CI ]
                                        |
                       (B3: v2 extraction / execution in sandbox)
                                        v
                               [ unblob, qemu-user, firmware code ]
```

## Threats and mitigations

| ID | Threat | Boundary | Mitigation | Verified by |
|---|---|---|---|---|
| T1 | Malformed ELF crashes or hangs the parser | B1 | Rust, `#![forbid(unsafe_code)]`; size/count limits checked before allocating; per-file panic isolation (`catch_unwind`); optional `--isolate` worker process per file for corpora known to be hostile (planned, not in v0.1) | cargo-fuzz targets in CI; corpus of truncated/mutated ELF |
| T2 | Huge counts in headers cause memory exhaustion (aborts are not caught by `catch_unwind`) | B1 | All counts bounded by file size and fixed caps; zero-copy reads where possible | fuzzing with RSS limit |
| T3 | Symlink escapes (`lib/libc.so.6 -> /etc/shadow`, `..` chains) make Rollover read host files | B1 | Walker never follows links; every lookup resolves inside the root (`openat2(RESOLVE_IN_ROOT)` on Linux >= 5.6, user-space resolver with depth limit elsewhere); absolute targets are re-rooted; the library search (v0.2) resolves every candidate path, `$ORIGIN` included, in the walk snapshot with the same resolver and opens nothing new except `ld.so.conf` files and musl path files, through SafeRoot | property tests on random link graphs; regression fixtures |
| T4 | FIFOs, devices, sockets block or misbehave when opened | B1 | Open only after `lstat` says regular file; `O_NOFOLLOW`, `O_NONBLOCK`, re-check with `fstat` | fixtures with special files |
| T5 | Sparse or enormous files exhaust time or disk | B1 | `--max-file-size`; read headers lazily; never copy input in static mode; loader configuration files capped at 1 MiB each and 256 files (include loops read each file once); glob matching of `include` patterns is linear dynamic programming, patterns over 1 KiB match nothing; load scopes capped at 4,096 objects | tests; `loader_config` fuzz target |
| T6 | File names with markup or control characters inject into HTML or terminals | B2 | Auto-escaping templates, no raw HTML from input, CSP `default-src 'none'`, no JavaScript; terminal output strips control characters | snapshot tests with hostile names |
| T7 | Non-UTF-8 names break JSON or hide files | B2 | Paths kept as bytes; JSON carries lossy text plus base64 | tests |
| T8 | Input forges results (e.g. fake version strings to look fixed) | B1 | Version strings are Medium/Low confidence unless backed by symbols; evidence shown verbatim so humans can judge; dynamic probes can contradict | rule tests |
| T9 | Extraction bombs and extractor exploits (unblob calls many third-party tools) | B3 | unblob runs inside Rollover's sandbox (v0.3, below): no network, minimal read-only host view, one writable work directory, uid 65534 without capabilities; a watchdog stops the sandbox at the wall-clock, output-size and entry-count limits, `RLIMIT_FSIZE` caps every file; Rollover refuses to unpack when the sandbox cannot be created; extracted symlinks are never followed (unblob also rewrites absolute links and removes escaping ones); the chunk report is read with a size cap | `crates/rollover-sandbox/tests` (network, host files, read-only binds, environment, wall clock kills every process, file and byte floods, per-file size, process limit); `crates/rollover-unpack/tests/unblob.rs` (malicious symlinks, 2 GiB gzip bomb, 20,200-entry SquashFS, nested gzip); `corpus/evaluate-firmware.py` (four bombs against the configured limits) |
| T10 | Firmware code escapes during `confirm` (qemu-user forwards syscalls to the host kernel) | B3 | bubblewrap: new user/mount/PID/IPC/UTS/net namespaces, loopback only, throwaway rootfs copy, read-only host binaries, no home directory, scrubbed environment, seccomp deny-list (`ptrace`, `mount`, `bpf`, `kexec_*`, `keyctl`, `add_key`, `perf_event_open`, `userfaultfd`, ...), rlimits, timeouts, process-group kill. Refuse to run if the sandbox cannot be created. | escape test suite (attempts to read host files, open sockets, fork-bomb) |
| T11 | Probe processes never terminate | B3 | wall-clock timeout per probe; results "inconclusive" | tests |
| T12 | Dependency compromise in Rollover itself | build | `Cargo.lock` committed; `cargo deny` (licenses, advisories, sources) and `cargo audit` in CI; minimal dependencies; release artefacts with checksums and build provenance | CI |
| T13 | Secrets from firmware leak through reports or logs | B2 | Reports contain only paths, symbols, versions and matched constants, never file contents; logs never print contents; no network, no telemetry; the temporary extraction directory is created with mode 0700 and removed after the run (`--work-dir` keeps it where the analyst says) | review, tests |
| T14 | The input supplies its own configuration (suppressions that hide findings) | B1 | `rollover.toml` is read only from `--config`, never from the scanned tree; suppressed findings stay in every report with their reason, and the report lists each suppression with its match count | CLI tests |

## Sandbox for unpacking (v0.3, as built)

| Setting | Value |
|---|---|
| Namespaces | user, mount, pid, ipc, uts, net (loopback only), cgroup where the kernel allows it |
| Identity | uid and gid 65534 inside, every capability dropped, new session, `no_new_privs` (set by bubblewrap) |
| Host view | read-only: `/usr`, `/bin`, `/sbin`, `/lib*` (symlinks recreated), `/etc/ld.so.cache`, `/etc/alternatives`, the unblob installation, the input image at `/in/image`; nothing else of `/etc`, no home directories; fresh `/proc`, minimal `/dev`; the sandbox root read-only |
| Writable | the work directory (`/out`) and a private `/tmp` tmpfs (512 MiB) |
| Limits per process | `RLIMIT_FSIZE` 1 GiB, `RLIMIT_CPU` 600 s, `RLIMIT_AS` 4 GiB, `RLIMIT_NOFILE` 1,024, `RLIMIT_NPROC` 256 (not applied by the kernel when Rollover runs as root) |
| Limits per run | wall clock 600 s, output 4 GiB, 200,000 entries; polled every 100 ms, so a fast writer can overshoot by one interval's output |
| Environment | cleared; `PATH`, `HOME=/tmp`, `TMPDIR=/tmp`, `LANG=C.UTF-8`, `TZ=UTC` |
| Not yet | seccomp filter (with the execution sandbox in M4) |

All limits are set in `[unpack]` of `rollover.toml`. The process running Rollover owns
the extracted files; as root, the sandbox user maps to root outside, which is why the
host view is kept minimal rather than relying on file permissions.

## Sandbox specification (v2, for `confirm`)

| Setting | Value |
|---|---|
| Namespaces | user, mount, pid, ipc, uts, net (loopback only), cgroup |
| Root file system | private copy of the analysed root; host `qemu-<arch>`, shim and probe helpers bound read-only |
| Writable | private `/tmp` with size limit |
| Capabilities | none, except `CAP_NET_BIND_SERVICE` inside the namespace for the fake NTP server |
| Limits | CPU 30 s, address space 2 GiB, 64 processes, 64 MiB file size, 256 open files (defaults, configurable) |
| Time | wall-clock timeout per probe (default 20 s) |
| Environment | cleared; only `PATH`, `TZ=UTC`, `LANG=C` and probe variables |

## Legal and ethical use
- Analyse only firmware you are allowed to examine. Licence terms and anti-circumvention
  law differ by country; Rollover does not decrypt or bypass protection.
- Everything runs locally and offline.
- Coordinated disclosure: findings in third-party products should go to the vendor first.
