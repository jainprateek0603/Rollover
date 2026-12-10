# Status

Last updated: 2026-12-10, end of milestone **M4 - Dynamic confirmation (v0.4)** (branch
`m4-dynamic-confirmation`).

## Done in M4

- **Spike first** ([SPIKE-QEMU-TIME.md](SPIKE-QEMU-TIME.md)): qemu-user 8.2.2
  (Ubuntu 24.04, dynamically linked), host-side shim
  [`shim/rollover-timeshim.c`](../shim/rollover-timeshim.c), guest probe
  [`corpus/spike/timepaths.c`](../corpus/spike/timepaths.c) run by
  [`corpus/spike/run.py`](../corpus/spike/run.py) in bubblewrap, on 14 builds (arm,
  i386, mips32 LE/BE; glibc 2.39, musl 1.2.5/1.1.24, uClibc-ng 1.0.50/1.0.43; 32- and
  64-bit `time_t`), each without the shim, before and after 2038. Covered: every guest
  `time`, `gettimeofday`, `clock_gettime`(64), `adjtimex`/`clock_adjtime` read, clock
  set (`settimeofday`, `clock_settime`, `ADJ_SETOFFSET`), slews, absolute
  `timerfd_settime`/`timer_settime`. Not covered: absolute `clock_nanosleep` (14/14
  blocked), glibc absolute futex waits (8/8 blocked), message-queue deadlines, kernel
  "now" file times (14/14 host time). **Decision D8 accepted**; full-system fallback
  documented, not built.
- **Execution sandbox** (`rollover-sandbox`): classic-BPF seccomp deny-list passed to
  bubblewrap (`--seccomp FD`; x86-64 and AArch64), `setpriv` to uid 65534 outside when
  running as root (process limit then applies), separate stderr, working directory per
  job. `Confirmer::new` refuses unless a test run with all settings succeeds and
  `date -u -s @now` inside fails.
- **`rollover-emu`** (new crate): QEMU chosen from the ELF header, root copied without
  following links, tool lookup inside the root (BusyBox applets), shim embedded at build
  time, probes `epoch`, `clock`, `filetime`, `ntp`, `bin:PATH` (each with a control run
  before the rollover), fake NTP server in era 1 (`rollover __ntp-serve`, inside the
  sandbox on port 12300), `-strace` parsing (time32/time64 counts, `Unknown syscall 4xx`
  mapped), shim log parsing.
- **CLI**: `rollover confirm ROOTFS --probe ... [--at] [--qemu-dir] [--timeout]
  [--format text|json] [-o]` (exit 1 on a failed probe, 3 without sandbox or shim);
  `rollover scan --evidence FILE` merges results (RO-DYN finding for a failure,
  `dynamic` evidence for a pass, `report.dynamic`). Schema `rollover.confirm/1`; report
  schema regenerated.
- **Rules** RO-DYN-001..005 with failure mode, remediation and limits.
- **Clock protection** (THREAT-MODEL T15, after the incident below): the shim answers
  every clock set and adjust call itself (also `adjtimex` reads) and never forwards them;
  the filter denies `settimeofday`, `clock_settime`, `adjtimex`, `clock_adjtime`.
- **Escape test suite** (`crates/rollover-emu/tests/escape.rs`, 8 tests): host files
  (canary, `/etc/shadow`, `/etc/hostname`, `/root`, `/proc/1/root`, `..`), writes
  outside the root, network (host loopback listener, internet TCP and UDP), `unshare`,
  `mount`, `chroot`, `ptrace`, fork bomb, guest clock changes under QEMU and natively.
  The same guest program run under qemu-user without the sandbox reads the canary and
  `/etc/shadow` (control).
- **Corpus**: `corpus/dynprobe/minibox.c` (date/touch/stat/ntpd, era-aware and naive NTP
  client), `corpus/fetch-busybox.py` (Ubuntu 22.04/24.04 static BusyBox, armhf and
  i386, pinned SHA-256), `corpus/evaluate-dynamic.py`; CI job `confirm`; fuzz target
  `confirm_logs`.
- Docs: ARCHITECTURE (status, crates, 11, 12, new 12.1, D8), THREAT-MODEL (T8, T10, T11,
  new T15, confirm sandbox as built), RULES, rule reference, RESEARCH (4, 2.3, 12),
  README, corpus README, CHANGELOG. Version `0.4.0`. `main` (d1a32ca) merged into the
  branch (a rebase needs a force push, which this session's tool policy refused).

## Incident during the spike

Twice the guest probe ran as root under qemu-user outside a sandbox; its
`settimeofday`/`clock_settime` calls set this machine's clock (to 2033, then
2036-07-18), which broke TLS to remote services and ended the session twice. Fixed by:
the probe sets the clock only with `--set` (passed only inside bubblewrap), the shim
never forwards clock changes, the seccomp filter denies them, `confirm` checks before
running, and tests cover both paths (THREAT-MODEL T15). The host clock was checked with
`date -u` after the probe batches since.

## Acceptance criteria (PLAN.md M4)

| Criterion | Result |
|---|---|
| Probes give the expected pass/fail for corpus binaries on arm, mips and i386 for each libc / `_TIME_BITS` combination | **met: 82 probe results, 0 mismatches** (`corpus/evaluate-dynamic.py`). 14 builds x {epoch, clock, filetime, ntp} + 14 naive-NTP builds: 64-bit `time_t` pass epoch/clock/filetime, 32-bit fail (glibc: `invalid date` / `EOVERFLOW`; musl 1.1.24 and uClibc-ng 1.0.43: clock wraps to -2147483626); era-aware NTP passes 14/14; naive NTP fails with 64-bit `time_t` (sets -2208902400 = 1900) and passes by wrap-around with 32-bit. uClibc-ng 1.0.50 time64 (Bootlin 2024.05-1, armv7 and mips32el): control runs fail because the C library returns nanoseconds in the upper half of `tv_sec` (spike finding), so clock, filetime and naive NTP are `inconclusive` as expected; epoch passes. Real BusyBox: Ubuntu 22.04 armhf, 22.04 i386, 24.04 i386 fail epoch/clock/filetime; Ubuntu 24.04 armhf (64-bit `time_t`) passes epoch and clock and fails filetime because its `stat -c %Y` prints the stored 2147483700 as -2147483596 (`date -r` reads it correctly). Evidence merge: a failed epoch probe becomes RO-DYN-001 in `rollover scan --evidence`. Average 0.44 s per probe (max 0.85 s). |
| The sandbox escape suite passes | **met**: 8/8 escape tests and 14/14 sandbox tests with `ROLLOVER_REQUIRE_SANDBOX=1`, as root; seccomp tests compare against a run without the filter (where `unshare` and `ptrace` work). |
| The spike report lists covered and uncovered QEMU paths | **met**: [SPIKE-QEMU-TIME.md](SPIKE-QEMU-TIME.md), with QEMU source references, per-build tables and the decision. |

## Local CI results

GitHub Actions still cannot start jobs (account billing). Every job of
`.github/workflows/ci.yml`, including the new `confirm` job, was run locally on
2026-12-10 on commit 058d9c6 (956151c then fixed the shim-log parser bug the `confirm_logs`
fuzz target found, and `rollover-emu` tests, clippy, fmt and that fuzz target were rerun on
it; later commits change only docs), Ubuntu 24.04 container
(running as root), 4 CPUs, Rust 1.97 stable, 1.85, nightly; `RUSTFLAGS=-D warnings`.

| CI job | Command(s) | Result |
|---|---|---|
| fmt | `cargo fmt --all --check` | pass |
| clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| test | `cargo test --workspace --locked`; `cargo run --locked -p rollover-cli -- --version`; `python3 tools/check-deps.py` | pass: 159 tests; `rollover 0.4.0`; dependency rules ok (11 crates) |
| msrv | `cargo +1.85 check --workspace --all-targets --locked` | pass |
| deny | `cargo deny --locked check advisories bans licenses sources` (0.22.3) | pass (duplicate-version warnings as in M3) |
| audit | `cargo audit --deny warnings` (0.23.0, 1,640 advisories) | pass, 82 crates |
| corpus | `gen-expected.py --check`; `build.py` for the CI subset; `verify.py`; release build; `evaluate.py`; `cargo test -p rollover-elf --test corpus` | pass: 1,228 objects checked, 0 mismatches (all 12 built toolchains); all 9 criteria ok, precision/recall 1.0; corpus test ok |
| kb-reproducible | `python3 tools/kbgen.py -o OUT`; `diff -u data/time-symbols.toml OUT` | pass |
| perf | `synth-tree`; `rollover scan --jobs 4` | pass: 2,287 ms and 2,262 ms (limit 10,000) |
| fuzz | `cargo +nightly fuzz run -O T -- -max_total_time=60 -rss_limit_mb=2048 -timeout=10` | pass after the fix: elf_facts 1.80 M runs, dynamic_segment 3.26 M, saferoot_resolver 2.12 M, loader_config 0.72 M, image_facts 2.07 M, confirm_logs 1.49 M (the first confirm_logs run crashed on `rollover-shim pid=N` without an event: empty kind; fixed in 956151c, regression line added to the unit test) |
| unpack | `ROLLOVER_REQUIRE_SANDBOX=1 ROLLOVER_REQUIRE_UNBLOB=1 cargo test --locked -p rollover-sandbox -p rollover-image -p rollover-unpack -p rollover-cli`; `corpus/firmware.py`; `corpus/evaluate-firmware.py` | pass: 70 tests, none skipped; M3 criteria all met (synthetic images; bombs inside limits) |
| confirm (new) | `cc -Wall -Wextra -Werror` on the shim; `ROLLOVER_REQUIRE_SANDBOX=1 cargo test --locked -p rollover-sandbox -p rollover-emu -p rollover-cli`; `fetch-toolchains.py`; `fetch-busybox.py`; release build; `corpus/evaluate-dynamic.py`; `corpus/spike/run.py` | pass: shim builds warning-free; 52 tests (8 escape, 14 sandbox, 12 CLI, ...); 82 probe results, 0 mismatches; spike 42 runs, tables in SPIKE-QEMU-TIME.md |

All runs were as root, so `drop_root` and the setuid-free `setpriv` path were exercised;
the host clock (`date -u`) was unchanged after every batch.

## Environment notes for this session

- qemu-user 1:8.2.2+ds-0ubuntu1.20, bubblewrap 0.9.0, cross compilers and unblob as in
  M3; Bootlin toolchains fetched with their pinned checksums. `downloads.openwrt.org`
  and `deb.debian.org` are blocked; Ubuntu archive and ports mirrors are reachable.
- The Ubuntu BusyBox builds have no `ntpd` applet, so the `ntp` probe was evaluated on
  the corpus `minibox` only.
- The machine rebooted once during the local CI run; the interrupted jobs were rerun.

## Open issues

1. **Real OpenWrt images not tested** (M3 open issue 1; network policy), and the `ntp`
   probe has not run against a real BusyBox `ntpd` (no build with that applet
   available here): BusyBox before 1.37.0 is expected to fail it (RESEARCH 8).
2. **Uncovered QEMU paths**: absolute `clock_nanosleep`/futex/message-queue deadlines
   and kernel timestamps are not shifted; programs that wait on absolute
   `CLOCK_REALTIME` deadlines hang until the wall-clock limit (`inconclusive`).
   Full-system emulation is not built.
3. **Probe tools**: only `date`, `touch`, `stat`, `ntpd` with BusyBox/coreutils syntax;
   `ntpd` must accept `-p HOST:PORT` (BusyBox does); other NTP clients (ntpclient,
   chrony, systemd-timesyncd) are not supported. Probes run the root's tools, not every
   object; dynamic evidence attaches to the probed program only.
4. **Dynamic evidence can be forged** by hostile firmware (outputs and logs come from
   inside the sandbox; T8); a pass never removes a static finding.
5. **Execution sandbox needs x86-64 or AArch64 hosts** (seccomp tables) and a
   dynamically linked QEMU for clock-shift probes; `RLIMIT_AS` is 8 GiB because QEMU
   reserves 4 GiB for 32-bit guests.
6. **uClibc-ng 1.0.50 time64 toolchains** used by the corpus return wrong times (C
   library issue with 4.19 kernel headers, measured under QEMU only, not on hardware).
7. The M3 open issues 2-9 remain (one root per run, polled watchdog, no seccomp in the
   unpack sandbox, kernel word size, component versions from strings, file systems
   inside a root, non-reproducible synthetic images, M2 leftovers); `loader_config`,
   `image_facts` and now `confirm_logs` need their 1-hour fuzz runs before v1.0.

## Next step

Merge `m4-dynamic-confirmation` into `main` (on the local results above while Actions
cannot start jobs), then start **M5 - Heuristics (v0.5)** on branch `m5-heuristics` in a
fresh session from `main` (docs/PLAN.md M5): static libc fingerprints, the Capstone
syscall-number scan for ARM, MIPS, i386, PPC and RISC-V (in the new `rollover-heur`
crate, D9), uClibc-ng library state (research item 2; the M4 finding about uClibc-ng
1.0.50 time64 with old kernel headers belongs here), the truncation detector for x86-64
and AArch64, NTP constants (RO-NTP-002), GPS consumers (RO-GPS-001) and the DWARF assist
for RO-LIB-002. Done when static corpus probes reach precision >= 0.95 for "likely
time32" with the unknown rate reported and no Tier 1 regression. If network access
allows, first close open issue 1 (real OpenWrt images with `corpus/openwrt.py`, and a
BusyBox with `ntpd` for the `ntp` probe).
