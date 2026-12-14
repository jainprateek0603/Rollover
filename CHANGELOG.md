# Changelog

## 1.0.0 - 2026-12-14 (milestone M6, release)

- **Verified on real firmware**: `corpus/openwrt.py --require` on the OpenWrt 21.02.7 and
  22.03.5 `armvirt/32` root file system images (SHA-256 checked against the release
  `sha256sums`) meets the M3 acceptance criteria: 21.02.7 is a musl userland without
  time64 (RO-LIB-001, 55 time32 objects, 0 time64), 22.03.5 a time64 musl userland (0
  time32, 59 time64), and `rollover diff` lists 46 objects whose time ABI changed.
- **Fix: start-up wrappers are no longer C libraries.** A library that needs a C library
  is never reported as one; OpenWrt 22.03's procd `libpreload-seccomp.so` and
  `libpreload-trace.so` (which define `__libc_start_main` and `__uClibc_main`) were
  reported as two uClibc-ng instances.
- **Fix: musl's legacy `dlsym` in time64 builds.** On musl, a legacy `dlsym` import next
  to time64 imports no longer makes an object `mixed` (RO-ABI-006, RO-ABI-007): musl's
  `<dlfcn.h>` redirects `dlsym` only when an earlier header set `_REDIR_TIME64`
  (RESEARCH.md 2.2). OpenWrt 22.03's `rpcd` and `uhttpd` are now `time64`. A `dlsym`
  lookup of a legacy time name is still RO-ABI-010.
- **Fix: the unpack watchdog overshoot is bounded.** The sandbox watchdog measured the
  output every 100 ms, so a fast extractor could write far past the entry limit (up to
  12,846 entries for a limit of 5,000 on the 20,200-entry SquashFS bomb). It now polls
  every 2-100 ms, depending on the cost of a measurement and the growth rate toward the
  limit: 5,157-5,967 entries in ten runs. `corpus/evaluate-firmware.py` allows 1.5 times
  the entry limit (was twice).
- Release decisions (docs/STATUS.md "Version decision"): the owner accepts the internal
  security review (docs/SECURITY-REVIEW.md) and the contained Capstone advisory (SR-04,
  SR-04a; no `capstone-sys` release bundles Capstone >= 5.0.7) for 1.0.0; hosted CI is
  pending the owner's GitHub billing fix, every CI job was run locally.

## 1.0.0-rc.1 - 2026-12-12 (milestone M6, release candidate)

- **Heuristic stage in worker processes by default** (THREAT-MODEL T16, decision D12):
  `rollover __heur-worker` processes started from the same executable, each in the
  bubblewrap sandbox with the seccomp deny-list when bubblewrap works, else as plain
  processes with their own limits and a warning. A worker that crashes, hangs past
  `--isolate-timeout` (300 s per file) or answers garbage is replaced and the file gets
  a note instead of heuristic facts. `--isolate` requires the sandbox (exit 3 without
  it), `--no-isolate` runs the stage in-process. Reports are byte-identical in every
  mode. Reason: Capstone 5.0.6 advisory CVE-2025-68114 (SECURITY-REVIEW SR-04).
- New `rollover_sandbox::Sandbox::spawn_piped` for long-lived sandboxed workers.
- **Security review** (docs/SECURITY-REVIEW.md): `confirm` no longer reads guest output
  or QEMU logs through symbolic links the guest planted in its work directory (SR-01,
  host file disclosure into the report); chunk files and unblob logs are never read
  through symbolic links (SR-02, SR-03); the unpack sandbox now installs the seccomp
  deny-list on x86-64 and AArch64 hosts (SR-05).
- **Release builds**: `tools/release.py` builds static musl binaries for x86-64 and
  AArch64 with pinned Rust 1.97.0 and Bootlin musl toolchains, reproducibly (`--verify`
  builds twice and compares), with archives, `SHA256SUMS` and `provenance.json`;
  docs/RELEASING.md is the release checklist.
- **Documentation**: manual page `docs/rollover.1` (a test checks that it names every
  option and the version), user guide `docs/USER-GUIDE.md`, README with real example
  output, architecture 14.2 (workers), decisions D12 and D13, threat model at v1.0.
- Research items 4-6 answered from source (RESEARCH.md 6, 8, 12): lwIP SNTP and
  ntpdate/sntp handle the NTP era; glibc >= 2.28 and uClibc-ng read slim TZif files;
  glibc utmp/lastlog seconds are `int32_t` up to 2.39 and `__uint32_t` from 2.40 on the
  `__WORDSIZE_TIME64_COMPAT32` ABIs. ntpclient and musl's TZif reader stay open (sources
  not reachable). RO-UTMP-001 is now documented as future work.
- `HeurFacts` deserialises with defaults for omitted fields (`#[serde(default)]`); the
  JSON Schema marks those fields' defaults.
- One-hour fuzz runs for `loader_config`, `image_facts`, `confirm_logs`, `heur_scan` and
  `dwarf_summary` (every target has now had one).

## 0.5.0 (milestone M5, heuristics)

- New crate `rollover-heur`, the only one that links Capstone (decision D9 accepted):
  syscall-number scan for ARM (ARM and Thumb, including glibc's `__libc_do_syscall`
  helper), AArch64, MIPS o32/n32/n64, i386, x86-64, PowerPC and RISC-V; C library
  markers of static binaries; direct calls to legacy and time64 glibc functions from a
  symbol table; the width of `time_t` from `difftime`; NTP constants (32-bit word,
  instruction pair, double); truncation of `time()`/`mktime()` results on x86-64 and
  AArch64. `rollover-analysis` reaches it through the new `Heuristics` trait;
  `rollover scan --no-heuristics` turns the stage off.
- Static binaries are classified from the heuristic facts (time32, time64, mixed,
  none-observed, or unknown with reason `static-undecided` / `uclibc-time64-state`);
  rules RO-HEU-001 (likely time32), RO-HEU-002 (evidence), RO-HEU-003 (C++ library code
  with 32-bit time in a time64 binary), RO-HEU-004 (truncation). The report has a new
  `heuristics` field per object.
- uClibc-ng `UCLIBC_USE_TIME64` state from the library (time64 system calls, `difftime`,
  the `time` system call; research item 2); RO-LIB-004 for a time64 build without time64
  system calls (kernel headers < 5.1). RO-LIB-001 from a heuristic state has Medium
  confidence.
- RO-NTP-002 (NTP offset without known era handling; clients with era handling read from
  their source are skipped, systemd-timesyncd gets Medium confidence) and RO-GPS-001
  (gpsd, ts2phc, NTP reference clocks for gpsd and NMEA).
- DWARF assist for RO-LIB-002 (gimli in `rollover-elf`): Medium confidence when a bound
  function passes `time_t`, `struct timespec`, `struct timeval`, `struct stat`, ...; risk
  Info when the library describes every bound function and none does.
- Knowledge base 2026.12.3: `data/syscalls.toml` (time-related system calls per ABI,
  generated by `tools/sysgen.py` from the Linux v6.12 tables and checked in the
  `kb-reproducible` job), NTP constants, GPS time consumers and NTP clients in
  `data/timeline.toml`; `kb list`/`kb show` cover them.
- Corpus: `corpus/evaluate-heuristics.py` (M5 acceptance), `corpus/heur/` (truncation
  probes, libmix/libplain pairs with debug information), `corpus/fetch-timeclients.py`
  (real Ubuntu armhf NTP/GPS clients); `corpus/evaluate.py` runs with
  `--no-heuristics`. CI job `heuristics`; fuzz targets `heur_scan` and `dwarf_summary`.
- Findings while measuring: static glibc >= 2.31 contains both time code paths, so only a
  symbol table decides; the toolchains' libstdc++.a uses 32-bit `time_t` even in time64
  programs (`std::chrono`); 1024 weeks in seconds occurs in every static glibc binary;
  systemd-timesyncd (v255 and `main`) rejects NTP replies in era 1 according to its
  source; Ubuntu 24.04's armhf OpenNTPD package still uses 32-bit `time_t`.

## 0.4.0 (milestone M4, dynamic confirmation)

- Spike (docs/SPIKE-QEMU-TIME.md): measured which guest time paths of qemu-user 8.2.2
  reach host C library calls on arm, i386 and mips for glibc, musl and uClibc-ng with
  32- and 64-bit `time_t` (14 builds). Every wall-clock read and set does; absolute
  `clock_nanosleep` and futex deadlines and kernel timestamps do not. Decision D8
  (host-side clock shim) accepted.
- `shim/rollover-timeshim.c`: `LD_PRELOAD` library for the host-side QEMU that shifts
  `CLOCK_REALTIME` (and `_COARSE`, `_ALARM`, `TAI`) reads, turns `settimeofday`,
  `clock_settime` and `adjtimex`/`clock_adjtime` with `ADJ_SETOFFSET` into logged
  changes of a shared virtual clock, logs slews, and translates absolute
  `timer_settime`/`timerfd_settime` deadlines. Built and embedded by `rollover-emu`.
- `rollover confirm ROOTFS --probe epoch|clock|filetime|ntp|bin:PATH`: runs the root's
  own tools under qemu-user in the execution sandbox, each probe with a control run
  before the rollover; fake NTP server in era 1 for the `ntp` probe; `-strace` counts of
  time32/time64 guest calls; text and JSON (`rollover.confirm/1`) output; exit status 1
  when a probe fails, 3 when the sandbox or the shim is unavailable.
- `rollover scan --evidence FILE`: failed probes become RO-DYN-001..005 findings, passed
  probes add `dynamic` evidence to the matching findings (never removing them); the
  report lists the probes (`dynamic`).
- New crate `rollover-emu` (QEMU selection from the ELF header, root copy without
  following links, tool lookup inside the root, probes, strace and shim log parsers,
  NTP server). `rollover-sandbox`: seccomp deny-list for execution jobs (classic BPF,
  x86-64 and AArch64), separate standard error, working directory per job, and
  `setpriv` to uid 65534 when Rollover runs as root so that the process limit applies.
- Rules RO-DYN-001..005 with failure mode, remediation and limits.
- Escape test suite (host files, writes outside the root, network, privileged calls,
  fork bomb); CI job `confirm`; fuzz target `confirm_logs`.
- Corpus: `corpus/dynprobe/minibox.c`, `corpus/fetch-busybox.py` (Ubuntu BusyBox for
  armhf and i386), `corpus/evaluate-dynamic.py` (M4 acceptance), `corpus/spike/`.
- Findings while measuring: QEMU 8.2.2 applies `-L` to `utimensat` but not to `statx`;
  it prints some time64 calls as `Unknown syscall 4xx`; it needs at least 6 GiB of
  address space for a 32-bit guest. The Bootlin 2024.05-1 uClibc-ng 1.0.50 time64
  toolchains (kernel headers 4.19) return the nanoseconds in the upper half of `tv_sec`.
  BusyBox 1.36.1 `stat -c %Y` on Ubuntu 24.04 armhf prints a 2038 file time wrapped.

## 0.3.0 (milestone M3, firmware images)

- Firmware images: `rollover scan IMAGE` unpacks any non-ELF file with unblob inside a
  bubblewrap sandbox (new crate `rollover-sandbox`: user, PID, network, IPC, UTS and
  cgroup namespaces, uid 65534, no capabilities, minimal read-only host view, read-only
  sandbox root, one writable work directory, size-limited `/tmp`, cleared environment,
  per-process rlimits via `prlimit`, and a watchdog for wall-clock time, output size and
  entry count). Rollover refuses to unpack when the sandbox cannot be created.
- New crate `rollover-unpack`: unblob invocation, chunk report parsing (chunks, unknown
  stretches, problems), extraction status (`complete`, `partial`, `failed`, `limit`),
  root-file-system discovery without following links, kernel banners and embedded
  configurations outside the roots, superblocks at chunk offsets. Directories unblob
  creates inside a root for files with appended data are moved aside before the
  analysis.
- New crate `rollover-image`: kernel version banner and compiler triplet, embedded
  configuration (`IKCFG_ST`), ext2/3/4, XFS and SquashFS superblocks, TZif version,
  BusyBox banner and applet table, gpsd and mke2fs version strings. New fuzz target
  `image_facts`.
- Rules RO-KRN-003, RO-FS-001..004, RO-TZ-001, RO-NTP-001, RO-GPS-002 (Medium
  confidence: the gpsd version comes from a string); RO-KRN-001/002 also use kernel
  banners whose word size is known. Component facts in `data/timeline.toml`
  (`[[component]]`, KB 2026.12.2).
- `--rootfs DIR` selects the root file system (inside a directory or an image),
  `--work-dir DIR` keeps the extraction; `rollover unpack IMAGE -o DIR`;
  `rollover diff OLD.json NEW.json`; `--format sarif` (SARIF 2.1.0); `[unpack]` section
  in `rollover.toml`.
- Report: `input.kind = image`, `input.rootfs`, `image` section, `system.components`,
  `system.zoneinfo`, `file-system` and `component` evidence; text and HTML show them.
- Fix: distribution baselines compare a release within its series (OpenWrt 21.02.7 is
  21.02, so RO-BASE-001 now fires for it).
- Corpus: `corpus/firmware.py` builds synthetic OpenWrt-like images (musl 1.1.24 vs
  1.2.5, armv7) and `corpus/evaluate-firmware.py` checks the M3 criteria (upgrade pair,
  four extraction bombs); new CI job `unpack`.

## 0.2.0 (milestone M2, linking and reports)

- Linking model: each dynamic object is loaded in its own scope through the search rules
  of its C library (`DT_RPATH`, `DT_RUNPATH`, `/etc/ld.so.conf` with includes,
  `/etc/ld-musl-<arch>.path`, default and multiarch directories, `$ORIGIN`, `$LIB`),
  resolved inside the root through the walk snapshot. Imports bind to the first
  definition in load order with a matching symbol version. The JSON report gains a
  `link` section per object (resolved `DT_NEEDED` entries and how each was found, the
  bound C library, unresolved symbols, missing symbol versions).
- Objects bind to the C library their search finds; every C library file is listed as
  an instance with its ABI and the number of objects bound to it (v0.1 chose one per
  C library and ABI). RO-ABI-012 judges the guarded fallback against the bound library.
  Imports bound to libraries outside the C library no longer count for the time ABI.
- New rules RO-LIB-002 (mixed-ABI edge between a time32 and a time64 object) and
  RO-LIB-003 (inherited exposure from a library with High findings).
- HTML report (`--format html`): one self-contained file, askama auto-escaping, CSP
  `default-src 'none'`, no JavaScript; snapshot tests with hostile file names.
- `--config rollover.toml`: limits, report options and suppressions (rule, optional path
  glob, mandatory reason). Suppressed findings stay in the reports and no longer count
  towards status, summary and exit status; the report lists each suppression with its
  match count. Example: `rollover.toml.example`.
- JSON Schema of the report in `schema/report.schema.json`, generated from the model
  (`rollover schema`); a test keeps it in sync and the CLI tests validate reports
  against it.
- `rollover rules [--format text|markdown|json]`; `docs/rule-reference.md` is generated
  from the rule metadata.
- `--reproducible` output checked to be byte-identical across runs and thread counts
  (CLI tests and `corpus/evaluate.py`).
- `corpus/evaluate.py` checks the M2 criteria: libmix pairs in both directions,
  reproducible JSON, HTML for every staged root file system. The synthetic performance
  tree links every program against a C library and shared libraries.
- New fuzz target `loader_config` (ld.so.conf and musl path parsers, glob matcher).

## 0.1.0 (milestone M1, static core)

First usable release: static analysis of a root file system directory or a single ELF file.

- `rollover scan` with text and JSON (`rollover.report/1`) output, `--fail-on`, `--jobs`,
  `--max-file-size`, `--kb`, `--reproducible`; exit codes 0/1/2/3.
- `rollover explain <RULE-ID>` for every rule of docs/RULES.md; `rollover kb list | show |
  verify`.
- Safe file access: lexical resolution inside the root, `openat2(RESOLVE_IN_ROOT)` on
  Linux, regular files only, no link following, walk limits, hard-link and content
  deduplication, per-file panic isolation.
- ELF facts from the dynamic segment, including symbol versions without section headers
  (`sstrip`), Go build information, Rust markers and strings of interest.
- C library identification (glibc, musl, uClibc-ng, Bionic) with version and time64
  capability; distribution from os-release, OpenWrt and Android files; kernel version
  from module `vermagic`.
- Per-object time ABI and the rules RO-ABI-001..012, RO-LIB-001, RO-RT-001/002,
  RO-KRN-001/002, RO-BASE-001, RO-META-001/002.
- Knowledge base: new `data/timeline.toml` (C library, kernel, distribution and Go facts
  with sources); all files validated on load.
- Corpus: Bootlin toolchains pinned (MIPS, PowerPC, RISC-V, AArch64, arm soft-float, musl
  1.1.24/1.2.5, uClibc-ng 1.0.43/1.0.50); `corpus/evaluate.py` checks the M1 acceptance
  criteria in CI.
- Fuzz targets for the ELF parser, the dynamic-segment reader and the SafeRoot resolver.
