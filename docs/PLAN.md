# Delivery plan

Each milestone ships something usable on its own. Effort is in focused person-weeks for
one developer; calendar time depends on availability.

## Milestones

| M | Release | Scope | Effort |
|---|---|---|---|
| M0 | - | Foundations: workspace skeleton, CI, KB tooling, corpus tooling | 1 wk |
| M1 | v0.1 | Static core: rootfs/ELF scan, libc and ABI detection, per-object time ABI, JSON + text | 4-5 wk |
| M2 | v0.2 | Linking graph, mixed-ABI findings, HTML report, config and suppressions | 3 wk |
| M3 | v0.3 | Firmware images: sandboxed unblob, rootfs discovery, kernel, file systems, TZif, components, diff, SARIF | 3-4 wk |
| M4 | v0.4 | Dynamic confirmation: spike, sandbox, qemu-user clock shim, probes, fake NTP | 4 wk |
| M5 | v0.5 | Heuristics: static binaries, syscall scans, uClibc-ng state, truncation, NTP/GPS | 5-6 wk |
| M6 | v1.0 | Hardening, performance, packaging, documentation | 2 wk |

Total about 22-26 weeks. The original "medium" estimate matches M0-M2 (the original v1).

### M0 - Foundations
- Cargo workspace with the crates from ARCHITECTURE.md section 6 (empty but compiling).
- CI: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo deny`,
  `cargo audit`; weekly job re-runs `tools/kbgen.py` and fails on drift.
- Corpus tooling (`corpus/`): scripts that download pinned cross toolchains (with
  checksums) and build the probe matrix below; `corpus/expected.toml` generated from the
  matrix.
- Licence (D10: MIT OR Apache-2.0) and visibility (public) are decided.

Done when: CI is green; `python3 tools/kbgen.py` reproduces `data/time-symbols.toml`
byte for byte; one toolchain builds the probe set.

### M1 - Static core (v0.1)
- `rollover-fs`: SafeRoot, walker with limits, file typing, hashing, hard-link dedupe.
- `rollover-elf`: facts via `goblin`; `DT_VERSYM`/`DT_VERNEED` reader for files without
  section headers; Go build-info and Rust markers; strings of interest; module `vermagic`.
- `rollover-kb`: loads and validates `abi.toml`, `time-symbols.toml`, new `timeline.toml`.
- `rollover-analysis`: ABI match, libc identification and version, per-object time ABI,
  categories; rules RO-ABI-001..012, RO-LIB-001, RO-RT-001/002, RO-KRN-001/002,
  RO-BASE-001, RO-META-001/002.
- `rollover-report`: JSON + text; exit codes; `explain` and `kb` subcommands.
- Fuzz targets: ELF facts, dynamic-segment reader, SafeRoot resolver.

Done when (on Tier 1 corpus):
- time ABI correct for **every** dynamic glibc and musl probe;
- no time32 wall-clock probe ends as `no-issue-found`;
- static probes without a runtime are `not-analysable`, never `no-issue-found`;
- uClibc-ng < 1.0.46 probes flagged via RO-LIB-001/RO-ABI-009; newer ones `unknown`
  (resolved in M4/M5);
- 10,000-file synthetic tree in under 10 s on 4 cores; each fuzzer runs 1 h without a
  crash.

### M2 - Linking and reports (v0.2)
- Loader search rules per libc, dependency graph, version-aware binding.
- RO-LIB-002/003; Rust guarded-fallback rule (RO-ABI-012) using the rootfs libc.
- HTML report; `rollover.toml` with limits and suppressions; `--reproducible`; JSON Schema
  in `schema/`; rule documentation generated from rule metadata.

Done when: mixed-ABI probe pairs are detected in both directions; HTML snapshot tests with
hostile file names pass; two runs give byte-identical JSON.

### M3 - Firmware images (v0.3)
- `rollover-sandbox` (bubblewrap) - needed already for extraction.
- `rollover-unpack`: unblob in the sandbox with limits; chunk report parsing; rootfs
  discovery; `--rootfs` override.
- `rollover-image`: kernel banner and embedded config; ext2/3/4 and XFS superblocks; TZif.
- Component versions (BusyBox, gpsd, e2fsprogs) and rules RO-KRN-003, RO-FS-001..004,
  RO-TZ-001, RO-NTP-001, RO-GPS-002; `diff`; SARIF.

Done when: OpenWrt 21.02 vs 22.03 images of the same 32-bit target show the expected
change (time32 musl userland -> time64); extraction-bomb samples stay inside limits.

### M4 - Dynamic confirmation (v0.4)
1. **Spike (first week, go/no-go):** check which guest time syscalls QEMU user mode serves
   through interposable host libc calls (`clock_gettime`, `gettimeofday`, `time`,
   `settimeofday`, `clock_settime`, `adjtimex`) and which use raw host syscalls; measure
   with a shim. Outcome decides between the host-side shim (D8) and full-system emulation.
2. Shim, qemu runner, probes (epoch, clock, filetime, ntp, bin), fake NTP server,
   strace parsing, evidence merge, RO-DYN-001..005.

Done when: probes give the expected pass/fail for corpus binaries on arm, mips and i386
for each libc / `_TIME_BITS` combination; the sandbox escape suite passes; the spike
report lists covered and uncovered QEMU paths.

### M5 - Heuristics (v0.5, research-heavy)
- Static libc fingerprints; Capstone syscall-number scan for ARM, MIPS, i386, PPC, RISC-V;
  uClibc-ng library state; truncation detector for x86-64 and AArch64; NTP constants
  (RO-NTP-002); GPS consumers (RO-GPS-001); DWARF assist for RO-LIB-002.

Done when: on static corpus probes, "likely time32" has precision >= 0.95 and the unknown
rate is reported; no Tier 1 regression.

### M6 - Release (v1.0)
- Profiling; man page and user guide; release builds (static binary of Rollover itself),
  checksums and build provenance; external security review of parsers and sandbox;
  resolve or document remaining research items.

## Validation corpus

**Tier 1 - synthetic, in CI.** Pinned cross toolchains (for example the Bootlin
toolchain builds, which cover many architectures with glibc, musl and uClibc-ng) build:

| Probe | Exercises |
|---|---|
| `wallclock.c` | `time`, `clock_gettime`, `gettimeofday` |
| `deadline.c` | `pthread_cond_timedwait`, `sem_timedwait` |
| `convert.c` | `localtime`, `mktime` |
| `filetime.c` | `stat`, `utimensat` |
| `interval.c` | `nanosleep`, `select` |
| `abionly.c` | `ioctl`, `fcntl` only |
| `dlsym.c` | `dlsym(h, "clock_gettime")` |
| `rawsys.c` | `syscall(SYS_clock_gettime, ...)` |
| `none.c` | no time use |
| `chrono.cpp` | `std::chrono::system_clock` |
| `libmix/` | time32 library + time64 program, and the reverse |
| `utmp.c` | `getutent`, `updwtmp` |

Matrix: architectures {arm EABI hf, arm EABI soft, aarch64, i686, x86-64, mips32 BE/LE,
mips64 n32, powerpc32, riscv32, riscv64} x C library {glibc, musl old/new, uClibc-ng
time64 off/on} x flags {default, `-D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64`} x linking
{dynamic, static, static-pie} x stripping {none, strip, sstrip}, where the combination
exists. Expected labels follow from the build matrix. Pull requests run a small subset
(arm glibc/musl, mips uClibc-ng, i686, x86-64); the nightly job runs everything.

Only dynamically linked fixtures and musl static fixtures may be committed (small, built
from our own sources); static glibc fixtures are built in CI only, to avoid redistributing
LGPL code without its relinking obligations.

**Tier 2 - real systems with known answers, nightly or manual, never committed.**
OpenWrt 21.02 vs 22.03; Debian 12 vs 13 armhf root file systems; Ubuntu 22.04 vs 24.04
armhf; Buildroot QEMU ARM images with and without `BR2_TIME_BITS_64` and with uClibc-ng
time64 on/off; a Yocto `core-image-minimal` for qemuarm; a 32-bit Android system image.
Each has expected headline facts (libc, time ABI of the bulk of userland) asserted by tests.

**Tier 3 - exploratory.** Public vendor images where the licence permits; results reviewed
by hand and shared with vendors before any publication.

Metrics per run: precision and recall per time-ABI class, unknown rate, runtime, peak memory.

## Risk register

| ID | Risk | L | I | Mitigation |
|---|---|---|---|---|
| R1 | QEMU serves some guest time calls via raw host syscalls, defeating the shim | M | M | M4 spike first; epoch and filetime probes need no shift; full-system fallback |
| R2 | uClibc-ng time64 state cannot be read statically -> many unknowns on Buildroot images | H | M | epoch probe (M4) answers it without a clock shift; syscall scan (M5) |
| R3 | C libraries add time64 symbols; KB drifts | M | M | generated KB + weekly drift job |
| R4 | False positives erode trust | M | H | categories, confidence, evidence, suppressions with reasons |
| R5 | Parser bugs on hostile input | M | H | fuzzing, limits, panic isolation, `--isolate` |
| R6 | Scope creep (RTOS, source analysis) | M | M | explicit non-goals; separate research track |
| R7 | Toolchain downloads change or vanish | M | L | pinned versions with checksums, CI cache |
| R8 | Go/Rust runtime behaviour changes | L | M | runtime rules keyed by version in the KB, re-checked each release |
| R9 | Legal exposure from analysing vendor images | L | H | local-only, user guidance, no redistribution |
| R10 | Single maintainer bandwidth | H | M | milestones independently useful; M1 alone answers the core question |

## Working rules

- **One milestone per session.** Each milestone (M0, M1, ...) starts in a fresh working
  session from the latest `main`, on its own branch (`m0-foundations`, `m1-static-core`,
  ...). A session works on one milestone only and ends by pushing its branch.
- **Handoff note.** The last commit of a milestone updates `docs/STATUS.md`: what was done,
  acceptance criteria met or not, open issues, the exact next step. The next session
  starts by reading `docs/STATUS.md`, `docs/PLAN.md` and `docs/ARCHITECTURE.md`.
- **Merge before the next milestone.** A milestone branch is merged into `main` before the
  next session starts.

Decided: licence MIT OR Apache-2.0 (D10); repository public.

## Open decisions

| Decision | Options | Needed by |
|---|---|---|
| Crate name | `rollover` was unregistered on crates.io on 2026-12-09; reserve when publishing (v0.1 is not published: `publish = false`) | first publication |
| Sandbox dependency | decided in M3: bubblewrap plus `prlimit` (ARCHITECTURE D7, 13.1) | - |
| Platforms | Linux + macOS for static analysis: decided in M1; the code uses only Unix APIs (`std::os::unix`, `rustix`), CI tests Linux | - |

## Definition of done (every feature)
Code, unit tests, corpus expectations, rule documentation with sources, KB entries with
`source` and `verified` date, a fuzz target for any new parser, changelog entry.
