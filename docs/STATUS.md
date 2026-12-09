# Status

Last updated: 2026-12-09, end of milestone **M1 - Static core (v0.1)** (branch
`m1-static-core`, pull request #2).

## Done in M1

- **Corpus.** The 12 Bootlin entries of `corpus/toolchains.toml` are pinned (release
  2024.05-1) with checksums read from the publisher's `<name>.sha256` files by
  `fetch-toolchains.py --pin` (which used a wrong checksum URL before), fetched, checked
  against their headers and `summary.csv`, built and verified. Two older Bootlin releases
  were added for the "old C library" rows: musl 1.1.24 (2020.02-2) and uClibc-ng 1.0.43
  (2023.08-1). 18 toolchains now build 1,900 objects; `verify.py`: 1,900 checked,
  0 mismatches. Fixes found on the way: `rawsys.c` for musl >= 1.2 (`SYS_clock_gettime32`)
  and riscv32 (64-bit call only); musl `dlsym`/`ioctl` labels in `gen-expected.py`;
  `build.py` rejects "static" links with `PT_INTERP` (Bootlin's armv7 musl GCC does that
  for `-static-pie`) and picks the full `*-buildroot-linux-*-gcc` triplet;
  `fetch-toolchains.py` skips absolute symlinks in tarballs (old musl loader link).
- **rollover-fs**: `resolve_in_root` (lexical, absolute targets re-rooted, `..` clamped,
  40 links), `SafeRoot` (`openat2(RESOLVE_IN_ROOT | NO_SYMLINKS | NO_MAGICLINKS)` with an
  `openat` fallback, `O_NOFOLLOW | O_NONBLOCK`, `fstat` re-check, size limits), walker
  without link following (entry and depth limits, sorted output), SHA-256.
- **rollover-elf**: `goblin` for headers; own reader for the dynamic segment, dynamic
  symbols and `DT_VERSYM`/`DT_VERNEED`/`DT_VERDEF`. Symbol count from `DT_HASH`,
  `DT_GNU_HASH` (only when it hashes a symbol), `.dynsym` or the table layout - needed
  because GNU hash covers defined symbols only (programs without exports otherwise show no
  imports at all; this is why binutils `readelf -D` lists nothing for sstripped files).
  Also kind/linkage (`DF_1_PIE` marks static-pie), `.comment`, module `vermagic`, Go build
  information (inline and pointer formats), Rust markers, strings of interest (suffix
  matching for merged strings). `synth` builds synthetic ELF files for tests.
- **rollover-kb**: loads and validates `abi.toml`, `time-symbols.toml` and the new
  `timeline.toml` (C library, kernel, distribution-baseline and Go facts, each with
  `source`, `research` section and `verified` date); KB version `2026.12.1` and a SHA-256
  over the files go into every report; `--kb DIR` replaces the embedded files.
- **rollover-analysis**: inventory (hard links read once, identical content parsed once,
  rayon, `catch_unwind` per file), C library instances, distribution (os-release,
  `openwrt_release`, `build.prop`), kernel from `vermagic`, per-object time ABI and status,
  rules RO-ABI-001..012, RO-LIB-001, RO-RT-001/002, RO-KRN-001/002, RO-BASE-001,
  RO-META-001/002. The rule catalogue holds every rule of `docs/RULES.md` (a test keeps
  them in sync). Decisions on open details: ARCHITECTURE.md 8.9.
- **rollover-report / rollover-cli**: JSON (`rollover.report/1`) and text (control
  characters replaced), `scan`, `explain`, `kb list|show|verify`, exit codes 0/1/2/3.
  Version `0.1.0`; `CHANGELOG.md` added.
- **Fuzzing**: `fuzz/` (own workspace, cargo-fuzz): `elf_facts`, `dynamic_segment`,
  `saferoot_resolver` (asserts that results stay normalised and inside the tree).
- **CI**: the corpus job also fetches the PR subset of Bootlin toolchains
  (`bootlin-armv7-eabihf-musl`, `bootlin-mips32el-uclibc`, `bootlin-mips32el-uclibc-old`),
  runs `corpus/evaluate.py` and the ELF corpus test; new `perf` job (fails at >= 10 s) and
  `fuzz` job (60 s per target).
- **Docs**: README (usage, real example output), ARCHITECTURE (status, D2 as built, 8.9),
  RESEARCH (version strings in `libc.so`, musl `dlsym` header quirk), PLAN (platform
  decision), THREAT-MODEL (`--isolate` not in v0.1).

## Acceptance criteria (PLAN.md M1)

Measured with `python3 corpus/evaluate.py` on all 18 toolchains (1,900 objects; results in
`corpus/out/evaluation.json`) and on this session's machine (4 CPUs).

| Criterion | Result |
|---|---|
| time ABI correct for every dynamic glibc and musl probe | **met**: 0 failures; every one of the 1,900 objects gets the expected `time_abi` (precision and recall 1.0 for time32 n=197, time64 n=332, none-observed n=255, unknown n=1,116) |
| no time32 wall-clock probe ends as `no-issue-found` | **met**: 0 failures |
| static probes without a runtime are `not-analysable` | **met**: 0 failures |
| uClibc-ng < 1.0.46 flagged via RO-LIB-001/RO-ABI-009; newer ones `unknown` | **met**: uClibc-ng 1.0.43 gets RO-LIB-001 and RO-ABI-009 on every dynamic time probe; all dynamic 1.0.50 probes (arm, mips) are `unknown` |
| 10,000-file synthetic tree in under 10 s on 4 cores | **met**: `synth-tree` example (10,000 files, 2,000 distinct ELF objects, 581 MiB) scanned with `--jobs 4` in 2.9-3.3 s with a warm page cache, 3.2 s after dropping caches; 9.3 s with `--jobs 1`; peak RSS 21 MiB |
| each fuzzer runs 1 h without a crash | **met**: 3,601 s each, no crash, no artifact, RSS limit 2 GiB (peak 500/552/656 MiB): `elf_facts` 6.93 M runs, `dynamic_segment` 22.1 M runs, `saferoot_resolver` 81.8 M runs. They ran on the code before the string-scanner prefilter (4c22992); `elf_facts` then ran another 600 s on 4c22992 (1.43 M runs, no crash) |
| CI green | see pull request #2 |

Other numbers: unknown rate over the corpus 58.7 % (static and static-pie probes, and
uClibc-ng 1.0.50); time32/time64 verdicts agree with the compiled `time_t` width for 523
of 529 objects - the 6 others are the musl `dlsym` probes, which import the legacy `dlsym`
because of the `<dlfcn.h>` header-order quirk (a real hazard, reported as RO-ABI-010).
45 Rust tests; fmt, clippy `-D warnings`, MSRV 1.85 check, cargo-deny, cargo-audit and
`tools/check-deps.py` pass locally.

## Open issues

1. **uClibc-ng time64 off/on pair**: both pinned uClibc-ng releases follow Buildroot's
   default (1.0.43: no switch; 1.0.50: `UCLIBC_USE_TIME64=y`). A 1.0.46+ build with the
   switch off is not in the corpus; v0.1 reports both states as `unknown` anyway.
2. **Static-pie** is unavailable on several toolchains (Ubuntu armhf, Bootlin glibc
   except aarch64/riscv32, Bootlin uClibc-ng, Bootlin armv7 musl); those rows of the matrix
   are absent.
3. **Go and Rust detection** are tested with synthetic inputs only (no Go or Rust
   toolchain in the corpus yet). Adding Go 32-bit probes would test RO-RT-001/002 end to
   end; a Rust probe on 32-bit glibc would test the guarded fallback and RO-ABI-012.
4. **musl version** is not reported (only the time64 capability from the
   `__clock_gettime64` export), although `libc.so` contains the version string
   (RESEARCH.md 2.5); a reliable way to pick that string out is not implemented.
5. **Several C library instances** of one family and ABI: v0.1 picks the one in a
   standard directory; per-object binding through the loader search rules is M2.
6. **macOS** is not tested (the code uses only Unix APIs; CI runs Linux).
7. From M0, still open: Ubuntu apt pins break the corpus job when Ubuntu publishes newer
   packages (PLAN R7); x86-64's compat `struct utmp` is not labelled in `expected.toml`.
8. `cargo deny` warns about two `winnow` versions pulled in by `toml` 0.9 (warning only).

## Next step

Merge `m1-static-core` into `main` once CI is green, then start **M2 - Linking and
reports (v0.2)** on branch `m2-linking-reports` in a fresh session from `main`: loader
search rules per C library (DT_RPATH/DT_RUNPATH, `ld.so.conf`, `ld-musl-*.path`, default
and multiarch directories, `$ORIGIN`) through SafeRoot, the dependency graph and
version-aware binding (replacing the single-instance choice of ARCHITECTURE 8.9), then
RO-LIB-002/003 with the `libmix` corpus pairs as the acceptance test ("mixed-ABI probe
pairs detected in both directions"), the Rust guarded-fallback rule against the bound C
library, the HTML report (askama, hostile-name snapshot tests), `rollover.toml` with
limits and suppressions, the JSON Schema in `schema/`, generated rule documentation, and
the byte-identical `--reproducible` check.
