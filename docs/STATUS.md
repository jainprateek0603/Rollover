# Status

Last updated: 2026-12-09, end of milestone **M0 - Foundations** (branch `m0-foundations`).

## Done in M0

- **Workspace.** Cargo workspace (edition 2024, MSRV 1.85, `MIT OR Apache-2.0`) with the
  v1 crates of ARCHITECTURE.md section 6: `rollover-model`, `-fs`, `-elf`, `-kb`,
  `-analysis`, `-report`, `-cli` (binary `rollover`). All crates are empty skeletons with
  `#![forbid(unsafe_code)]` (also set as a workspace lint). `rollover --version` and
  `--help` work (clap). `Cargo.lock` is committed. `tools/check-deps.py` enforces the
  internal dependency rules.
- **Supply chain (T12).** `deny.toml` (licence allow-list, RustSec advisories incl.
  yanked, crates.io only, no wildcards).
- **CI** (`.github/workflows/ci.yml`): fmt, clippy `-D warnings`, tests, MSRV check on
  1.85, cargo-deny, cargo-audit, dependency rules, KB reproducibility, corpus
  build + verify with the pinned Ubuntu toolchains. `kb-drift.yml` re-runs
  `tools/kbgen.py` weekly and fails on any diff. Third-party actions pinned by commit.
- **Corpus tooling** (`corpus/`, see `corpus/README.md`): probe sources for every row of
  the PLAN corpus table; `toolchains.toml` with pinned toolchains; `fetch-toolchains.py`
  (SHA-256 checked before extraction, `--pin` records the publisher's checksum, `--apt`
  prints the pinned apt command); `build.py` (checks libc version, default `time_t`
  width and uClibc-ng time64 switch against the toolchain before building);
  `gen-expected.py` -> `corpus/expected.toml`; `sstrip.py`; `verify.py`, an independent
  readelf-based cross-check.

## Acceptance criteria (PLAN.md M0)

| Criterion | Result |
|---|---|
| Workspace builds and tests pass locally | **met**: build, `cargo test` (2 tests), fmt, clippy `-D warnings`, MSRV 1.85 check, cargo-deny, cargo-audit all pass locally |
| `python3 tools/kbgen.py` reproduces `data/time-symbols.toml` byte for byte | **met** (checked with `cmp`) |
| One toolchain builds the probe set | **met**: `ubuntu-armhf-glibc` (armv7 hard-float, glibc 2.39) builds 136 files; checked with readelf. Also built: i686 glibc, x86-64 glibc, x86-64 musl 1.2.4. `verify.py`: 527 objects, 0 mismatches |
| CI is green | **not yet known**: workflows written and syntax-checked but not run; no pull request was opened in this session |

## Open issues

1. **Bootlin toolchains not pinned.** `toolchains.bootlin.com` is blocked by the network
   policy of the environment this session ran in, so the 12 Bootlin entries in
   `corpus/toolchains.toml` have empty `sha256`, unconfirmed URLs (release `2024.05-1`
   assumed) and `verified = false`. A personal cloud environment named `rollover` that
   allows that host was created for later sessions. Until pinned, the matrix lacks MIPS,
   PowerPC, RISC-V, AArch64, arm soft-float, musl on 32-bit, and uClibc-ng.
2. **Matrix gaps vs PLAN:** no musl < 1.2 ("musl old") and no uClibc-ng time64 off/on
   pair yet; these need extra (older) Bootlin releases. Static-pie is unavailable for the
   Ubuntu armhf toolchain (no `rcrt1.o`).
3. **Pinned apt versions** in `toolchains.toml` fail the CI corpus job when Ubuntu
   publishes newer packages; that is intended (PLAN risk R7) but needs a bump each time.
4. Facts for M1 found while building:
   - Ubuntu 24.04 armhf GCC predefines `_TIME_BITS=64`.
   - Legacy symbols can carry `GLIBC_2.34` (e.g. `sem_timedwait@GLIBC_2.34`): never infer
     time64 from the version tag, only from the name.
   - `readelf -D` (binutils 2.42) lists no symbols for sstripped files with only
     `DT_GNU_HASH`: confirms the need for Rollover's own `DT_VERSYM`/`DT_VERNEED` and
     GNU-hash symbol walking (ARCHITECTURE D2).
   - `expected.toml` labels utmp hazards only for 32-bit per-libc ABIs; x86-64's
     compat `struct utmp` layout is not labelled yet.
5. The workspace version is `0.0.0`; set `0.1.0` when M1 ships.

## Next step

Merge `m0-foundations` into `main` (after CI is green), then start **M1 - Static core**
on branch `m1-static-core` in a fresh session from `main`, preferably in the `rollover`
cloud environment. First task: run `python3 corpus/fetch-toolchains.py --pin` for the
Bootlin entries (at least `bootlin-armv7-eabihf-musl` and `bootlin-mips32el-uclibc`, the
PR subset), fetch, fill in facts, regenerate `expected.toml`; then implement
`rollover-fs` (SafeRoot, walker) and `rollover-elf` as listed in PLAN.md M1.
