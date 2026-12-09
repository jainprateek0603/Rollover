# Status

Last updated: 2026-12-09, end of milestone **M2 - Linking and reports (v0.2)** (branch
`m2-linking-reports`, pull request #4).

## Done in M2

- **Linking model** (`crates/rollover-analysis/src/link.rs`, ARCHITECTURE.md 8.10): each
  dynamically linked object is loaded in its own scope, breadth-first, through the search
  rules of its C library: `DT_RPATH` (glibc: up the loading chain, ignored when the
  requester has `DT_RUNPATH`), `DT_RUNPATH`, `/etc/ld.so.conf` with `include` globs
  (glibc, uClibc-ng), `/etc/ld-musl-<arch>.path` (arch from `PT_INTERP`), default and
  multiarch directories, Bionic `system/lib*` and `vendor/lib*`; `$ORIGIN` and `$LIB`
  expanded, `$PLATFORM` and relative entries skipped. Candidates of another class,
  machine, byte order or ABI are skipped. All lookups go through `TreeIndex`, a lookup
  over the walk snapshot (`rollover-fs`), so the linker sees exactly what the inventory
  saw. Symbol binding: first definition in load order, version-aware; versions required
  from a file that does not define them are reported (`missing_versions`).
- **C library binding**: every C library file is an instance; objects bind to the one
  their search finds and fall back to the standard-directory instance otherwise (replaces
  the single-instance choice of 8.9). RO-ABI-012 uses the bound library. Imports bound
  outside the C library no longer count for the time ABI. RO-LIB-001 is reported per
  instance that has users or is the fallback.
- **Rules** RO-LIB-002 (mixed-ABI edge) and RO-LIB-003 (inherited exposure), with
  failure mode, remediation and limits in the catalogue.
- **Report model**: per-object `link` section, `Evidence::Dependency`, instance ABI,
  suppression fields; JSON Schema in `schema/report.schema.json` generated from the model
  with schemars (serialisation contract), `rollover schema`, drift test.
- **HTML report** (askama 0.14, MSRV-compatible): headline, system context, findings by
  risk, components with dependencies, blind spots; CSP `default-src 'none';
  style-src 'unsafe-inline'`, no JavaScript, control characters replaced, auto-escaping.
- **`rollover.toml`** (`--config`): limits, report options (formats, fail-on,
  reproducible), suppressions with rule, optional path glob and mandatory reason;
  unknown keys rejected; command line wins; suppressed findings stay listed and do not
  count towards status, summary or exit code; `rollover.toml.example`.
- **Rule documentation**: `rollover rules --format text|markdown|json`;
  `docs/rule-reference.md` generated, drift test.
- **Tests**: 70 Rust tests (45 at the end of M1): linking order (rpath, runpath,
  ld.so.conf includes, `$PLATFORM`, wrong-ABI skip), musl path file, non-libc providers,
  per-object C library instances, guarded fallback against the bound library,
  suppressions, HTML hostile-name snapshot (`crates/rollover-report/tests/`), CLI
  end-to-end tests (JSON validated against the committed schema with a small validator,
  byte-identical `--reproducible` output with 1, 8 and default threads, config files,
  exit codes).
- **Corpus**: `evaluate.py` checks three new criteria (libmix pairs, reproducible JSON,
  HTML); the synthetic performance tree links every program against `lib/libc.so.6` and
  three of 100 shared libraries.
- **Fuzzing**: new target `loader_config` (ld.so.conf and musl path parsers, glob
  matcher); CI runs it with the others.
- Version `0.2.0`, CHANGELOG, README, ARCHITECTURE (status, 8.10, reports, CLI), RULES,
  THREAT-MODEL (T3, T5, new T14) updated.

## Acceptance criteria (PLAN.md M2)

Measured with `python3 corpus/evaluate.py` on all 18 toolchains (1,900 objects, all
built locally in this session) and with `cargo test` on this machine (4 CPUs).

| Criterion | Result |
|---|---|
| mixed-ABI probe pairs detected in both directions | **met**: all 14 libmix pairs of the corpus (7 toolchains with both `time_t` widths: Ubuntu armhf and i686 glibc, Bootlin armv7, armv5, mips32, mips64-n32, powerpc glibc) get RO-LIB-002 on `mixmain` with a dependency on the neighbouring `libmix.so` found through `$ORIGIN` (DT_RUNPATH from Ubuntu's linker, DT_RPATH from Bootlin's): 7 `lib32-main64`, 7 `lib64-main32`; 0 RO-LIB-002 on any other object |
| HTML snapshot tests with hostile file names pass | **met**: `crates/rollover-report/tests/html.rs` (markup, quotes, `</style>`, escape sequences, non-UTF-8 bytes in every input-derived field; byte snapshot plus structural checks: only template tags, no event-handler attributes, CSP present) and the CLI test on a scanned tree with a hostile file name; HTML of all 18 corpus root file systems has the CSP and no script element |
| two runs give byte-identical JSON | **met**: 18/18 corpus root file systems identical between a run with the default thread count and one with `--jobs 1`; CLI test identical across default, 1 and 8 threads |

M1 criteria re-checked: still met (time ABI precision and recall 1.0 for every class;
unknown rate 58.7 %; no time32 wall-clock probe `no-issue-found`; static probes
`not-analysable`; uClibc-ng 1.0.43 flagged, 1.0.50 `unknown`).
Performance: synthetic tree (10,000 files, 2,000 ELF objects, now with linking) in 1.9 s
with `--jobs 4`, 7.1 s with `--jobs 1`, peak RSS 25 MiB.
All CI jobs pass locally (table below); `loader_config` has not had a 1-hour run.

## Local CI results

GitHub Actions did not start any job on this branch (account billing: "recent account
payments have failed or your spending limit needs to be increased"). Every job of
`.github/workflows/ci.yml` was therefore run locally on 2026-12-09 on commit a82b8e0 (code
identical to the pushed head; later commits change only docs), Ubuntu 24.04, 4 CPUs,
Rust stable 1.97 (+ 1.85 for MSRV, nightly for fuzzing), `RUSTFLAGS=-D warnings`.

| CI job | Command(s) | Result |
|---|---|---|
| fmt | `cargo fmt --all --check` | pass |
| clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass, no warnings |
| test | `cargo test --workspace --locked`; `cargo run --locked -p rollover-cli -- --version`; `python3 tools/check-deps.py` | pass: 70 tests, 0 failed; `rollover 0.2.0`; dependency rules ok (7 crates) |
| msrv | `cargo +1.85 check --workspace --all-targets --locked` | pass |
| deny | `cargo deny --locked check advisories bans licenses sources` (cargo-deny 0.22.3) | pass (warnings only: duplicate `syn`, `winnow`) |
| audit | `cargo audit --deny warnings` (cargo-audit 0.23.0, 1,630 advisories) | pass, 73 crates, no findings |
| corpus | `python3 corpus/gen-expected.py --check`; `python3 corpus/build.py` (all 18 toolchains, a superset of the CI subset); `python3 corpus/verify.py`; `cargo build --release --locked -p rollover-cli`; `python3 corpus/evaluate.py`; `cargo test --locked -p rollover-elf --test corpus` | pass: 1,900 objects built, 0 mismatches; all 9 evaluation criteria ok (libmix pairs 7 + 7, byte-identical reruns 18/18, HTML 18/18); corpus test ok |
| kb-reproducible | `python3 tools/kbgen.py -o OUT`; `diff -u data/time-symbols.toml OUT` | pass: no difference (glibc 92, musl 63) |
| perf | `cargo run --release --locked -p rollover-analysis --example synth-tree -- DIR`; `rollover scan DIR --jobs 4 --format json --fail-on never` | pass: 3,519 ms right after writing the tree (limit 10,000 ms); 1.9 s on a warm repeat |
| fuzz | `cargo +nightly fuzz run -O T -- -max_total_time=60 -rss_limit_mb=2048 -timeout=10` for each target | pass, no crash: elf_facts 1.04 M runs, dynamic_segment 1.55 M, saferoot_resolver 1.43 M, loader_config 0.36 M |

## Open issues

1. **Scope model**: a shared library is bound in its own scope, not in each program's;
   symbol interposition by a program or by libraries loaded before it is not modelled.
   `LD_LIBRARY_PATH`, `ld.so.cache`, glibc-hwcaps subdirectories and `$PLATFORM` are not
   used (environment- or build-dependent).
2. **glibc default directories** are approximated (multiarch `*-linux-*` directories,
   `lib64` on 64-bit ABIs, `lib`, `usr/lib`); a distribution with a different built-in
   list could resolve differently when several compatible copies of a library exist.
3. **RO-LIB-002** pairs only `Time32` with `Time64`; `Mixed` objects are not paired, and
   only direct bindings are checked.
4. From M1, still open: uClibc-ng time64 off/on pair not in the corpus; static-pie
   missing on several toolchains; Go and Rust detection tested with synthetic inputs only;
   musl version not reported; macOS untested; Ubuntu apt pins can break the corpus job
   (PLAN R7); x86-64 compat `struct utmp` not labelled. (M1 issue 5, several C library
   instances, is resolved by the linking model.)
5. `cargo deny` warns about duplicate `winnow` (toml 0.9 vs askama's parser) and `syn`
   2/3 (askama vs `ref-cast-impl` via schemars) versions; build-time only, warnings only.
6. The M1 fuzzers' 1-hour runs passed (3,601 s each, no crash; recorded on `main` in
   ca78f00); the new `loader_config` target has had only 60 s smoke runs and needs its
   1-hour run before v1.0.
7. `--rootfs` is deferred to M3 (it belongs to root-file-system discovery in images).

## Next step

Merge `m2-linking-reports` into `main` (CI green, or on the local results above while
Actions cannot start jobs), then start **M3 - Firmware
images (v0.3)** on branch `m3-firmware-images` in a fresh session from `main`: decide the
sandbox dependency (bubblewrap proposed, PLAN "Open decisions"), build `rollover-sandbox`,
`rollover-unpack` (unblob in the sandbox with size, file-count and time limits, chunk
report parsing, root-file-system discovery, `--rootfs` override) and `rollover-image`
(kernel banner and embedded config, ext2/3/4 and XFS superblocks, TZif), component
versions (BusyBox, gpsd, e2fsprogs) with rules RO-KRN-003, RO-FS-001..004, RO-TZ-001,
RO-NTP-001, RO-GPS-002, `rollover diff` and SARIF output; acceptance: OpenWrt 21.02 vs
22.03 images of one 32-bit target show the time32 musl userland -> time64 change, and
extraction-bomb samples stay inside the limits.
