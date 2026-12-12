# Status

Last updated: 2026-12-12, release of **1.0.0-rc.1** (milestone M6 - Release (v1.0)).
Version **1.0.0-rc.1**: every milestone M0-M6 is built; the version is a release
candidate, not 1.0.0, for the reasons in "Version decision" below.

## Project state at v1.0

Rollover scans firmware images (unblob in a bubblewrap sandbox), root file system
directories and single ELF files for 2036/2038/2106 time problems without source code:
C library and ABI detection, per-object time ABI from imports and symbol versions, the
dynamic linking graph with mixed-ABI findings, kernel version and configuration, file
systems, time-zone data, known-bad components, heuristics for static binaries (Capstone,
in sandboxed worker processes), dynamic confirmation under qemu-user with a clock shim
in a seccomp sandbox, JSON/HTML/text/SARIF reports, suppressions and report diffs.
43 rules (42 built; RO-UTMP-001 is future work). 12 crates, 179 tests, 8 fuzz targets.

## Done in M6

- **Heuristic stage in worker processes** (THREAT-MODEL T16; ARCHITECTURE 14.2, decision
  D12): `rollover __heur-worker` processes, each in the bubblewrap sandbox with the
  seccomp deny-list when bubblewrap works, else plain processes with a warning. Default
  for every scan, because the bundled Capstone 5.0.6 has a reachable advisory
  (CVE-2025-68114, SECURITY-REVIEW SR-04) and no fixed `capstone-sys` exists.
  `--isolate` requires the sandbox (exit 3 without it), `--no-isolate` runs in-process,
  `--isolate-timeout` (300 s per file). Crashes, hangs and garbage answers cost one file's
  heuristic facts (unit tests with misbehaving workers); reports are byte-identical with
  and without workers (CLI test; whole corpus).
- **Security review** ([SECURITY-REVIEW.md](SECURITY-REVIEW.md)): 10 findings. Fixed:
  SR-01 (High: `confirm` read guest-planted symbolic links from its work directory, so a
  firmware program could copy a host file into the report), SR-02 and SR-03 (chunk files
  and unblob logs read through symbolic links), SR-05 (seccomp deny-list now also in the
  unpack sandbox). Mitigated and tracked: SR-04 (Capstone advisory). Accepted and
  tracked: SR-06 (unpack sandbox maps to root when Rollover runs as root), SR-07 (plain
  workers without bubblewrap). Informational: SR-08..SR-10.
- **Fuzzing**: one-hour runs of the five targets that had none (`loader_config`,
  `image_facts`, `confirm_logs`, `heur_scan`, `dwarf_summary`): no crash (table below).
  Every target has now had a one-hour run.
- **Release builds** ([RELEASING.md](RELEASING.md), decision D13): `tools/release.py`
  builds static musl binaries for x86-64 (static-pie) and AArch64 (static) with pinned
  Rust 1.97.0 and Bootlin musl toolchains (SHA-256 equal to Bootlin's published values),
  remapped paths and `SOURCE_DATE_EPOCH`; `--verify` builds twice from scratch and
  compares; output: archives, bare binaries, `SHA256SUMS`, `provenance.json`. The clock
  shim inside is built as a glibc object for the target architecture.
- **Profiling and performance** (section below).
- **Documentation**: manual page [rollover.1](rollover.1) (a test checks that it names
  every option of every command and the version), [USER-GUIDE.md](USER-GUIDE.md),
  [RELEASING.md](RELEASING.md), [SECURITY-REVIEW.md](SECURITY-REVIEW.md), README (status,
  install, quick start, real example output, safety, limitations), ARCHITECTURE (status,
  11, 14.2, D12, D13), THREAT-MODEL (T1, T9, T10, T12, T16 at v1.0), RESEARCH (items
  4-6), RULES and rule reference (RO-UTMP-001 future work), CHANGELOG.
- **Research items** (RESEARCH.md 12): item 4 answered except ntpclient (lwIP SNTP >= 2.0
  and ntpdate/sntp handle the NTP era); item 5 answered for glibc (>= 2.28 reads the
  64-bit TZif block on every ABI) and uClibc-ng 1.0.50 (reads only the TZ string, from
  the footer of version 2+ files: slim files work), open for musl; item 6 answered
  (glibc utmp/lastlog seconds `int32_t` up to 2.39, `__uint32_t` from 2.40 on the
  `__WORDSIZE_TIME64_COMPAT32` ABIs). ntpclient and musl's sources were not reachable
  from this environment.
- `HeurFacts` deserialises with defaults for omitted fields (needed by the worker
  protocol); the JSON Schema shows the defaults.

## Version decision: 1.0.0-rc.1

PLAN.md M6 lists profiling, man page and user guide, release builds with checksums and
provenance, an external security review of parsers and sandbox, and resolving or
documenting the research items. Not every v1.0 criterion is met:

1. **The security review is internal**, not external (PLAN.md says "external"). It
   found and fixed a High-severity host-file disclosure (SR-01), which argues for an
   independent review before calling the sandbox code final.
2. **A known Capstone advisory is contained, not fixed** (SR-04): no `capstone-sys`
   release bundles Capstone 5.0.7 yet.
3. **Tier 2 is untested**: the M3 acceptance criterion names real OpenWrt 21.02/22.03
   images; `downloads.openwrt.org` is blocked here, so only the synthetic OpenWrt-like
   pair was measured (as in M3-M5). No Debian/Ubuntu/Buildroot/Yocto/Android root file
   systems of PLAN.md Tier 2 were scanned.
4. **CI runs only locally**: GitHub Actions cannot start jobs (account billing); every
   job was run locally (table below), but `main` has no green hosted run.

Everything else on the M6 list is done. 1.0.0 needs: (1) an external review or the
owner's explicit acceptance of the internal one, (2) Capstone >= 5.0.7 or acceptance of
the contained advisory, (3) one real OpenWrt pair through `corpus/openwrt.py` (it skips
when the host is unreachable), (4) a hosted CI run. Then follow RELEASING.md step 4.

## Measured results

### Performance and profiling

Idle machine, 4 CPUs, release build, `--jobs 4`, three runs each (seconds, peak RSS of
the Rollover process):

| Input | default (sandboxed workers) | `--isolate` | `--no-isolate` | `--no-heuristics` |
|---|---|---|---|---|
| synthetic tree, 10,000 files / 2,000 ELF (CI `perf` job, limit 10 s) | 3.43-3.52 s, 31 MB | 3.78-3.90 s, 31 MB | 2.48-2.60 s, 30 MB | 2.21-2.32 s, 29 MB |
| `corpus/out`, 1,938 files of real cross-compiled binaries | 6.54 s, 51 MB | - | 6.56 s, 206 MB | 0.39 s, 45 MB |
| one ELF file (`/usr/bin/ls`) | 0.13 s | - | 0.01 s | - |

Reports were byte-identical with and without workers (`corpus/out`). The workers cost
about 0.13 s to start the sandbox and about 1 s on the synthetic tree (copying 545 MiB
of ELF data to workers); on real binaries the disassembly dominates and the cost
disappears, and the parent process uses a quarter of the memory.

Profile (`perf record`, `--no-isolate`, `corpus/out`): 54 % of the time is in
`rollover_heur::decode::decode`, almost all of it inside Capstone's `cs_disasm`, where
instruction printing (`AArch64_printInst`, `Mips_printInst`, `PPC_printInst`: alias
tables searched with `memcmp`/`strcmp`) costs the most; then constant scan 4.5 %, marker
search 3.7 %, malloc/free about 15 %, ELF string scan 2 %, SHA-256 1.5 %. The stage
needs Capstone's mnemonic text, so no change was made: the CI limit is met with a wide
margin, and a faster path would mean decoding without text (Capstone 6 offers more
detail fields; future work).

### Fuzzing (3,600 s each, no crash)

| Target | Runs | Peak RSS | Result |
|---|---|---|---|
| `loader_config` | 6,705,461 | 1,030 MiB | no crash |
| `image_facts` | 18,730,114 | 709 MiB | no crash |
| `confirm_logs` | 28,910,144 | 579 MiB | no crash |
| `heur_scan` (seeded with 86 cross-library ELF files) | 62,421 | 679 MiB | no crash |
| `dwarf_summary` | 55,122,709 | 531 MiB | no crash |

In parallel on 4 cores, 15:57-16:58 UTC, cargo-fuzz 0.13.2, `-rss_limit_mb=2048
-timeout=10`. `elf_facts`, `dynamic_segment` and `saferoot_resolver` had their hour in
M1. Details: SECURITY-REVIEW.md section 4.

### Corpus results (unchanged from M5)

| Evaluation | Result |
|---|---|
| `corpus/verify.py` | 1,900 objects checked, 0 mismatches |
| `corpus/evaluate.py` (M1/M2 criteria) | 7/7 met; time32/time64/none-observed/unknown precision and recall 1.0 against `expected.toml` |
| `corpus/evaluate-firmware.py` (M3) | upgrade pair: all checks met; four extraction bombs inside limits (now with the seccomp filter) |
| `corpus/evaluate-dynamic.py` (M4) | 92 probe results, 0 mismatches; evidence merge ok; spike 48 runs |
| `corpus/evaluate-heuristics.py` (M5, now through sandboxed workers) | A: time32 precision 1.00 (50/50), unknown rate 0.504 over 1,050 static probes; B: no dynamic regression (66 uClibc-ng 1.0.50 objects unknown -> time64 as in M5); C: 3/3; D: 12/12, 0/8 false positives, 0 on 288 Tier 1 objects; E: 7/7; G: 8/8 |

## Local CI results

GitHub Actions cannot start jobs (account billing; not retried). Every job of
`.github/workflows/ci.yml` was run locally again for the release on 2026-12-12, on
`main` 20527af plus the release-preparation commit, in a fresh Ubuntu 24.04 container
running as root, 4 CPUs, idle, Rust 1.97.0 stable, 1.85 and nightly,
`RUSTFLAGS=-D warnings`, all 18 toolchains built (not only the CI subset). The run of
2026-12-11 (under fuzzing load) gave the same results.

| CI job | Command(s) | Result |
|---|---|---|
| fmt | `cargo fmt --all --check` | pass |
| clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| test | `cargo test --workspace --locked`; `cargo run --locked -p rollover-cli -- --version`; `python3 tools/check-deps.py` | pass: 179 tests, 0 failed; `rollover 1.0.0-rc.1`; dependency rules ok (12 crates) |
| msrv | `cargo +1.85 check --workspace --all-targets --locked` | pass |
| deny | `cargo deny --locked check advisories bans licenses sources` (0.22.3) | pass (duplicate-version warnings for `syn`, `winnow`) |
| audit | `cargo audit --deny warnings` (0.23.0, 1,641 advisories) | pass, 92 crates (Capstone's C advisories are outside RustSec: SECURITY-REVIEW SR-04, SR-04a) |
| corpus | `gen-expected.py --check`; `fetch-toolchains.py` (all 18); `build.py` (all); `verify.py`; release build; `evaluate.py`; `cargo test -p rollover-elf --test corpus` | pass: 1,900 objects, 0 mismatches; M1/M2 criteria 7/7; corpus test ok |
| unpack | `ROLLOVER_REQUIRE_SANDBOX=1 ROLLOVER_REQUIRE_UNBLOB=1 cargo test --locked -p rollover-sandbox -p rollover-image -p rollover-unpack -p rollover-cli`; `corpus/firmware.py`; `corpus/evaluate-firmware.py` | pass: 77 tests, none skipped (first attempt: one test failed with ETXTBSY, a race in the test helper, fixed in the release-preparation commit; afterwards 20 consecutive full `cargo test --workspace --locked` runs passed, partly while the fuzzers used the CPUs); M3 criteria met in 3 of 4 runs of `evaluate-firmware.py`: in one run the 20,200-entry SquashFS stopped at the entry limit with 12,846 entries written, above the evaluation's tolerance of twice `max_entries` (10,000); the other runs wrote 5,973-8,706. See "Known limitations" (watchdog) |
| confirm | shim with `-Wall -Wextra -Werror`; `ROLLOVER_REQUIRE_SANDBOX=1 cargo test --locked -p rollover-sandbox -p rollover-emu -p rollover-cli`; `fetch-busybox.py`; `evaluate-dynamic.py`; `spike/run.py` | pass: 60 tests; 92 probe results, 0 mismatches, evidence merge ok; spike 48 runs |
| heuristics | `corpus/heur/build.py`; `fetch-timeclients.py`; `cargo test -p rollover-heur -p rollover-elf -p rollover-analysis`; release build; `corpus/evaluate-heuristics.py` (all toolchains) | pass: 59 tests; sections A-G as in M5 (time32 precision 1.00, unknown rate 0.504), through sandboxed workers |
| kb-reproducible | `tools/kbgen.py -o OUT` + diff; `tools/sysgen.py -o OUT` + diff | pass (both identical) |
| perf | `synth-tree`; `rollover scan TREE --jobs 4 --format json --fail-on never` | pass: 2,550-2,696 ms (limit 10,000) with the default sandboxed workers |
| fuzz | `cargo +nightly fuzz run -O T -- -max_total_time=60 -rss_limit_mb=2048 -timeout=10` for all 8 targets | pass, no crash: elf_facts 1.62 M runs, dynamic_segment 2.91 M, saferoot_resolver 2.25 M, loader_config 0.79 M, image_facts 1.17 M, confirm_logs 1.60 M, heur_scan 0.18 M, dwarf_summary 3.32 M (while the repeated test runs used the CPUs); the one-hour runs are in "Fuzzing" above |
| (release, not a CI job) | `python3 tools/release.py --verify` | pass on commit 735578e on 2026-12-11 (each target built twice from scratch, identical); repeated on the tagged commit for the release |

The host clock (`date -u`) was unchanged after every batch; all guest execution went
through `rollover confirm` or a bubblewrap sandbox without capabilities.

## Known limitations

- **Static binaries**: about half of the corpus's static probes stay `unknown` (every
  stripped static glibc >= 2.31 binary contains both time code paths; static musl
  binaries without time system calls; most static uClibc-ng binaries). Deciding them
  needs a call graph from `main` without symbols, or `confirm`.
- **Heuristics measured on synthetic probes** (truncation, DWARF pairs) and three
  uClibc-ng libraries; RO-HEU-004 exclusions were tuned on this container's `/usr/bin`.
  Vendor firmware may differ.
- **NTP**: RO-NTP-002 relies on the knowledge base's client list; ntpclient was not
  examined; lwIP SNTP and ntpdate/sntp are known to handle the era but are not yet
  recognised in binaries; only BusyBox `ntpd` was run against an era-1 server.
- **Syscall scan** sees only nearby constants; table-driven numbers and `syscall()`
  callers stay unresolved. DWARF: compressed sections and split DWARF are not read.
- **confirm**: absolute waits and kernel timestamps are not shifted by the shim
  (SPIKE-QEMU-TIME.md); probe tools need BusyBox/coreutils syntax and `ntpd -p
  HOST:PORT`; dynamic evidence can be forged by the firmware (never removes findings);
  needs an x86-64 or AArch64 host and a dynamically linked qemu-user; `RLIMIT_AS` 8 GiB.
- **Images**: one root per run; the watchdog polls every 100 ms, so a fast extractor
  can overshoot the entry and size limits by what it writes in one interval (measured:
  up to 12,846 entries for `max_entries` 5,000); file-system images
  stored as files inside a root are not opened; component versions come from strings.
- **Sandboxes**: unpacking as root maps the sandbox user to root outside (SR-06);
  without bubblewrap the heuristic workers are plain processes (SR-07); bubblewrap needs
  unprivileged user namespaces (Ubuntu 24.04: AppArmor sysctl).
- **uClibc-ng 1.0.50 time64 toolchains** of the corpus return wrong times with 4.19
  kernel headers (measured under QEMU only; RO-LIB-004).
- **Real firmware**: not run here (OpenWrt download host blocked); RO-UTMP-001 not built.

## Future work

1. Capstone >= 5.0.7 when `capstone-sys` ships it; re-run `heur_scan` for an hour.
2. External security review of `rollover-sandbox`, `rollover-emu` and the clock shim;
   `drop_root` for the unpack sandbox (SR-06); continuous fuzzing (OSS-Fuzz).
3. Tier 2 corpus: real OpenWrt pair (`corpus/openwrt.py`), Debian/Ubuntu armhf roots,
   Buildroot with and without `BR2_TIME_BITS_64`, Yocto qemuarm, a 32-bit Android image.
4. RO-UTMP-001 (research item 6 answered); lwIP SNTP and ntpdate/sntp in
   `[[ntp_client]]`; ntpclient and musl TZif research (sources needed).
5. Static binaries: call graph from `_start`/`main` without symbols to split glibc's two
   time code paths.
6. Signed provenance (Sigstore / GitHub attestations) and publishing to crates.io
   (PLAN.md open decision).
7. Full-system QEMU fallback for absolute waits (D8).

## Next step

1.0.0-rc.1 is tagged (`v1.0.0-rc.1`) and published as a GitHub pre-release with the
`dist/` files of `tools/release.py --verify`; nothing was published to crates.io. For
1.0.0: meet or explicitly waive the four conditions in "Version decision", set the
version to 1.0.0 (RELEASING.md step 4) and follow RELEASING.md again.
