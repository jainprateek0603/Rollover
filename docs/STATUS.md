# Status

Last updated: 2026-12-14, after the release of **1.0.0** (milestone M6 - Release (v1.0)).

Rollover 1.0.0 is released: tag `v1.0.0` (commit `bacecf5`), a
[GitHub release](https://github.com/jainprateek0603/Rollover/releases/tag/v1.0.0) with
statically linked binaries for x86-64 and AArch64 Linux, `SHA256SUMS` and
`provenance.json`, and hosted CI green on `main`. This page describes the current state
first; the sections under "History" record how 1.0.0 was reached and describe the state
at the time they were written.

## Project state at 1.0.0

Rollover scans firmware images (unblob in a bubblewrap sandbox), root file system
directories and single ELF files for 2036/2038/2106 time problems without source code:
C library and ABI detection, per-object time ABI from imports and symbol versions, the
dynamic linking graph with mixed-ABI findings, kernel version and configuration, file
systems, time-zone data, known-bad components, heuristics for static binaries (Capstone,
in sandboxed worker processes), dynamic confirmation under qemu-user with a clock shim
in a seccomp sandbox, JSON/HTML/text/SARIF reports, suppressions and report diffs.
43 rules (42 built; RO-UTMP-001 is future work). 12 crates, 183 tests, 8 fuzz targets.

## Release 1.0.0

- **GitHub release** (2026-12-14): `rollover-1.0.0-x86_64-unknown-linux-musl` (static-pie)
  and `rollover-1.0.0-aarch64-unknown-linux-musl` (static), each as a bare binary and as a
  `.tar.gz` archive with the manual page, README, CHANGELOG, user guide and licences;
  `SHA256SUMS` (also in [releases/1.0.0.md](releases/1.0.0.md)) and `provenance.json`.
  Built with `python3 tools/release.py --verify` from `bacecf5`, which the provenance
  record lists as unmodified, with the double-build comparison done for both targets.
- **Hosted CI**: GitHub Actions runs again since 2026-12-14. The first run on `main` that
  started (run 49294607918, commit `083b079`, the 1.0.0 code plus crates.io packaging
  metadata and contributor docs) passed all 13 jobs of `.github/workflows/ci.yml`, as did
  every later run on `main`. Runs before that, including the tagged commit's, were refused
  before any job started (account billing; see "Version decision" below), so 1.0.0 itself
  was checked by running every CI job locally ("Local CI results before the release").
- **Real firmware**: verified on the official OpenWrt 21.02.7 and 22.03.5 `armvirt/32`
  images (section "Real firmware" below).
- **Install script**: `install.sh` (README "Install") downloads the release archive and
  `SHA256SUMS`, verifies the checksum and installs the binary; checked against the
  published release on x86-64.
- **crates.io**: the twelve crates are being published in dependency order, `rollover`
  (the binary package) last; crates.io accepts only about one new crate every ten minutes
  after a first burst, so this takes a while. `cargo install rollover` works once
  `rollover` 1.0.0 is listed at <https://crates.io/crates/rollover>
  ([RELEASING.md](RELEASING.md) section 5).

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

### Real firmware: OpenWrt 21.02.7 vs 22.03.5 (armvirt/32)

`python3 corpus/openwrt.py --require` on 2026-12-14, release build of the 1.0.0 commit,
default options (sandboxed unpack and heuristic workers):

| | OpenWrt 21.02.7 | OpenWrt 22.03.5 |
|---|---|---|
| Image (`*-rootfs-squashfs.img.gz`) SHA-256, equal to the release `sha256sums` | `dbd2a5d0eca57eac26efc97e3700554398da55843b288ddbf4649ea03c5bee24` | `2b5e008f0dd63a0d3feb876424bdded73e983b788b59d8362329de60c3716fc6` |
| Extraction | complete, one root (SquashFS 4.0) | complete, one root (SquashFS 4.0) |
| C library | musl at `lib/libc.so`, no time64 entry points, 84 users | musl at `lib/libc.so`, time64, 90 users |
| Kernel (from modules) | 5.4.238 | 5.10.176 |
| Components | BusyBox 1.33.2, e2fsprogs 1.45.6 | BusyBox 1.35.0, e2fsprogs 1.46.5 |
| ELF objects | 128: time32 55, none-observed 29, unknown 44 (43 kernel modules, `libc.so` itself) | 134: time64 59, none-observed 31, unknown 44 (same) |
| Status | at risk 52, review 22, no issue 10, not analysable 44 | at risk 1, no issue 89, not analysable 44 |
| System findings | RO-LIB-001 (high), RO-KRN-002, RO-BASE-001, RO-FS-003, RO-META-002 | RO-FS-003, RO-META-002 |
| Remaining high finding | - | RO-NTP-001 on `bin/busybox` (BusyBox `ntpd` 1.35.0 assumes NTP era 0; correct) |

`rollover diff`: 63 objects added, 57 removed, 46 changed time ABI, all of them time32
-> time64 (among them `busybox`, `procd`, `netifd`, `dnsmasq`, `dropbear`, `uhttpd`,
`rpcd`); findings 203 removed and 43 added; M3 checks 7/7 ok, the four extraction bombs
inside limits. Scan times varied between 8.9 and 9.8 s per image over four runs. Before the fixes of this
release the same run reported two phantom uClibc-ng instances and two `mixed` objects in
22.03.5 (the upgrade checks passed anyway) and failed the bomb check (10,364 entries).
The musl version is shown as unknown: musl's `libc.so` holds it only as a bare string
(`1.1.24`, `1.2.3`), which the needle-based string scan does not collect; the time64
capability comes from the `__clock_gettime64` export and is right on both images.

### Corpus results (unchanged from M5)

| Evaluation | Result |
|---|---|
| `corpus/verify.py` | 1,900 objects checked, 0 mismatches |
| `corpus/evaluate.py` (M1/M2 criteria) | 7/7 met; time32/time64/none-observed/unknown precision and recall 1.0 against `expected.toml` |
| `corpus/evaluate-firmware.py` (M3) | upgrade pair: all checks met; four extraction bombs inside limits (now with the seccomp filter) |
| `corpus/evaluate-dynamic.py` (M4) | 92 probe results, 0 mismatches; evidence merge ok; spike 48 runs |
| `corpus/evaluate-heuristics.py` (M5, now through sandboxed workers) | A: time32 precision 1.00 (50/50), unknown rate 0.504 over 1,050 static probes; B: no dynamic regression (66 uClibc-ng 1.0.50 objects unknown -> time64 as in M5); C: 3/3; D: 12/12, 0/8 false positives, 0 on 288 Tier 1 objects; E: 7/7; G: 8/8 |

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
- **Images**: one root per run; the watchdog polls (every 2-100 ms), so a fast
  extractor can still overshoot the entry and size limits by what it writes between two
  measurements (measured at 1.0.0: at most 5,967 entries for `max_entries` 5,000);
  file-system images stored as files inside a root are not opened; component versions
  come from strings; the musl version is not read (shown as unknown; time64 capability
  is).
- **Sandboxes**: unpacking as root maps the sandbox user to root outside (SR-06);
  without bubblewrap the heuristic workers are plain processes (SR-07); bubblewrap needs
  unprivileged user namespaces (Ubuntu 24.04: AppArmor sysctl).
- **uClibc-ng 1.0.50 time64 toolchains** of the corpus return wrong times with 4.19
  kernel headers (measured under QEMU only; RO-LIB-004).
- **Real firmware**: one real pair measured (OpenWrt 21.02.7/22.03.5 armvirt/32). No
  Debian/Ubuntu/Buildroot/Yocto/Android root file systems of PLAN.md Tier 2 were scanned
  (`deb.debian.org` refused here). RO-UTMP-001 not built.
- **Security**: the security review is internal (accepted by the owner for 1.0.0);
  Capstone 5.0.6 with advisories CVE-2025-68114 and GHSA-8qp8-2vg2-8mr4 is contained by
  the sandboxed workers, not fixed.

## Future work

1. Capstone >= 5.0.7 when `capstone-sys` ships it (upstream has 5.0.9); re-run
   `heur_scan` for an hour.
2. External security review of `rollover-sandbox`, `rollover-emu` and the clock shim;
   `drop_root` for the unpack sandbox (SR-06); continuous fuzzing (OSS-Fuzz).
3. Tier 2 corpus: Debian 12 vs 13 armhf roots (`mmdebstrap --variant=extract`, needs
   `deb.debian.org`), more OpenWrt targets (mips, `armsr/armv7` from 23.05), Buildroot
   with and without `BR2_TIME_BITS_64`, Yocto qemuarm, a 32-bit Android image.
4. RO-UTMP-001 (research item 6 answered); lwIP SNTP and ntpdate/sntp in
   `[[ntp_client]]`; ntpclient and musl TZif research (sources needed).
5. Static binaries: call graph from `_start`/`main` without symbols to split glibc's two
   time code paths.
6. Signed provenance (Sigstore / GitHub attestations).
7. Full-system QEMU fallback for absolute waits (D8).
8. musl version from the bare version string in `libc.so`.

## Next steps

1. Finish the crates.io publication, then check `cargo install rollover --locked` in a
   clean container and add the crates.io badge to the README (RELEASING.md section 5,
   "After publishing").
2. The future work above, in roughly that order; contributions are welcome
   ([good-first-issues.md](good-first-issues.md)).

## History

The sections below were written while 1.0.0 was prepared (2026-12-12 to 2026-12-14) and
are kept as the record of that work. Where they say that hosted CI cannot run or that no
binaries were built, that was true at the time; "Release 1.0.0" above is the current
state. Package names are those of the time: the binary package `rollover-cli` has been
called `rollover` since the crates.io packaging (`cargo run -p rollover`).

### Done for 1.0.0 (since 1.0.0-rc.1)

- **Real OpenWrt images** (`corpus/openwrt.py --require`, section "Real firmware" below):
  OpenWrt 21.02.7 and 22.03.5 `armvirt/32` root file systems downloaded from
  downloads.openwrt.org, SHA-256 equal to the release `sha256sums`; the M3 acceptance
  criteria hold on them. The script's URLs and target name were right and needed no
  change.
- **Fixes found on the real images**, each with a test that failed before:
  - procd's `lib/libpreload-seccomp.so` and `lib/libpreload-trace.so` (22.03) define
    `__libc_start_main` and `__uClibc_main` to hook start-up and were reported as two
    uClibc-ng C library instances. A library that needs a C library is no longer one
    (`start_up_wrappers_are_not_c_libraries`).
  - `sbin/rpcd` and `usr/sbin/uhttpd` (22.03) import the legacy `dlsym` next to
    `__stat_time64`/`__time64` (musl's `<dlfcn.h>` header-order quirk, RESEARCH.md 2.2)
    and were reported as `mixed` with RO-ABI-006 and a Medium RO-ABI-007. On musl a
    legacy `dlsym` next to time64 imports no longer counts as a 32-bit entry point; a
    `dlsym` lookup of a legacy time name is still RO-ABI-010
    (`musl_legacy_dlsym_in_a_time64_build`).
- **Unpack watchdog overshoot bounded** (known limitation of rc.1; it also failed the M3
  bomb check once on this machine: 10,364 entries for a limit of 5,000): the sandbox
  watchdog polls every 2-100 ms instead of every 100 ms, depending on the cost of a
  measurement and on how fast the output approaches a limit
  (`rollover_sandbox::next_poll_interval`). 20,200-entry SquashFS bomb, ten runs:
  5,157-5,967 entries (was up to 12,846). New sandbox test
  `entry_limit_holds_against_a_fast_burst` (fails with the fixed interval);
  `corpus/evaluate-firmware.py` now allows 1.5 times the entry limit instead of twice.
- Version 1.0.0 (Cargo.toml/lock, manual page, README, CHANGELOG); SECURITY-REVIEW
  section 7 records the owner's acceptance.
- Decisions taken without the owner (recorded here): the script's default pair stays
  21.02.7 vs 22.03.5 (the newest 22.03 is 22.03.7; 22.03.5 is what PLAN.md and the
  synthetic pair model); the musl version string is not read for 1.0.0 (the time64
  capability, which the rules use, is detected); Capstone is not vendored from upstream
  5.0.9 sources (a C build change at release time, against keeping `capstone-sys`);
  the Debian scan is left to future work because its mirror is refused here.

### Done in M6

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

### Version decision: 1.0.0

1.0.0-rc.1 named four conditions for 1.0.0. Owner decision of 2026-12-14: release
1.0.0. How each condition was met or accepted:

| # | Condition (rc.1) | Outcome for 1.0.0 |
|---|---|---|
| 1 | External security review, or the owner's acceptance of the internal one | **Accepted**: the owner accepts the internal review (SECURITY-REVIEW.md, section 7). An external review stays recommended (future work 2). |
| 2 | Capstone >= 5.0.7, or acceptance of the contained advisory | **Accepted**: checked 2026-12-14, the newest `capstone-sys` is still 0.18.0 (Capstone 5.0.6); upstream has tagged 5.0.7-5.0.9 but no `capstone-sys` release bundles them. The owner accepts the advisory as contained by the sandboxed heuristic workers (SR-04, SR-04a). |
| 3 | One real OpenWrt pair through `corpus/openwrt.py` | **Met**: 21.02.7 vs 22.03.5 `armvirt/32`, checksums verified, all M3 checks pass after two analysis fixes and the watchdog fix (section "Real firmware"). The optional Debian 12 vs 13 armhf scan was not done: `deb.debian.org` is refused by this environment's network policy (HTTP 403 from the proxy), so `mmdebstrap` could not fetch the archive. |
| 4 | A hosted CI run | **Pending, released anyway**: checked once on 2026-12-14. The push to `main` at 08:07 UTC (run 49241142857) and a `workflow_dispatch` of `ci.yml` on `v1.0.0` (run 49247128621) were both refused with "The job was not started because recent account payments have failed or your spending limit needs to be increased". Hosted CI stays pending on the owner's billing fix; every CI job was run locally (table below) and the owner chose to release anyway. **Resolved after the release**: hosted CI green since run 49294607918 on 2026-12-14 ("Release 1.0.0" above). |

### Local CI results before the release

GitHub Actions cannot start jobs (account billing): checked once for this release on
2026-12-14 (runs 49241142857 on `main` and 49247128621, a `workflow_dispatch` on
`v1.0.0`; both refused before any job started). Hosted CI stays pending on the owner's
billing fix; the owner chose to release anyway. Every job of `.github/workflows/ci.yml`
was run locally on 2026-12-14 on the `v1.0.0` branch (1.0.0 version commit plus docs), in
a fresh Ubuntu 24.04 container running as root, 4 CPUs, Rust 1.97.0 stable, 1.85 and
nightly, `RUSTFLAGS=-D warnings`, all 18 toolchains built (not only the CI subset),
unblob 26.11.26 in a virtual environment, bubblewrap and qemu-user from Ubuntu.

| CI job | Command(s) | Result |
|---|---|---|
| fmt | `cargo fmt --all --check` | pass |
| clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| test | `cargo test --workspace --locked`; `cargo run --locked -p rollover-cli -- --version`; `python3 tools/check-deps.py` | pass: 183 tests, 0 failed; `rollover 1.0.0`; dependency rules ok (12 crates) |
| msrv | `cargo +1.85 check --workspace --all-targets --locked` | pass |
| deny | `cargo deny --locked check advisories bans licenses sources` (0.22.3) | pass (duplicate-version warnings for `syn`, `winnow`) |
| audit | `cargo audit --deny warnings` (0.23.0, 1,641 advisories) | pass, 92 crates (Capstone's C advisories are outside RustSec: SECURITY-REVIEW SR-04, SR-04a, section 7) |
| corpus | `gen-expected.py --check`; `fetch-toolchains.py` (all 18); `build.py` (all); `verify.py`; release build; `evaluate.py`; `cargo test -p rollover-elf --test corpus` | pass: 1,900 objects, 0 mismatches; precision and recall 1.0 for every class; M1/M2 criteria 7/7; corpus test ok |
| unpack | `ROLLOVER_REQUIRE_SANDBOX=1 ROLLOVER_REQUIRE_UNBLOB=1 cargo test --locked -p rollover-sandbox -p rollover-image -p rollover-unpack -p rollover-cli`; `corpus/firmware.py`; `corpus/evaluate-firmware.py`; additionally `corpus/openwrt.py --require` | pass: 79 tests, none skipped; M3 criteria met on the synthetic and the real OpenWrt pair; 20,200-entry SquashFS stopped at 5,157-5,967 entries in 12 runs (limit 5,000, tolerance 7,500) |
| confirm | shim with `-Wall -Wextra -Werror`; `ROLLOVER_REQUIRE_SANDBOX=1 cargo test --locked -p rollover-sandbox -p rollover-emu -p rollover-cli`; `fetch-busybox.py`; `evaluate-dynamic.py`; `spike/run.py` | pass: 62 tests; 92 probe results, 0 mismatches, evidence merge ok; spike 48 runs |
| heuristics | `corpus/heur/build.py`; `fetch-timeclients.py`; `cargo test -p rollover-heur -p rollover-elf -p rollover-analysis`; release build; `corpus/evaluate-heuristics.py` (all toolchains) | pass: 61 tests; A: time32 precision 1.00 (50/50), unknown rate 0.504; B: no regression; C: 3/3; D: 12/12, 0/8 false positives, 0 on 288 Tier 1 objects; E: 7/7; G: 8/8 |
| kb-reproducible | `tools/kbgen.py -o OUT` + diff; `tools/sysgen.py -o OUT` + diff | pass (both identical) |
| perf | `synth-tree`; `rollover scan TREE --jobs 4 --format json --fail-on never` | pass: 2,380-2,679 ms in three runs (limit 10,000) with the default sandboxed workers |
| fuzz | `cargo +nightly fuzz run -O T -- -max_total_time=60 -rss_limit_mb=2048 -timeout=10` for all 8 targets | pass, no crash: elf_facts 1.48 M runs, dynamic_segment 2.39 M, saferoot_resolver 2.21 M, loader_config 0.75 M, image_facts 1.59 M, confirm_logs 1.74 M, heur_scan 0.37 M, dwarf_summary 3.58 M; the one-hour runs are in "Fuzzing" above (Capstone unchanged since then) |
| (release, not a CI job) | `python3 tools/release.py --verify` | not run in this session (owner step, RELEASING.md step 6); the owner ran it afterwards on `bacecf5` for the published release |

The host clock (`date -u`) was unchanged after every batch; all guest execution went
through `rollover confirm` or a bubblewrap sandbox without capabilities.
