# Security review (v1.0)

Date: 2026-12-11. Scope: everything that reads untrusted input or runs untrusted code -
the parsers (trust boundary B1 of [THREAT-MODEL.md](THREAT-MODEL.md)), the report
writers (B2) and the sandboxes (B3) - at the commit that becomes v1.0. The review was
done by the project itself, not by an external party; an external review remains
recommended (section 6).

## 1. Method

1. **Threat model walk-through**: each threat T1-T17 against the code that implements its
   mitigation, and the test named in its "Verified by" column.
2. **Code reading** of every place where Rollover opens a path that input or sandboxed
   code can influence (`std::fs`, `File::open`, `read_to_string`, `symlink_metadata`),
   every allocation sized from input (`with_capacity`, `vec![0; n]`), and every
   `unwrap`/`expect` outside tests in the parser crates.
3. **Fuzzing**: all eight cargo-fuzz targets for one hour each (section 4).
4. **Dependencies**: `cargo deny`, `cargo audit`, and the published advisories of the one
   C dependency, Capstone (not covered by the RustSec database).
5. **Sandbox tests**: the escape suite (`crates/rollover-emu/tests/escape.rs`), the
   sandbox tests (`crates/rollover-sandbox/tests/sandbox.rs`) and the extraction-bomb
   evaluation (`corpus/evaluate-firmware.py`), run locally (STATUS.md, local CI).

Every crate has `#![forbid(unsafe_code)]` (workspace lint, 12 of 12 crates). The parser
crates `rollover-elf`, `rollover-image`, `rollover-heur` and `rollover-unpack` have no
`unwrap`/`expect` outside tests; the `expect`s in `rollover-analysis` state internal
invariants (a rule ID from the catalogue), not properties of the input. The HTML report
uses auto-escaping templates without `|safe` and a `default-src 'none'` Content Security
Policy.

## 2. Findings

| ID | Severity | Component | Finding | State |
|---|---|---|---|---|
| SR-01 | High | `confirm` (rollover-emu) | Guest output and QEMU logs were read from the work directory, which the guest can write, with `File::open`, which follows symbolic links. A firmware program could replace `/work/logs/out-N` with a link to a host file (`/etc/shadow`); Rollover, often running as root, then copied up to 4 KiB of that file into the report as the probe's output. | **Fixed**: `read_capped` reads only a regular file in a real directory (`symlink_metadata`), after the sandbox's PID namespace has ended, so nothing can swap the file between check and read. Unit test `guest_symlinks_in_the_work_directory_are_not_followed`. |
| SR-02 | Medium | image facts (rollover-unpack) | Superblocks were read at chunk paths from unblob's report below the extraction directory. `..` and absolute paths were refused, but a directory on the way could be a symbolic link left by an extractor (unblob rewrites links it knows; a crafted format might slip through), so bytes of a host file could be parsed as a superblock. | **Fixed**: `host_path` refuses a path whose directories are not real directories. Test in `chunk_files_outside_the_extraction_directory_are_not_read`. |
| SR-03 | Low | rollover-unpack | unblob's console logs were read with `read_to_string` (unbounded, following links); up to 300 characters of the log appear in the report when unblob fails. | **Fixed**: `read_log` reads only a regular file, at most 1 MiB. |
| SR-04 | High (mitigated) | rollover-heur (Capstone 5.0.6, bundled by `capstone-sys` 0.18.0) | CVE-2025-68114: `SStream_concat` ignores the return value of `vsnprintf`, so a crafted instruction can move the output index past the 512-byte buffer. Every decoded instruction is printed, so hostile code bytes reach it. Capstone 5.0.7 fixes it; no `capstone-sys` release bundles 5.0.7 yet (0.18.0 is the newest on 2026-12-11). CVE-2025-67873 (skip-data callback) is not reachable: Rollover never enables skip-data. CVE-2026-55893 (SH decoder) is not reachable: the SH architecture is not compiled in (`rollover-heur` enables only ARM, AArch64, MIPS, PowerPC, RISC-V and x86). | **Mitigated** (decision below): the heuristic stage now runs by default in worker processes inside the bubblewrap sandbox with the seccomp deny-list; a compromised worker sees no host files except system directories, has no network, runs as uid 65534 and can only answer for the files it is given. **Tracked**: move to Capstone >= 5.0.7 as soon as `capstone-sys` ships it (RELEASING.md checklist). |
| SR-05 | Medium | unpack sandbox | unblob and its extractors (C programs such as 7-Zip, sasquatch, unar) ran without a system-call filter, unlike `confirm`. | **Fixed**: the unpack job installs the same deny-list on x86-64 and AArch64 hosts (no extractor needs a denied call; the unpack CI job and the extraction-bomb evaluation pass with it). |
| SR-06 | Medium | unpack sandbox | When Rollover runs as root, the sandbox user (uid 65534 inside) maps to root outside, because bubblewrap is started by root without `setpriv`; files the extractors write are root's, and a kernel-level sandbox escape would yield root. (`confirm` already drops to uid 65534 outside.) Dropping root for unpacking too needs the input image and the work directory to be accessible to uid 65534, which changes behaviour for images readable only by root. | **Accepted for v1.0, tracked**: the user guide and the manual page recommend running as an unprivileged user; future work: `drop_root` for unpacking with a copy of the image. |
| SR-07 | Low | `scan` without bubblewrap | Where bubblewrap does not work, the heuristic workers are plain child processes (address-space and file-size limits, no core files, `no_new_privs`): they contain crashes and hangs, not an exploit of SR-04. | **Accepted**: Rollover prints a warning on every such run; `--isolate` turns the warning into exit status 3. |
| SR-08 | Info | worker protocol | A worker is reused for many files; one that was compromised by a file could forge the heuristic facts of later files it is given (result integrity, T8), not reach the host. Answers are capped (64 MiB) and parsed as JSON into fixed types. | Accepted; documented in ARCHITECTURE 14.2. |
| SR-09 | Info | trusted inputs | `--kb DIR`, `--config FILE` and `--evidence FILE` are the analyst's files and are trusted (a knowledge base or an evidence file can change verdicts by design). Rollover never reads them from the scanned tree. | By design (T14); documented. |
| SR-04a | Medium (mitigated) | rollover-heur (Capstone 5.0.6) | Release check of the Capstone advisory list on 2026-12-12 (10 published advisories; none fixed in a 5.0.x release, no newer `capstone-sys` than 0.18.0). Reachable: GHSA-8qp8-2vg2-8mr4 (no CVE yet; use of uninitialised memory in the ARM decoder, all versions; ARM is compiled in). Not reachable: CVE-2026-55894 and GHSA-5q63-4654-94v6 (SH decoder, not compiled in); CVE-2026-47143 (3DNow! NULL dereference, only in `CAPSTONE_X86_REDUCE` builds, which `capstone-sys` does not use); GHSA-5m9f-vqcm-g5pr (WASM) and GHSA-ccqm-jp9r-c59w (Xtensa), not compiled in; CVE-2026-49282 (`cs_insn_name` with invalid ids for M68K and RISC-V, reported on 6.0 development code), Rollover reads names only of instructions Capstone decoded. | **Mitigated** like SR-04, by the sandboxed heuristic workers; tracked with SR-04. |
| SR-10 | Info | temporary directories | Work directories are created with `create_dir` under `$TMPDIR` (fails on an existing name or link, so no pre-planted link is followed), mode 0700; the empty directory the heuristic workers bind is 0755 and holds nothing. | No change. |

No finding was found in the ELF, DWARF, loader-configuration, image or log parsers
beyond the fuzzing results below; every size read from input is bounded before
allocation (file reads are capped by `--max-file-size`, `fstat` size and a `take`
on the reader; counts by file size and fixed caps).

## 3. Decision: heuristic workers by default

THREAT-MODEL T16 planned `--isolate` as an option for hostile corpora. Because SR-04 is
a known, reachable memory-safety bug in the bundled Capstone, v1.0 makes the worker
processes the default:

| Option | Heuristic stage runs |
|---|---|
| (default) | in worker processes, in the bubblewrap sandbox when it can be created, else as plain processes with a warning |
| `--isolate` | in sandboxed worker processes; exit status 3 when the sandbox cannot be created |
| `--no-isolate` | inside the Rollover process (trusted input; slightly faster) |
| `--no-heuristics` | not at all |

Cost (STATUS.md, performance): about 0.13 s to start the sandbox and the first worker,
and a copy of each file to a worker; the report is byte-identical with and without
workers (CLI test `isolated_heuristics_give_the_same_report`, and on the whole corpus).

## 4. Fuzzing

Each target ran for 3,600 s (libFuzzer via cargo-fuzz 0.13.2, nightly Rust,
`-rss_limit_mb=2048 -timeout=10`), the five newer targets in parallel on 4 cores,
seeded as noted.

| Target | Parser | Seeds | Runs | Peak RSS | Result |
|---|---|---|---|---|---|
| `loader_config` | `ld.so.conf` and musl path files, include globs | host `ld.so.conf` files | 6,705,461 | 1,030 MiB | no crash, no timeout |
| `image_facts` | kernel banner and `IKCONFIG`, superblocks, TZif header, component versions | zoneinfo files, an ext4 header, a banner | 18,730,114 | 709 MiB | no crash, no timeout |
| `confirm_logs` | strace and clock-shim logs of `confirm` | sample log lines | 28,910,144 | 579 MiB | no crash, no timeout |
| `heur_scan` | whole heuristic stage incl. Capstone | 86 ELF files from the arm, i686, aarch64 and musl cross libraries | 62,421 | 679 MiB | no crash, no timeout |
| `dwarf_summary` | DWARF reader | sections of the two debug-info fixtures | 55,122,709 | 531 MiB | no crash, no timeout |
| `elf_facts`, `dynamic_segment`, `saferoot_resolver` | ELF facts, dynamic segment, SafeRoot | corpus | 6.93 M / 22.1 M / 81.8 M (M1, one hour each) | 500-656 MiB | no crash (M1); 60 s smoke runs on this commit: see STATUS.md |

All five runs: 3,601 s on 2026-12-11 15:57-16:58 UTC, cargo-fuzz 0.13.2, nightly Rust,
`-rss_limit_mb=2048 -timeout=10`, no artifact written. `heur_scan` is slow per input
(about 17 runs/s with inputs up to 256 KiB), so its coverage is the thinnest; it
reached 3,138 edges.

## 5. Threat model status at v1.0

| Threat | Status |
|---|---|
| T1 malformed ELF | mitigated; fuzzed; the heuristic stage (the one C component) runs in worker processes |
| T2 memory exhaustion | mitigated; fuzzed with a 2 GiB RSS limit; worker address space 4 GiB |
| T3 symbolic-link escapes | mitigated; SR-01 and SR-02 closed the two remaining paths outside the root walker |
| T4-T7, T13, T14 | mitigated as described; tests pass |
| T8 forged results | accepted by design (evidence shown, probes never remove findings, SR-08) |
| T9 extraction | mitigated; seccomp added (SR-05); SR-06 tracked |
| T10, T11, T15 confirm sandbox | mitigated; escape suite passes; host clock unchanged across the local runs |
| T12 dependencies | `cargo deny` and `cargo audit` clean; Capstone advisory SR-04 tracked; reproducible release builds with pinned toolchains (RELEASING.md) |
| T16 disassembler | mitigated by sandboxed workers (section 3); SR-04 tracked |
| T17 DWARF | mitigated; fuzzed |

## 6. Recommendations after v1.0

1. Capstone >= 5.0.7 (SR-04) as soon as a `capstone-sys` release bundles it; re-run the
   `heur_scan` fuzz target.
2. Drop root for the unpack sandbox (SR-06).
3. An independent external review of `rollover-sandbox`, `rollover-emu` and the clock
   shim, the parts where a mistake costs the most.
4. Continuous fuzzing (for example OSS-Fuzz) instead of runs before releases.

## 7. Acceptance for 1.0.0

Owner decision of 2026-12-14, recorded for the 1.0.0 release:

1. **This internal review is accepted for 1.0.0** in place of the external review PLAN.md
   M6 names. An independent review stays recommended (section 6, item 3).
2. **The Capstone advisory is accepted as contained.** Check of 2026-12-14: the newest
   `capstone-sys` is still 0.18.0 (crates.io index; the crate was last updated on
   2026-01-04), which bundles Capstone 5.0.6. Upstream Capstone has since tagged 5.0.7,
   5.0.8 and 5.0.9, but no `capstone-sys` release bundles any of them, so there is
   nothing to upgrade to without vendoring C sources (not done for 1.0.0). SR-04 and
   SR-04a stay mitigated by the sandboxed heuristic workers (section 3), which remain
   the default; `--no-isolate` is documented for trusted input only.

Changes to reviewed code after this review, up to 1.0.0: the unpack watchdog in
`rollover-sandbox` measures the output every 2-100 ms instead of every 100 ms (it only
changes when the existing limits are checked; no namespace, filter, bind or limit
changed), and two classification fixes in `rollover-analysis` (no parser change). The
sandbox and escape tests pass unchanged (docs/STATUS.md, local CI results).
