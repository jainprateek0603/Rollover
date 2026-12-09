# Status

Last updated: 2026-12-09, end of milestone **M3 - Firmware images (v0.3)** (branch
`m3-firmware-images`).

## Done in M3

- **`rollover-sandbox`** (decision D7: bubblewrap plus `prlimit`): user, IPC, PID,
  network, UTS and cgroup namespaces; uid/gid 65534; no capabilities; new session;
  minimal read-only host view (`/usr`, `/bin`, `/sbin`, `/lib*`, `/etc/ld.so.cache`,
  `/etc/alternatives`, the tool's installation); read-only sandbox root; one writable
  work directory; size-limited `/tmp`; cleared environment; per-process rlimits
  (`FSIZE`, `NOFILE`, `CPU`, `AS`, `NPROC`); a watchdog for wall-clock time, output size
  and entry count that kills the sandbox. `Sandbox::new` runs a test sandbox and fails
  when it cannot be created; the CLI then refuses to unpack (exit status 3).
- **`rollover-unpack`**: unblob 26.11.26 in the sandbox; chunk report parsing (chunks,
  unknown stretches, problems, nested extraction reports); extraction status
  `complete | partial | failed | limit`; root-file-system discovery that never follows
  symlinks; kernel banners and embedded configurations outside the roots; superblocks at
  chunk offsets; extracted files made readable by the owner; unblob's
  `<file>_extract` directories inside the chosen root moved aside.
- **`rollover-image`**: kernel banner and compiler triplet, `IKCFG_ST` configuration
  (1 MiB cap), ext2/3/4, XFS, SquashFS superblocks, TZif version, BusyBox banner and
  applet table, gpsd and mke2fs version strings. Real-tool tests against mkfs.ext4,
  mkfs.xfs, mksquashfs and the host's busybox, mke2fs and gpsd.
- **Rules** RO-KRN-003, RO-FS-001..004, RO-TZ-001, RO-NTP-001, RO-GPS-002 (now Medium
  confidence), with failure mode, remediation and limits; RO-KRN-001/002 also from
  banners of known word size. KB `[[component]]` facts (KB 2026.12.2).
- **CLI**: images as `scan` input, `--rootfs`, `--work-dir`, `rollover unpack`,
  `rollover diff`, `--format sarif`, `[unpack]` in `rollover.toml`.
- **Reports**: `image` section, `input.rootfs`, `system.components`,
  `system.zoneinfo`; SARIF 2.1.0; diff (`rollover.diff/1`); text/HTML context lines
  (all sanitised; hostile-name snapshot extended to the new fields).
- **Fix** (M1 bug found by the acceptance test): distribution baselines compared
  "21.02.7" against "21.02" numerically and missed OpenWrt 21.02.x; now compared within
  the series.
- **Corpus**: `corpus/firmware.py` (synthetic OpenWrt-like images),
  `corpus/evaluate-firmware.py` (upgrade pair + four bombs); CI job `unpack`; fuzz target
  `image_facts`.
- Docs: ARCHITECTURE (status, crates, 10, 11, 13.1, D7), THREAT-MODEL (T9, T13, sandbox
  table), RESEARCH 11, RULES, README, CHANGELOG, corpus README. Version `0.3.0`.
- Tests: 130 Rust tests (70 at the end of M2), all passing with
  `ROLLOVER_REQUIRE_SANDBOX=1 ROLLOVER_REQUIRE_UNBLOB=1`.

## Acceptance criteria (PLAN.md M3)

| Criterion | Result |
|---|---|
| OpenWrt 21.02 vs 22.03 images of the same 32-bit target show time32 musl userland -> time64 | **met on synthetic images, not yet on real OpenWrt images.** `downloads.openwrt.org` is blocked by this environment's network policy (proxy 403; also no mirror reachable), so the real images could not be fetched. Stand-ins built by `corpus/firmware.py` (OpenWrt layout: uImage + LZMA, SquashFS root, ext4 data; armv7, musl 1.1.24 from Bootlin 2020.02-2 vs musl 1.2.5 from Bootlin 2024.05-1; corpus probes plus BusyBox/gpsd/mke2fs stand-ins). Result: old image musl without time64 entry points, RO-LIB-001, RO-BASE-001 (openwrt 21.02.7), time32 9 / time64 0 of 14 objects; new image musl with time64, no RO-LIB-001, time32 1 / time64 8; `rollover diff`: 8 objects time32 -> time64, 15 findings removed (RO-ABI-001 5 -> 0, RO-LIB-001, RO-BASE-001, RO-KRN-002, RO-FS-001, RO-FS-004, RO-GPS-002, RO-TZ-001 ...), kernels 5.4.238 -> 5.10.176 from the banners. The remaining time32 object in 22.03 is the `dlsym` probe (M1 behaviour). |
| Extraction-bomb samples stay inside limits | **met.** Limits 64 MiB output, 5,000 entries, 32 MiB per file, 300 s. gzip of 2 GiB zeros: `partial` (7z killed by SIGXFSZ, reported), 33.6 MB written, largest file 32 MiB, 3.4 s. SquashFS with a 1 GiB sparse file: `partial`, 7 KB written. SquashFS with 20,200 entries: `limit` after 5,474 entries, 1.8 s. 20 nested gzip layers: `complete`, depth limit 10, 24 entries. Plus Rust tests: malicious symlinks (absolute, escaping, loops) never leave the extraction directory; wall-clock limit kills every process in the sandbox. |

To finish the first criterion: in an environment that can reach downloads.openwrt.org,
run `python3 corpus/openwrt.py --require`. It takes the `armvirt/32` root file system
images of 21.02.7 and 22.03.5 named in each release's `sha256sums`, checks their SHA-256
and runs `corpus/evaluate-firmware.py` on them (images stay in the git-ignored
`corpus/out/openwrt/`). Here it prints "skipped" (proxy 403). Neither the file-name
selection nor the result on real images has been verified, because the host was never
reachable from this session.

M1/M2 criteria re-checked on the CI corpus subset (7 toolchains, 791 objects): all 9
evaluation criteria ok, precision/recall 1.0. Perf: synthetic tree in 1.7 s with 4 jobs.

## Local CI results

GitHub Actions still cannot start jobs (account billing). Every job of
`.github/workflows/ci.yml`, including the new `unpack` job, was run locally on
2026-12-09 on commit cf77afc (later commits change only docs), Ubuntu 24.04 container
(running as root), 4 CPUs, Rust 1.97 stable, 1.85, nightly; `RUSTFLAGS=-D warnings`.

| CI job | Command(s) | Result |
|---|---|---|
| fmt | `cargo fmt --all --check` | pass |
| clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| test | `cargo test --workspace --locked`; `cargo run --locked -p rollover-cli -- --version`; `python3 tools/check-deps.py` | pass: 130 tests; `rollover 0.3.0`; dependency rules ok (10 crates) |
| msrv | `cargo +1.85 check --workspace --all-targets --locked` | pass |
| deny | `cargo deny --locked check advisories bans licenses sources` (0.22.3) | pass (warnings: duplicate `syn`, `winnow`, as in M2) |
| audit | `cargo audit --deny warnings` (0.23.0, 1,630 advisories) | pass, 81 crates |
| corpus | `gen-expected.py --check`; `build.py` for the CI subset (ubuntu armhf/i686/x86_64 glibc, x86_64 musl, Bootlin armv7 musl, mips32el uClibc-ng new/old); `verify.py`; release build; `evaluate.py`; `cargo test -p rollover-elf --test corpus` | pass: 0 mismatches; all 9 criteria ok; corpus test ok |
| kb-reproducible | `python3 tools/kbgen.py -o OUT`; `diff -u data/time-symbols.toml OUT` | pass |
| perf | `synth-tree`; `rollover scan --jobs 4` | pass: 1,780 ms (limit 10,000) |
| fuzz | `cargo +nightly fuzz run -O T -- -max_total_time=60 -rss_limit_mb=2048 -timeout=10` | pass, no crash: elf_facts 1.62 M runs, dynamic_segment 3.50 M, saferoot_resolver 2.04 M, loader_config 0.82 M, image_facts 1.55 M |
| unpack (new) | `ROLLOVER_REQUIRE_SANDBOX=1 ROLLOVER_REQUIRE_UNBLOB=1 cargo test --locked -p rollover-sandbox -p rollover-image -p rollover-unpack -p rollover-cli`; `corpus/firmware.py`; `corpus/evaluate-firmware.py` | pass: all tests run (none skipped); M3 criteria all met (synthetic images) |

The sandbox tests were also run as an unprivileged user (uid 65534, `setpriv`): 12/12
pass, including the process limit that the kernel does not apply to root.

## Environment notes for this session

- unblob 26.11.26 from PyPI in a venv; extractors from Ubuntu packages. Installing the
  sasquatch `.deb` and building sasquatch or BusyBox from source were refused by this
  session's tool policy, so `tools/sasquatch-compat.sh` (unsquashfs wrapper, standard
  little-endian SquashFS 4 only) stood in for sasquatch, and BusyBox/gpsd/mke2fs in the
  test images are stand-ins (`corpus/firmware/*.c`) reproducing the version strings.
  The parsers were checked against real Ubuntu busybox 1.36.1, mke2fs 1.47.0 and gpsd
  3.25 binaries (`crates/rollover-image/tests/real_tools.rs`).
- The CI `unpack` job sets `kernel.apparmor_restrict_unprivileged_userns=0` for
  bubblewrap on Ubuntu 24.04 runners; not verified on a runner (Actions unavailable).

## Open issues

1. **Real OpenWrt images not tested** (network policy, see above); likewise real vendor
   images and sasquatch's vendor SquashFS variants.
2. **One root per run**: `--rootfs` takes one directory; the design's repeated
   `--rootfs` is not built. Further roots are listed and named in RO-META-002.
3. **Watchdog limits are polled** (100 ms): a fast writer overshoots by one interval
   (observed: 5,474 entries for a 5,000 limit). Directories an extractor makes
   unreadable during extraction are not counted until fixed afterwards.
4. **No seccomp filter** in the unpack sandbox (planned with the M4 execution sandbox);
   `RLIMIT_NPROC` has no effect when Rollover runs as root.
5. **Kernel word size** needs an embedded configuration or a compiler triplet in the
   banner; otherwise RO-KRN-001/002 are not evaluated for that kernel (noted in
   RO-META-002). RO-KRN-003 needs `CONFIG_IKCONFIG`, which most vendor kernels lack.
6. **Component versions** come from strings (gpsd and mke2fs Medium confidence);
   backported fixes are invisible. Only BusyBox, gpsd and e2fsprogs are recognised.
7. **File systems inside a root** (image files stored in the root) are not parsed; JFFS2,
   FAT, exFAT only from unblob handler names (unblob has no XFS or exFAT handler; XFS is
   found by probing unknown stretches).
8. `corpus/firmware.py` images are not byte-reproducible (tool timestamps); the
   evaluation does not depend on their hashes.
9. From M2, still open: scope model (no interposition), glibc default directories
   approximated, RO-LIB-002 pairs only Time32/Time64; musl version not reported (the
   synthetic images show "musl ?"); uClibc-ng time64 pair missing from the corpus;
   `loader_config` and now `image_facts` need their 1-hour fuzz runs before v1.0.

## Next step

Merge `m3-firmware-images` into `main` (on the local results above while Actions cannot
start jobs), then start **M4 - Dynamic confirmation (v0.4)** on branch
`m4-dynamic-confirmation` in a fresh session from `main`: first the one-week spike
(PLAN M4 step 1: which guest time syscalls QEMU user mode serves through interposable
host libc calls, measured with a shim; go/no-go between the host-side shim, D8, and
full-system emulation), then the execution sandbox built on `rollover-sandbox` (add the
seccomp deny-list and the settings of THREAT-MODEL "Sandbox specification (v2)"), the
qemu runner, probes (epoch, clock, filetime, ntp, bin), fake NTP server, strace parsing,
evidence merge and RO-DYN-001..005. If network access allows, close open issue 1 first
by running `python3 corpus/openwrt.py --require`.
