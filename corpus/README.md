# Tier 1 corpus

Synthetic probe binaries with known answers (docs/PLAN.md, "Validation corpus"). Nothing
built here is committed; `corpus/out/` and `corpus/toolchains/` are ignored by git.

| File | Purpose |
|---|---|
| `toolchains.toml` | pinned toolchains (Ubuntu packages, Bootlin tarballs with SHA-256) and their facts |
| `probes/` | probe sources: one C file per time-usage pattern, `chrono.cpp`, `libmix/` |
| `matrix.py` | the matrix: flag sets, linking, stripping, probes, expected time_t width |
| `fetch-toolchains.py` | downloads tarball toolchains and checks SHA-256; `--apt` prints the pinned apt command; `--pin` records a publisher checksum |
| `build.py` | checks each toolchain's facts against the toolchain itself, then builds the matrix into `out/` with `out/manifest.json` |
| `sstrip.py` | minimal `sstrip` used when ELFkickers' `sstrip` is not installed |
| `gen-expected.py` | writes `expected.toml` from the matrix (`--check` for CI) |
| `expected.toml` | generated labels: `time_bits` (ground truth), `time_abi` (what a symbol-level classifier must say), `hazards` |
| `verify.py` | independent readelf-based cross-check of built files against `expected.toml` |
| `evaluate.py` | stages a root file system per toolchain (C library + probes), runs `rollover scan` and checks the M1 and M2 acceptance criteria (time ABI, libmix pairs, reproducible JSON, HTML); writes `out/evaluation.json` |
| `firmware/` | sources of the stand-ins for BusyBox, gpsd and mke2fs in the synthetic images: they reproduce the version strings Rollover reads and nothing else |
| `firmware.py` | builds two synthetic OpenWrt-like images (uImage with LZMA payload, SquashFS root, ext4 data partition) from the musl 1.1.24 and 1.2.5 armv7 toolchains into `out/firmware/` |
| `openwrt.py` | downloads real OpenWrt 21.02.7 and 22.03.5 `armvirt/32` root file system images (names and SHA-256 from the release `sha256sums`) into `out/openwrt/` and runs `evaluate-firmware.py` on them; prints "skipped" when downloads.openwrt.org is unreachable (`--require` fails instead); `--old-target`/`--new-target` compare across a target rename, e.g. 22.03.7 `armvirt/32` with 23.05.5 `armsr/armv7` |
| `spike/` | M4 spike: `timepaths.c` (guest time paths) and `run.py` (runs it under qemu-user with and without the clock shim on the arm, i386 and mips toolchains; results in `out/spike/`; see docs/SPIKE-QEMU-TIME.md) |
| `dynprobe/minibox.c` | multi-call `date`/`touch`/`stat`/`ntpd` with the C library's own time code, for the `rollover confirm` evaluation (`-DNTP_NAIVE`: NTP client without era handling) |
| `fetch-busybox.py` | downloads Ubuntu's static BusyBox for armhf and i386 (22.04 and 24.04), pinned by SHA-256, into `out/busybox/` |
| `evaluate-dynamic.py` | M4 acceptance: `rollover confirm` probe outcomes per toolchain, flag set and NTP client variant, on real BusyBox binaries, and the `--evidence` merge; writes `out/dynamic/evaluation.json` |
| `heur/` | M5 truncation probes (`trunc_*.c` keep a `time()`/`mktime()` result in 32 bits, `notrunc*.c` do not) and `libplain/` (a library whose interface has no time type); `heur/build.py` builds them for x86-64 and AArch64 and builds libmix/libplain pairs with debug information into `out/heur/` |
| `fetch-timeclients.py` | downloads real NTP and GPS clients (chrony, NTPsec, gpsd, linuxptp, systemd-timesyncd, OpenNTPD; Ubuntu 24.04 armhf, pinned by SHA-256) into `out/timeclients/<package>/` |
| `evaluate-heuristics.py` | M5 acceptance: the heuristic stage on every static probe (precision and recall of "likely time32", unknown rate), no change to dynamic verdicts except uClibc-ng >= 1.0.46, uClibc-ng library state, truncation, NTP/GPS clients, DWARF assist; writes `out/heuristics-evaluation.json` |
| `evaluate-firmware.py` | M3 acceptance: the upgrade pair (synthetic, or real images with `--old`/`--new`) and four extraction bombs built at run time; writes `out/firmware/evaluation.json` |

Python 3.12 or later, standard library only.

## Quick start (Ubuntu 24.04)

```sh
sudo $(python3 corpus/fetch-toolchains.py --apt)   # pinned cross compilers
python3 corpus/fetch-toolchains.py                 # tarball toolchains with pinned sha256
python3 corpus/build.py                            # every installed toolchain
python3 corpus/verify.py
cargo build --release && python3 corpus/evaluate.py
```

M3 (firmware images; needs bubblewrap, unblob, mksquashfs, mkimage, xz, mkfs.ext4):

```sh
python3 corpus/fetch-toolchains.py bootlin-armv7-eabihf-musl bootlin-armv7-eabihf-musl-old
python3 corpus/build.py bootlin-armv7-eabihf-musl bootlin-armv7-eabihf-musl-old
python3 corpus/firmware.py
cargo build --release && python3 corpus/evaluate-firmware.py
# with real images: python3 corpus/evaluate-firmware.py --old OLD.bin --new NEW.bin
```

M4 (dynamic confirmation; needs bubblewrap and the dynamically linked `qemu-user`):

```sh
sudo apt-get install bubblewrap qemu-user
python3 corpus/fetch-toolchains.py bootlin-armv7-eabihf-glibc bootlin-armv7-eabihf-musl \
    bootlin-armv7-eabihf-musl-old bootlin-armv7-eabihf-uclibc bootlin-x86-i686-musl \
    bootlin-mips32el-uclibc bootlin-mips32el-uclibc-old bootlin-mips32-glibc
python3 corpus/fetch-busybox.py
cargo build --release && python3 corpus/evaluate-dynamic.py
python3 corpus/spike/run.py     # the spike measurement
```

Never run `corpus/spike/timepaths.c` with `--set` outside a sandbox without
capabilities: as root and without the shim it sets the host clock.

unblob needs `sasquatch` for SquashFS; `tools/sasquatch-compat.sh` stands in for it with
the distribution's `unsquashfs` on test machines (standard little-endian SquashFS only).

## Adding a toolchain

1. Add a `[[toolchain]]` entry. For a tarball, leave `sha256 = ""` and run
   `python3 corpus/fetch-toolchains.py --pin NAME` where the host is reachable; review the
   diff. Never type a checksum in by hand.
2. Fetch it, then fill in the facts (`libc_version`, `default_time_bits`, `static`,
   `static_pie`, `cxx`, and `uclibc_time64` for uClibc-ng). `build.py` refuses to build
   when the C library version, default `time_t` width or uClibc-ng time64 switch disagree
   with the toolchain's headers.
3. `python3 corpus/build.py NAME && python3 corpus/gen-expected.py && python3 corpus/verify.py NAME`,
   then set `verified = true`.

## Notes from the first builds

- Ubuntu 24.04's armhf GCC predefines `_TIME_BITS=64`; its "default" builds are time64 and
  the `time32` flag set (`-U_TIME_BITS -U_FILE_OFFSET_BITS`) produces the legacy ABI.
- Legacy symbols can carry a `GLIBC_2.34` version (for example `sem_timedwait@GLIBC_2.34`
  after the libpthread merge), so a symbol version >= 2.34 does not imply time64.
- binutils 2.42 `readelf -D` lists no symbols for `sstrip`ed files that only have
  `DT_GNU_HASH`; `verify.py` checks those through their unstripped sibling.
- musl's `<dlfcn.h>` redirects `dlsym` to `__dlsym_time64` only when `_REDIR_TIME64` is
  already defined by an earlier header; `dlsym.c` includes `<dlfcn.h>` first, so on
  32-bit musl >= 1.2 it imports the legacy `dlsym` although its `time_t` is 64-bit.
- musl does not redirect `ioctl` or `fcntl`; `abionly` shows no time ABI on musl.
- Bootlin's armv7 musl GCC accepts `-static-pie` but links a dynamic executable;
  `build.py` rejects static links that have `PT_INTERP`.
- uClibc-ng names its library `libuClibc-<version>.so` (`libc.so.0` links to it) and
  embeds `uClibc-ng release release version <version>.`; a time64 build exports the
  same names as a time32 one.
- The 2020.02 Bootlin musl tarball contains an absolute symlink for the musl loader;
  `fetch-toolchains.py` skips such links and lists them.
