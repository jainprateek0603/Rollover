# Rollover

**Find 2036/2038 time bombs in firmware you cannot rebuild.**

Rollover examines embedded-Linux firmware - whole images, root file systems and ELF
binaries - for code that will mishandle time when 32-bit counters roll over, without
needing source code:

| Rollover | When (UTC) |
|---|---|
| NTP era 0 ends | 2036-02-07 06:28:16 |
| Signed 32-bit `time_t` overflows | 2038-01-19 03:14:07 |
| GPS week number (10-bit) rolls over | 2038-11-21 00:00:00 GPS time |
| Unsigned 32-bit seconds overflow | 2106-02-07 06:28:15 |

> **Status: 1.0.0-rc.1, release candidate for v1.0 (milestone M6).** Every planned
> feature is built: scans of firmware images (unpacked with unblob in a bubblewrap
> sandbox), root file systems and single ELF files; C library and ABI detection,
> per-object time ABI, the dynamic linking graph with mixed-ABI findings, kernel, file
> systems, time-zone data and known-bad components; heuristics for static binaries, run
> in sandboxed worker processes; dynamic confirmation under QEMU with a shifted clock;
> JSON, HTML, text and SARIF reports, suppressions and report diffs. It is a release
> candidate rather than 1.0.0 because the security review was done by the project, not
> externally, the bundled Capstone has an advisory that is contained but not fixed, and
> real OpenWrt images could not be tested
> ([docs/STATUS.md](docs/STATUS.md) lists what is verified and what is not).

## Why

The fix for 2038 on 32-bit systems is a rebuild with the right C library and flags:

- **glibc**: 64-bit `time_t` only when built with `-D_TIME_BITS=64` (glibc 2.34 or later);
- **musl**: 64-bit since 1.2.0 (2020);
- **uClibc-ng**: optional since 1.0.46, default since 1.0.49 (2024);
- **Android 32-bit (Bionic)**: never;
- **kernel**: 32-bit kernels need Linux 5.6 or later (time64 syscalls from 5.1).

Hospitals, factories and utilities usually hold only a vendor's image. They cannot tell
whether the vendor rebuilt anything, and some failures arrive early: any program that
computes a date more than about eleven years ahead (as of December 2026) already
overflows today.

Build-time checks exist (OpenEmbedded's `32bit-time` QA test) and so do source-level
checkers, but firmware analysers such as EMBA, FACT, cwe_checker and unblob have no Y2038
check. Details: [docs/RESEARCH.md](docs/RESEARCH.md).

## What Rollover reports

For each ELF object: its ABI, C library, language runtime and **time ABI** (time32, time64,
mixed, none observed, unknown), plus findings. Each finding has a rule ID, risk, confidence,
the rollover date it concerns, the evidence (for example the import `clock_gettime` with
version `GLIBC_2.4`), the expected failure and a remediation. For the system: the C
library and whether it has time64 entry points, the distribution and the kernel version
(from module `vermagic`). Libraries are found the way the C library's loader would find
them inside the root file system (`DT_RPATH`, `DT_RUNPATH`, `ld.so.conf`, musl's path
file, default directories, `$ORIGIN`); imports are bound to the library that defines
them, so a time64 program using a time32 library (or the reverse) is reported, and each
program is judged against the C library it actually loads.

For a firmware image, Rollover also reports what the extractor found (chunks, problems,
root file systems), the kernel version from its banner and, where the kernel embeds its
configuration, whether the legacy 32-bit time calls are built in; ext2/3/4 file systems
with 128-byte inodes and XFS without `bigtime`; zoneinfo files that are TZif version 1
only; and BusyBox `ntpd` before 1.37.0, gpsd 3.20-3.22 and mke2fs before 1.46.4.

There is deliberately **no "safe" label**: the clean result is "no issue found", always
listed with what could not be checked.

Example: a firmware image in the OpenWrt layout (uImage kernel, SquashFS root, ext4
data partition), built by `corpus/firmware.py` from the test corpus with the musl 1.1.24
toolchain - synthetic, but scanned end to end as an image:

```
$ rollover scan openwrt-like-21.02.bin
Rollover 1.0.0-rc.1 report for openwrt-like-21.02.bin
Knowledge base 2026.12.3 (b6e0491b7ff4)

System
  C library: musl (version unknown) at lib/libc.so (time64: no; bound by 13 objects)
  Distribution: openwrt 21.02.7
  Kernel: 5.4.238 (32-bit, from image_extract/64-357.lzma_extract/lzma.uncompressed)
  Root file system: image_extract/65536-712704.squashfs_v4_le_extract
  Image: 4915200 bytes, sha256 101384691dbcf9f8; unblob 26.11.26: complete (unblob exited with status 0); 19 chunks, 1 unknown stretches (64 bytes), 0 problems
  Root candidate: image_extract/65536-712704.squashfs_v4_le_extract (has bin, sbin, lib, usr, etc; loader lib/ld-musl-armhf.so.1; 36 entries), analysed
  Kernel image: 5.4.238 in image_extract/64-357.lzma_extract/lzma.uncompressed (32-bit from compiler triplet arm-openwrt-linux-muslgnueabi-gcc)
  File system: squashfs in image at offset 65536 (squashfs 4.0 (little-endian): unsigned 32-bit timestamps; from superblock)
  File system: ext4 in image at offset 720896 (ext4: 128-byte inodes, 4096-byte blocks, revision 1, minimum extra inode size 0; from superblock)
  Component: busybox 1.33.2 at bin/busybox (with ntpd)
  Component: e2fsprogs 1.45.6 at usr/sbin/mke2fs
  Component: gpsd 3.22 at usr/sbin/gpsd
  Time zones: 2 TZif files under usr/share/zoneinfo (version 1: 2)

Objects: 14 ELF objects (14 files): 7 at risk, 2 to review, 4 no issue found, 1 not analysable
Time ABI: time32 9, none-observed 4, unknown 1

System findings
  RO-LIB-001 C library has no time64 entry points (high/high)
  RO-KRN-002 32-bit kernel 5.1-5.5 (medium/medium)
  RO-BASE-001 Distribution baseline implies 32-bit time_t (info/low)
  RO-FS-003 File system limited to 2106/2107 (info/high)
  RO-FS-001 ext2/3/4 with 128-byte inodes (medium/high)
  RO-TZ-001 TZif version 1 only (medium/high)
  RO-META-001 Not Linux ELF userland (info/-)

At risk
  bin/busybox  [time32, arm]
      RO-ABI-001 32-bit time_t object reads or sets the wall clock (high/high): gettimeofday, time
      RO-NTP-001 BusyBox ntpd before 1.37.0 (high/high)
  usr/bin/convert  [time32, arm]
      RO-ABI-003 32-bit time_t object converts calendar time (medium/high): localtime, mktime
  usr/bin/deadline  [time32, arm]
      RO-ABI-001 32-bit time_t object reads or sets the wall clock (high/high): clock_gettime, pthread_cond_timedwait, sem_timedwait
  usr/bin/filetime  [time32, arm]
      RO-ABI-004 32-bit time_t object uses file times (medium/high): stat, utimensat
  usr/bin/wallclock  [time32, arm]
      RO-ABI-001 32-bit time_t object reads or sets the wall clock (high/high): clock_gettime, gettimeofday, time
  usr/sbin/gpsd  [time32, arm]
      RO-ABI-001 32-bit time_t object reads or sets the wall clock (high/high): clock_gettime
      RO-GPS-002 gpsd 3.20-3.22 (medium/medium)
      RO-GPS-001 GPS time consumer (info/medium)
  usr/sbin/mke2fs  [time32, arm]
      RO-ABI-001 32-bit time_t object reads or sets the wall clock (high/high): time
      RO-FS-004 Old mke2fs (low/medium)

Review
  usr/bin/dlsym  [time32, arm]
      RO-ABI-006 Object compiled with 32-bit time_t, no time calls seen (info/high): dlsym
      RO-ABI-010 Time function looked up by name at run time (medium/low): dlsym, "clock_gettime"
  usr/bin/interval  [time32, arm]
      RO-ABI-005 32-bit time_t object uses relative timeouts or usage data only (low/high): nanosleep, select

Not analysable: 1 (unknown-libc 1)
Blind spots (RO-META-002): dlopen()/LD_PRELOAD, custom 32-bit time storage, far-future arithmetic, protocol fields.
Highest risk: high
```

The same layout built with musl 1.2.5 (the upgrade), compared:

```
$ rollover diff old.json new.json
Rollover diff: openwrt-like-21.02.bin -> openwrt-like-22.03.bin
C library: musl ? (no time64, 13 objects) -> musl ? (time64, 13 objects)
Distribution: openwrt 21.02.7 -> openwrt 22.03.5
Kernel: 5.4.238 -> 5.10.176
Components: busybox 1.33.2, e2fsprogs 1.45.6, gpsd 3.22 -> busybox 1.35.0, e2fsprogs 1.46.5, gpsd 3.23.1
Objects: 14 -> 14 (0 added, 0 removed, 8 changed time ABI)
Time ABI: none-observed 4 -> 4, time32 9 -> 1, time64 0 -> 8, unknown 1 -> 1
Status: at-risk 7 -> 1, no-issue-found 4 -> 11, not-analysable 1 -> 1, review 2 -> 1
Highest risk: high (unchanged)
Findings: 0 added, 15 removed
...
```

## Install

**Release binaries** (from the GitHub release, once published): statically linked for
x86-64 and AArch64 Linux, with `SHA256SUMS` and `provenance.json`; the builds are
reproducible ([docs/RELEASING.md](docs/RELEASING.md)).

```
sha256sum -c SHA256SUMS --ignore-missing
tar xzf rollover-<version>-x86_64-unknown-linux-musl.tar.gz
sudo install -m 755 rollover-<version>-x86_64-unknown-linux-musl/rollover /usr/local/bin/
```

**From source**: Rust 1.85 or later and a C compiler (Capstone and the clock shim):
`cargo build --release --locked` gives `target/release/rollover`.

Static analysis of directories and ELF files needs nothing else. Firmware images need
[bubblewrap](https://github.com/containers/bubblewrap) (unprivileged user namespaces),
`prlimit` (util-linux) and [unblob](https://unblob.org) with its extractors;
`rollover confirm` needs bubblewrap and a dynamically linked `qemu-user` on an x86-64 or
AArch64 host. Details: [docs/USER-GUIDE.md](docs/USER-GUIDE.md) section 1.

## Quick start

```
rollover scan rootfs/                                   # text report
rollover scan firmware.bin --isolate --format json --format html -o out/
rollover scan rootfs/ --format sarif -o out/ --fail-on medium --reproducible   # CI
rollover explain RO-ABI-001                             # a rule and its fix
rollover confirm rootfs/ --probe epoch --probe clock --format json -o ev.json
rollover scan rootfs/ --evidence ev.json                # merge dynamic evidence
rollover diff old.json new.json                         # firmware vs upgrade
```

Exit status: 0 nothing at or above `--fail-on` (default `high`), 1 such findings, 2 usage
or configuration error, 3 the analysis could not run. Every command and option:
`man ./docs/rollover.1`; how to read the results: [docs/USER-GUIDE.md](docs/USER-GUIDE.md).

## Safety

Firmware is treated as hostile. Static analysis never executes anything from the input;
the parsers are Rust without unsafe code, bounded and fuzzed; symbolic links never leave
the root. The only C code that reads input (the Capstone disassembler) runs in worker
processes inside the bubblewrap sandbox. unblob runs in the sandbox (no network,
read-only host view, uid 65534, system-call deny-list, limits). `rollover confirm`, the
only command that executes firmware code, runs it under QEMU in a stricter sandbox that,
among others, forbids setting the host clock, and refuses to run without it. Everything
is local and offline. Details: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md),
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

## Limitations

- Time stored in the program's own 32-bit fields, file formats or network protocols.
- Code reached only through `dlopen` or `LD_PRELOAD`, and environment-dependent library
  search (`LD_LIBRARY_PATH`, `$PLATFORM`, relative search paths).
- Whether an imported function is actually called, and whether a time32/time64 library
  interface passes time types (unless the library has DWARF; RO-LIB-002 has low
  confidence otherwise).
- Many static binaries: on the test corpus about half stay `unknown` (for example every
  stripped static glibc >= 2.31 binary, which contains both time code paths); when the
  heuristics do decide "likely time32" they were right 50 times out of 50.
- The `UCLIBC_USE_TIME64` state of uClibc-ng builds whose `difftime` and system calls do
  not show it (the `epoch` probe of `confirm` answers it for the root's `date`).
- NTP clients other than BusyBox `ntpd`, chrony, OpenNTPD, systemd-timesyncd, NTPsec,
  lwIP SNTP and ntpdate/sntp (era handling read from source; ntpclient not examined).
- `confirm`: absolute waits and kernel timestamps are not shifted by the clock shim;
  probes use BusyBox/coreutils `date`, `touch`, `stat` and `ntpd` syntax.
- RTOS and bare-metal firmware, GPS receiver firmware on separate chips, encrypted or
  vendor-specific images unblob cannot unpack, file-system images stored as files
  inside a root.
- Tested on synthetic firmware and real Ubuntu armhf packages; real vendor images
  (OpenWrt, Buildroot, Yocto) have not been run in this project's environment.

## Documentation

| Document | Content |
|---|---|
| [docs/USER-GUIDE.md](docs/USER-GUIDE.md) | installation, inputs, reading reports, heuristics, confirmation, CI use, troubleshooting |
| [docs/rollover.1](docs/rollover.1) | manual page (`man ./docs/rollover.1`) |
| [docs/rule-reference.md](docs/rule-reference.md) | every rule, generated from the rule metadata |
| [docs/RULES.md](docs/RULES.md) | rule catalogue with design notes |
| [docs/RESEARCH.md](docs/RESEARCH.md) | verified facts and sources |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | requirements, components, data model, classification logic, decisions |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | hostile-input and sandbox design |
| [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) | v1.0 review of parsers and sandboxes, findings, fuzzing |
| [docs/SPIKE-QEMU-TIME.md](docs/SPIKE-QEMU-TIME.md) | which guest time paths of qemu-user the clock shim covers (measured) |
| [docs/RELEASING.md](docs/RELEASING.md) | reproducible release builds, checksums, provenance, release checklist |
| [docs/PLAN.md](docs/PLAN.md) | milestones, acceptance criteria, validation corpus, risks |
| [docs/STATUS.md](docs/STATUS.md) | project state, measured results, known limitations, future work |
| [docs/IDEA-REVIEW.md](docs/IDEA-REVIEW.md) | flaws found in the original idea and how the design answers them |
| [data/](data/) | knowledge base: ABI table, generated glibc/musl symbol maps, system calls, version timeline |
| [corpus/README.md](corpus/README.md) | test corpus: toolchains, probes, expected labels, evaluation |
| [CHANGELOG.md](CHANGELOG.md) | changes per release |

## Responsible use

Analyse only firmware you are allowed to examine. Rollover works offline, never decrypts
or bypasses protection, and does not execute anything unless you run the sandboxed
`confirm` command.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT licence](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this work, as defined in the
Apache-2.0 licence, shall be dual licensed as above, without any additional terms or
conditions.
