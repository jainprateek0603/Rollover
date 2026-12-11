# Rule catalogue

Initial rule set. IDs are stable once released; retired rules keep their ID.
Columns: **Risk** (impact if real), **Conf.** (confidence the evidence gives),
**Date** (rollover that triggers it), **Ver** (milestone that ships it).
Logic references [ARCHITECTURE.md section 8](ARCHITECTURE.md#8-classification-logic).
"Time32 object" means section 8.3 classified the object as `Time32` or `Mixed`.

## Object time ABI (RO-ABI)

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-ABI-001 | Time32 object imports `wallclock-read` or `wallclock-set` symbols | High | High | 2038 | v1 |
| RO-ABI-002 | Time32 object imports `deadline` symbols | High | High | 2038 | v1 |
| RO-ABI-003 | Time32 object imports `conversion` symbols | Medium | High | 2038 | v1 |
| RO-ABI-004 | Time32 object imports `file-time` symbols | Medium | High | 2038 | v1 |
| RO-ABI-005 | Time32 object imports only `interval`, `usage` or `ipc-metadata` symbols | Low | High | 2038 | v1 |
| RO-ABI-006 | Object compiled with 32-bit `time_t` but imports only `abi-only` symbols | Info | High | - | v1 |
| RO-ABI-007 | Object imports legacy and time64 variants together (`Mixed`) | Medium | High | 2038 | v1 |
| RO-ABI-008 | 32-bit Bionic object with any time import | High | High | 2038 | v1 |
| RO-ABI-009 | Object linked to a uClibc-ng instance that is time32 (version < 1.0.46, or switch off) and imports time symbols | High | Medium | 2038 | v1 |
| RO-ABI-010 | `dlsym` imported and a legacy time-symbol name present as a string, on a `dual`/`redirect` ABI | Medium | Low | 2038 | v1 |
| RO-ABI-011 | Static binary, no recognised runtime: not analysable in v1 | Info | - | - | v1 |
| RO-ABI-012 | Guarded fallback (legacy `clock_gettime` + `__clock_gettime64` lookup) but the libc lacks `__clock_gettime64`, so the fallback runs | High | Medium | 2038 | v1 |

Rules 001-005 report one finding per object with the highest category as headline and all
matching imports as evidence. Remediation: rebuild with `-D_TIME_BITS=64
-D_FILE_OFFSET_BITS=64` (glibc >= 2.34), against musl >= 1.2.0, or with uClibc-ng >= 1.0.46 and
`UCLIBC_USE_TIME64=y`; for Bionic, move to a 64-bit ABI. Rebuilding changes the ABI of
libraries that expose `time_t`: rebuild their users together.

False positives: imports that are never called (dead code) - unavoidable statically.
False negatives: time kept in custom 32-bit fields; calls through `dlopen`ed libraries.

## Libraries and linking (RO-LIB)

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-LIB-001 | Root file system's C library has no time64 entry points: glibc < 2.34 on a `dual` ABI, musl < 1.2.0 on a `redirect` ABI, uClibc-ng < 1.0.46 | High | High | 2038 | v1 |
| RO-LIB-002 | Mixed-ABI edge: a `Time64` object binds non-libc symbols from a `Time32` library, or the reverse | Medium | Low | now / 2038 | v1 |
| RO-LIB-003 | Object depends on a library with High findings (inherited exposure; symbols listed) | Low | Low | 2038 | v1 |
| RO-LIB-004 | uClibc-ng with 64-bit `time_t` (`difftime` converts 64-bit values) that makes no time64 system call and calls the legacy `clock_gettime` (kernel headers < 5.1; heuristic) | High | Low | now | v3 |

RO-LIB-001 means no binary can be fixed without upgrading the C library first.
RO-LIB-002 can corrupt data **today** if the shared interface passes `time_t`, `timespec`,
`timeval` or `stat`; Rollover cannot see function signatures without debug info, so
confidence stays Low unless DWARF confirms (v3).

As built in v0.2 (ARCHITECTURE.md 8.10): libraries are found with the loader search of
the object's C library inside the root and imports bind to the first definition in load
order. RO-LIB-002 is reported on the importing object, once per library it binds
non-C-library symbols from, when one side is time32 and the other time64; RO-LIB-003 once
per direct dependency outside the C library that has a High finding of its own. The
corpus `libmix` pairs (time32 library + time64 program and the reverse) are the
acceptance test. [rule-reference.md](rule-reference.md) is generated from the rule
metadata the tool uses.

## Language runtimes (RO-RT)

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-RT-001 | Go binary for linux/386, arm, mips, mipsle: `syscall.Timespec` is `int32`, so file times and time-setting calls break | Medium | Medium | 2038 | v1 |
| RO-RT-002 | Same ports: wall clock is zero-extended from 32 bits, valid until 2106 | Info | Medium | 2106 | v1 |

Confidence is Medium because behaviour is tied to the Go version; the KB records the
versions checked (Go master, December 2026). Upstream issue: golang/go#60248.

## Heuristics (RO-HEU)

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-HEU-001 | Static binary on a 32-bit ABI decided time32 by the heuristic stage: direct calls to legacy glibc time functions (symbol table), 32-bit time system calls without time64 ones (musl < 1.2.0, glibc < 2.31), a uClibc-ng whose `time()` uses the `time` system call or whose `difftime` converts 32-bit values, or Bionic | High | Medium | 2038 | v3 |
| RO-HEU-002 | Static binary decided time64 or none-observed by the heuristic stage (evidence only) | Info | Low | - | v3 |
| RO-HEU-003 | Static glibc binary: own code uses time64 functions, C++ standard library code linked in calls legacy ones | Medium | Medium | 2038 | v3 |
| RO-HEU-004 | x86-64/AArch64: the first use of a 64-bit `time()`/`mktime()` result is 32 bits wide (store, register copy, sign extension) | Medium | Low | 2038 | v3 |

As built in v0.5 (ARCHITECTURE.md 14.1): the heuristic stage (`rollover-heur`, the only
crate that links Capstone) runs on static binaries (syscall-number scan, C library
markers, direct calls in the symbol table, NTP constants, truncation), on the uClibc-ng
library (syscall scan and `difftime`), and on every other user-space object (NTP
constants; truncation on x86-64/AArch64). `rollover scan --no-heuristics` turns it off;
static binaries are then RO-ABI-011 as in v0.1. Where the evidence does not decide, the
object stays `unknown` (`static-undecided`, `uclibc-time64-state`) with RO-ABI-011 and
the evidence listed. Precision, recall and unknown rates on the corpus are in
docs/STATUS.md (`corpus/evaluate-heuristics.py`).

False positives: legacy calls in dead code; truncations of values only used for their
low bits. False negatives: system-call numbers loaded far from the call instruction or
through tables; time kept in 32-bit program fields; static glibc >= 2.31 without a
symbol table (both code paths are linked in, so the stage reports `unknown`).

## Kernel (RO-KRN)

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-KRN-001 | 32-bit kernel older than 5.1: no time64 syscalls, the whole system fails | High | High | 2038 | v1 (`vermagic`), v2 (banner) |
| RO-KRN-002 | 32-bit kernel 5.1-5.5: time64 support incomplete | Medium | Medium | 2038 | v1/v2 |
| RO-KRN-003 | `CONFIG_COMPAT_32BIT_TIME=n` while time32 objects exist: they fail immediately (`ENOSYS`) | High | High | now | v2 |

Remediation: kernel 5.6 or later (prefer a maintained LTS). A 64-bit kernel serves 32-bit
userland's time64 calls from 5.1.

## File systems and data (RO-FS, RO-TZ, RO-UTMP)

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-FS-001 | ext2/3/4 image with 128-byte inodes | Medium | High | 2038 | v2 |
| RO-FS-002 | XFS image without `bigtime` | Medium | High | 2038 | v2 |
| RO-FS-003 | File system limited to 2106/2107 (squashfs, jffs2, FAT, exFAT) | Info | High | 2106 | v2 |
| RO-FS-004 | `mke2fs` from e2fsprogs < 1.46.4 in the image (creates 128-byte inodes on small file systems) | Low | Medium | 2038 | v2 |
| RO-TZ-001 | Zoneinfo files are TZif version 1 only: no rules after 2037 | Medium | High | 2038 | v2 |
| RO-UTMP-001 | glibc < 2.40 on an ABI with 32-bit signed `utmp`/`lastlog` times, and objects using `utmp`/`wtmp` APIs | Low | Medium | 2038 | not built; research item 6 answered in M6 (RESEARCH.md 12), future work |

Remediation: recreate ext4 with 256-byte inodes (or `tune2fs -I 256` offline, after a
backup); `xfs_admin -O bigtime=1` (xfsprogs >= 5.11, unmounted); regenerate zoneinfo with a
current `zic`; glibc >= 2.40 or a wtmp replacement.

As built in v0.3 (ARCHITECTURE.md 13.1): RO-FS-001..003 come from superblocks Rollover
parses at chunk offsets of a firmware image (SquashFS, ext2/3/4, XFS) or from the
extractor's handler name (JFFS2, FAT); one finding per file system. RO-FS-004 reads the
mke2fs version from its strings (Medium). RO-TZ-001 counts TZif files under
`usr/share/zoneinfo` of the analysed root. RO-KRN-003 needs the kernel's embedded
configuration (`CONFIG_IKCONFIG`) to say `# CONFIG_COMPAT_32BIT_TIME is not set`, and at
least one time32 or mixed object in the analysed root.

## NTP and GPS (RO-NTP, RO-GPS)

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-NTP-001 | BusyBox < 1.37.0 with the `ntpd` applet (era 0 assumed) | High | High | 2036 | v2 |
| RO-NTP-002 | NTP offset constant present, no known era handling (heuristic) | Low | Low | 2036 | v3 |
| RO-GPS-001 | GPS time consumer present (gpsd, NTP refclock driver, ts2phc): device depends on a receiver whose week-number pivot is unknown | Info | Medium | receiver-specific | v3 |
| RO-GPS-002 | gpsd 3.20-3.22 (jumped back 1024 weeks in October 2021) | Medium | Medium | now | v2 |

Remediation: BusyBox >= 1.37.0 or backport commit `85acf71d`; gpsd >= 3.23.1; ask the
receiver vendor for the week-number pivot date.

As built in v0.5: RO-NTP-002 is reported on any object (other than BusyBox, which
RO-NTP-001 judges by version) that contains the NTP offset 2,208,988,800 (`0x83AA7E80`)
as a stored word, built by an instruction pair, or stored as a double; objects at the
path of an `[[ntp_client]]` of `data/timeline.toml` whose source handles the era
(chrony, OpenNTPD) are skipped, and those whose source fails in era 1
(systemd-timesyncd) get Medium confidence. The era-1 constant (`0x7C558180`) is
listed as evidence but does not prove era handling, because it is also what unsigned
32-bit code adds to subtract the offset (docs/RESEARCH.md 8). RO-GPS-001 is reported on
an object at a `[[time_consumer]]` path of `data/timeline.toml` (gpsd, ts2phc) or
containing one of its strings (the GPSD JSON reference clock of ntpd/NTPsec). GPS-epoch
constants are not used: 1024 weeks in seconds (`0x24EA0000`) occurs in the data of every
static glibc binary of the corpus.

As built in v0.3: RO-NTP-001 and RO-GPS-002 are reported on the BusyBox or gpsd object.
BusyBox's version comes from its banner and the ntpd applet from its applet table;
gpsd's version from the `3.x` string next to its `-V` format, hence Medium confidence.
Version ranges are `[[component]]` entries of `data/timeline.toml`.

## Dynamic confirmation (RO-DYN)

Reported by `rollover confirm` and merged into a scan with `rollover scan --evidence`
(v0.4; ARCHITECTURE 12.1). Each probe runs the root's own tool under qemu-user in the
execution sandbox, after a control run before the rollover.

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-DYN-001 | epoch probe: `date -u -d @2147483648 +%Y` not 2038 (control `@2147483647` gives 2038) | High | High | 2038 | v0.4 |
| RO-DYN-002 | clock probe: `date -u +%s` with the wall clock shifted past 2038 does not print the virtual time (control at 2147480000 does) | High | High | 2038 | v0.4 |
| RO-DYN-003 | filetime probe: `touch -d @2147483700` then `stat -c %Y` (or `date -r`) does not give 2147483700 (control 2147480000 does) | Medium | High | 2038 | v0.4 |
| RO-DYN-004 | ntp probe: `ntpd -n -q -p 127.0.0.1:PORT` against a server in NTP era 1 sets a time outside era 1 (control in era 0 sets the right time) | High | High | 2036 | v0.4 |
| RO-DYN-005 | bin probe: exit status or output of `PATH --version` differs between 2037-06-01 and 2039-06-01 | Low | Low | 2038 | v0.4 |

A passing probe adds evidence against the matching static finding but does not delete it
(the probe covers one code path). A probe whose control run fails, whose tool is missing
or which hits the wall-clock limit is `inconclusive` and adds nothing but its listing.
The probes test the tools as built: BusyBox 1.36.1 on Ubuntu 24.04 armhf (64-bit
`time_t`) stores a 2038 file time correctly but its `stat -c %Y` prints it wrapped
(RO-DYN-003 fails, the detail names the `date -r` cross-check).

## Baselines and limitations (RO-BASE, RO-META)

| ID | Trigger | Risk | Conf. | Date | Ver |
|---|---|---|---|---|---|
| RO-BASE-001 | Distribution or build system implies a 32-bit `time_t` userland: OpenWrt <= 21.02, Debian <= 12 on 32-bit, Debian i386 (any), Ubuntu armhf <= 23.10, Android 32-bit | Info | Low | 2038 | v1 |
| RO-META-001 | Input or part of it is not Linux ELF userland (RTOS, bare metal, encrypted, unknown) | Info | - | - | v1 |
| RO-META-002 | Per-run blind spots: `dlopen`, `LD_PRELOAD`, custom 32-bit storage, far-future arithmetic, protocol fields | Info | - | - | v1 |
