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

> **Status: v0.5 (milestone M5, heuristics).** Scans a firmware image (unpacked
> with unblob in a bubblewrap sandbox), a root file system directory or a single ELF
> file: C library and ABI detection, per-object time ABI, the dynamic linking graph with
> mixed-ABI findings, kernel, file systems, time-zone data and known-bad component
> versions; JSON, HTML, text and SARIF output, suppressions, and a diff of two reports.
> `rollover confirm` runs the image's own tools under QEMU user mode in a sandbox with a
> shifted wall clock (epoch, clock, file-time, NTP-era and binary probes) and feeds the
> results back into a scan. A heuristic stage (Capstone, only in `rollover-heur`) reads
> static binaries (syscall-number scan, C library markers, symbol-level calls), decides
> uClibc-ng's `UCLIBC_USE_TIME64` state, flags 32-bit truncations of `time()` in 64-bit
> code, NTP clients without era handling and GPS time consumers, and uses DWARF to judge
> mixed-ABI library edges (`--no-heuristics` turns it off). Next: hardening and release
> (v1.0), see [docs/PLAN.md](docs/PLAN.md).
> Progress: [docs/STATUS.md](docs/STATUS.md).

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

Example (output of v0.2 on a small armhf root file system built from the test corpus; `sensord` is a
time64 program that uses a time32 library through `DT_RUNPATH $ORIGIN`):

```
$ rollover scan demo
Rollover 0.2.0 report for demo
Knowledge base 2026.12.1 (8ba02fa9cc5b)

System
  C library: glibc 2.39 at lib/libc.so.6 (time64: yes; bound by 7 objects)
  Distribution: debian 12

Objects: 8 ELF objects (8 files): 3 at risk, 1 to review, 3 no issue found, 1 not analysable
Time ABI: time32 3, time64 2, none-observed 2, unknown 1

System findings
  RO-BASE-001 Distribution baseline implies 32-bit time_t (info/low)

At risk
  opt/sensor/libmix.so  [time32, arm]
      RO-ABI-001 32-bit time_t object reads or sets the wall clock (high/high): clock_gettime
  usr/bin/logger  [time32, arm]
      RO-ABI-003 32-bit time_t object converts calendar time (medium/high): localtime, mktime
  usr/bin/ntpclient  [time32, arm]
      RO-ABI-001 32-bit time_t object reads or sets the wall clock (high/high): clock_gettime, gettimeofday, time

Review
  opt/sensor/sensord  [time64, arm]
      RO-LIB-002 Mixed-ABI library edge (medium/low): -> opt/sensor/libmix.so
      RO-LIB-003 Inherited exposure from a library (low/low): -> opt/sensor/libmix.so

Not analysable: 1 (static-no-imports 1)
Blind spots (RO-META-002): dlopen()/LD_PRELOAD, custom 32-bit time storage, far-future arithmetic, protocol fields.
Highest risk: high
```

## Usage

Build with Rust 1.85 or later: `cargo build --release` gives `target/release/rollover`.

```
rollover scan <PATH> [--format text|json|html|sarif]... [-o DIR] [--fail-on high|medium|low|never]
                     [--rootfs DIR] [--work-dir DIR] [--jobs N] [--max-file-size SIZE]
                     [--kb DIR] [--config FILE] [--reproducible] [--evidence CONFIRM.json]...
rollover unpack <IMAGE> -o <DIR> [--format text|json] [--config FILE]
rollover diff <OLD.json> <NEW.json> [--format text|json]
rollover confirm <ROOTFS> --probe <epoch|clock|filetime|ntp|bin:PATH>... [--at TIME]
                 [--qemu-dir DIR] [--timeout SECONDS] [--format text|json] [-o FILE] [--config FILE]
rollover explain <RULE-ID>
rollover rules [--format text|markdown|json]
rollover schema
rollover kb (list | show <KEY> | verify) [--kb DIR]
```

`PATH` is a root file system directory, one ELF file, or a firmware image (any other
file). Without `-o` the report goes to standard output (text by default); with `-o DIR`
each `--format` is written to `DIR/report.txt`, `DIR/report.json`, `DIR/report.html` or
`DIR/report.sarif` (SARIF 2.1.0 for code-scanning dashboards). The JSON report
(`rollover.report/1`, schema in [schema/report.schema.json](schema/report.schema.json),
also printed by `rollover schema`) is the canonical output; the HTML report is one
self-contained file without JavaScript. With `--reproducible` two runs on the same input
give byte-identical reports. Exit status: 0 no unsuppressed finding at or above
`--fail-on` (default `high`), 1 such findings exist, 2 usage or configuration error,
3 the analysis could not run. Static analysis never executes anything from the input.

Firmware images need [bubblewrap](https://github.com/containers/bubblewrap) (user
namespaces enabled), `prlimit` (util-linux) and [unblob](https://unblob.org) with its
extractors (`unblob --show-external-dependencies`). unblob runs without network, with a
minimal read-only view of the host, as uid 65534, inside a writable work directory with
size, entry-count and time limits; Rollover refuses to unpack when the sandbox cannot be
created. The largest root file system found is analysed; `--rootfs DIR` picks another
(relative to the extraction directory, or to `PATH` for a directory input). The
extraction goes to a private temporary directory that is removed afterwards, or to
`--work-dir DIR`, which is kept. `rollover unpack` only unpacks and lists what it found.
`rollover diff` compares two JSON reports, for example a firmware and its upgrade: C
library, kernel and components, objects by time ABI, findings added and removed, and
the objects whose time ABI changed.

`rollover confirm ROOTFS --probe ...` executes programs of the root file system, so it
only runs inside the execution sandbox: bubblewrap as above plus a seccomp deny-list
(tracing, mounting, namespaces, module and kexec loading, BPF, `io_uring`, setting the
host clock with `settimeofday`, `clock_settime`, `adjtimex` or `clock_adjtime`, ...), uid 65534 also outside the sandbox when Rollover runs as root, a
throwaway copy of the root, no network except loopback, per-process limits and a
wall-clock limit per run (20 s). It refuses to run when that sandbox cannot be created.
Each probe runs the root's own tools (`date`, `touch`, `stat`, `ntpd`, found in `/bin`,
`/sbin`, `/usr/bin`, `/usr/sbin`, BusyBox applets included) under the host's
dynamically linked `qemu-<arch>` (package `qemu-user`; `qemu-user-static` cannot load
the clock shim), with a preloaded shim that gives the guest a virtual wall clock:
`epoch` formats 2^31 seconds, `clock` reads the clock at `--at` (default
2038-01-19T03:14:30Z), `filetime` stores and reads back a file time after 2038, `ntp`
lets `ntpd -n -q -p 127.0.0.1:PORT` synchronise against a fake server in NTP era 1
(2036), `bin:PATH` compares `PATH --version` at 2037 and 2039. Every probe first makes
a control run before the rollover; a probe whose control run fails is `inconclusive`.
Exit status 1 when a probe fails, 3 when the sandbox or the clock shim is unavailable.
`rollover scan --evidence FILE` merges a `--format json` result into a scan: failed
probes become RO-DYN findings, passed probes add evidence to the matching findings
without removing them. Building Rollover needs a C compiler for the shim. Details and
measured coverage: [docs/SPIKE-QEMU-TIME.md](docs/SPIKE-QEMU-TIME.md).

`--config FILE` reads limits, report options, `[unpack]` limits and tools, and
suppressions from a TOML file (see
[rollover.toml.example](rollover.toml.example)); command-line options win over it.
A suppression names a rule, optionally a path glob, and a mandatory reason; suppressed
findings stay in the reports, marked with the reason, and no longer count towards object
status, summary or exit status. The configuration is never read from the scanned tree.

`rollover rules` lists every rule; [docs/rule-reference.md](docs/rule-reference.md) is its
Markdown output.

## What it cannot see

- Time stored in the program's own 32-bit fields, file formats or network protocols.
- Code reached only through `dlopen` or `LD_PRELOAD`, and environment-dependent library
  search (`LD_LIBRARY_PATH`, `$PLATFORM`, relative search paths).
- Whether an interface between a time32 and a time64 object passes time types at all,
  unless the library has DWARF debug information (RO-LIB-002 has low confidence
  otherwise).
- Many static binaries: the heuristics decide only where the evidence is clear (on the
  corpus about half of the static probes stay unknown, for example every stripped
  static glibc >= 2.31 binary, which contains both time code paths; see
  [docs/STATUS.md](docs/STATUS.md) for the measured rates).
- The `UCLIBC_USE_TIME64` state of uClibc-ng builds whose `difftime` and system calls
  do not show it (reported as unknown; the `epoch` probe of `confirm` answers it for
  the root's `date`).
- RTOS and bare-metal firmware, and GPS receiver firmware on separate chips.
- Encrypted or vendor-specific images unblob cannot unpack (reported as unknown chunks
  and extraction problems), and file-system images stored as files inside a root.
- Whether an imported function is actually called.

## Roadmap

| Version | Adds |
|---|---|
| v0.1 | root file system / ELF scan, C library and ABI detection, per-object time ABI, JSON and text output |
| v0.2 | linking graph and mixed-ABI findings, HTML report, suppressions |
| v0.3 | firmware images (sandboxed unblob), kernel, file systems, time-zone data, known-bad components |
| v0.4 | sandboxed confirmation under QEMU with a shifted clock, NTP era probe (done) |
| v0.5 | static-binary heuristics, uClibc-ng state, truncation, NTP and GPS analysis, DWARF assist (done) |
| v1.0 | hardening and release |

## Documentation

| Document | Content |
|---|---|
| [docs/RESEARCH.md](docs/RESEARCH.md) | verified facts and sources |
| [docs/IDEA-REVIEW.md](docs/IDEA-REVIEW.md) | flaws found in the original idea and how the design answers them |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | requirements, components, data model, classification logic, decisions |
| [docs/RULES.md](docs/RULES.md) | rule catalogue |
| [docs/rule-reference.md](docs/rule-reference.md) | rule reference generated from the rule metadata |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | hostile-input and sandbox design |
| [docs/SPIKE-QEMU-TIME.md](docs/SPIKE-QEMU-TIME.md) | which guest time paths of qemu-user the clock shim covers (measured) |
| [docs/PLAN.md](docs/PLAN.md) | milestones, acceptance criteria, validation corpus, risks |
| [data/](data/) | knowledge base: ABI table, generated glibc/musl symbol maps, version timeline |
| [corpus/README.md](corpus/README.md) | Tier 1 test corpus: toolchains, probes, expected labels, evaluation |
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
