# Rollover

**Find 2036/2038 time bombs in firmware you cannot rebuild.**

Rollover examines embedded-Linux firmware - root file systems and ELF binaries, later
whole images - for code that will mishandle time when 32-bit counters roll over, without
needing source code:

| Rollover | When (UTC) |
|---|---|
| NTP era 0 ends | 2036-02-07 06:28:16 |
| Signed 32-bit `time_t` overflows | 2038-01-19 03:14:07 |
| GPS week number (10-bit) rolls over | 2038-11-21 00:00:00 GPS time |
| Unsigned 32-bit seconds overflow | 2106-02-07 06:28:15 |

> **Status: v0.1 (milestone M1, static core).** Scans a root file system directory or a
> single ELF file: C library and ABI detection, per-object time ABI, JSON and text output.
> Next: linking graph, HTML report and suppressions (v0.2), see [docs/PLAN.md](docs/PLAN.md).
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
(from module `vermagic`). Linking between time32 and time64 objects (v0.2), file systems,
time-zone data, NTP and GPS components (v0.3 and later) follow.

There is deliberately **no "safe" label**: the clean result is "no issue found", always
listed with what could not be checked.

Example (a small armhf root file system built from the test corpus):

```
$ rollover scan demo
Rollover 0.1.0 report for demo
Knowledge base 2026.12.1 (8ba02fa9cc5b)

System
  C library: glibc 2.39 at lib/libc.so.6 (time64: yes; used by 5 objects)
  Distribution: debian 12

Objects: 6 ELF objects (6 files): 2 at risk, 1 to review, 2 no issue found, 1 not analysable
Time ABI: time32 2, time64 1, none-observed 2, unknown 1

System findings
  RO-BASE-001 Distribution baseline implies 32-bit time_t (info/low)

At risk
  usr/bin/logger  [time32, arm]
      RO-ABI-003 32-bit time_t object converts calendar time (medium/high): localtime, mktime
  usr/bin/ntpclient  [time32, arm]
      RO-ABI-001 32-bit time_t object reads or sets the wall clock (high/high): clock_gettime, gettimeofday, time

Review
  usr/bin/plugin  [none-observed, arm]
      RO-ABI-010 Time function looked up by name at run time (medium/low): dlsym, "clock_gettime"

Not analysable: 1 (static-no-imports 1)
Blind spots (RO-META-002): dlopen()/LD_PRELOAD, custom 32-bit time storage, far-future arithmetic, protocol fields.
Highest risk: high
```

## Usage

Build with Rust 1.85 or later: `cargo build --release` gives `target/release/rollover`.

```
rollover scan <PATH> [--format text|json]... [-o DIR] [--fail-on high|medium|low|never]
                     [--jobs N] [--max-file-size SIZE] [--kb DIR] [--reproducible]
rollover explain <RULE-ID>
rollover kb (list | show <KEY> | verify) [--kb DIR]
```

`PATH` is a root file system directory or one ELF file. Without `-o` the report goes to
standard output (text by default); with `-o DIR` each `--format` is written to
`DIR/report.txt` or `DIR/report.json`. The JSON report (`rollover.report/1`) is the
canonical output. Exit status: 0 no finding at or above `--fail-on` (default `high`),
1 such findings exist, 2 usage or configuration error, 3 the analysis could not run.
Static analysis never executes anything from the input.

## What it cannot see

- Time stored in the program's own 32-bit fields, file formats or network protocols.
- Code reached only through `dlopen` or `LD_PRELOAD`.
- Static binaries without a recognised runtime (reported as not analysable until the
  heuristics milestone; Go binaries are recognised from their build information).
- Whether a uClibc-ng 1.0.46 or later library was built with `UCLIBC_USE_TIME64`
  (reported as unknown until v0.4/v0.5).
- RTOS and bare-metal firmware, and GPS receiver firmware on separate chips.
- Whether an imported function is actually called.

## Roadmap

| Version | Adds |
|---|---|
| v0.1 | root file system / ELF scan, C library and ABI detection, per-object time ABI, JSON and text output |
| v0.2 | linking graph and mixed-ABI findings, HTML report, suppressions |
| v0.3 | firmware images (sandboxed unblob), kernel, file systems, time-zone data, known-bad components |
| v0.4 | sandboxed confirmation under QEMU with a shifted clock, NTP era probe |
| v0.5 | static-binary heuristics, NTP and GPS analysis |
| v1.0 | hardening and release |

## Documentation

| Document | Content |
|---|---|
| [docs/RESEARCH.md](docs/RESEARCH.md) | verified facts and sources |
| [docs/IDEA-REVIEW.md](docs/IDEA-REVIEW.md) | flaws found in the original idea and how the design answers them |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | requirements, components, data model, classification logic, decisions |
| [docs/RULES.md](docs/RULES.md) | rule catalogue |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | hostile-input and sandbox design |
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
