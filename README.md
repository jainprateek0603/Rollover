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

> **Status: milestone M0 (foundations).** Workspace, CI and corpus tooling exist; analysis
> starts with milestone M1 in [docs/PLAN.md](docs/PLAN.md). Progress:
> [docs/STATUS.md](docs/STATUS.md).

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
the rollover date it concerns, the evidence (for example `clock_gettime@GLIBC_2.4` bound to
`/lib/libc.so.6`), the expected failure and a remediation. For the system: C library
capability, kernel, linking between time32 and time64 objects, and (later) file systems,
time-zone data, NTP and GPS components.

There is deliberately **no "safe" label**: the clean result is "no issue found", always
listed with what could not be checked.

Planned terminal output (illustrative):

```
$ rollover scan ./rootfs
rootfs  libc glibc 2.31 (arm, dual-time)  kernel 4.14.180 (32-bit, from module vermagic)
HIGH  RO-KRN-001  32-bit kernel older than 5.1: no time64 syscalls          system
HIGH  RO-LIB-001  glibc 2.31 has no 64-bit time entry points                lib/libc.so.6
HIGH  RO-ABI-001  reads the wall clock with 32-bit time_t                   usr/sbin/crond
      evidence: time@GLIBC_2.4, clock_gettime@GLIBC_2.4 -> lib/libc.so.6
...
412 ELF objects: 37 at-risk, 12 review, 351 no issue found, 12 not analysable
```

## What it cannot see

- Time stored in the program's own 32-bit fields, file formats or network protocols.
- Code reached only through `dlopen` or `LD_PRELOAD`.
- Static binaries without symbols (unknown until the heuristics milestone).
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
| [data/](data/) | knowledge base: ABI table, generated glibc/musl symbol maps |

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
