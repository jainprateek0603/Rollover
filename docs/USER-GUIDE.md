# Rollover user guide

Rollover finds code in embedded-Linux firmware that will mishandle time when 32-bit
counters roll over (NTP era 0 ends 2036-02-07, signed 32-bit `time_t` overflows
2038-01-19, the 10-bit GPS week number rolls over 2038-11-21, unsigned 32-bit seconds
overflow 2106-02-07). It reads firmware images, root file systems and ELF files; it needs
no source code. The command reference is the manual page (`man ./docs/rollover.1`); this
guide explains how to use the results.

Contents: 1 Install, 2 Quick start, 3 Inputs, 4 Reading a report, 5 Firmware images,
6 Heuristics and `--isolate`, 7 Dynamic confirmation, 8 CI and upgrade checks,
9 Configuration and suppressions, 10 Performance, 11 What Rollover cannot see,
12 Troubleshooting.

## 1. Install

**Release binary** (Linux x86-64 or AArch64, statically linked, no dependencies for
static analysis):

```
tar xzf rollover-<version>-x86_64-unknown-linux-musl.tar.gz
sha256sum -c SHA256SUMS --ignore-missing     # checksums published with the release
sudo install -m 755 rollover-<version>-x86_64-unknown-linux-musl/rollover /usr/local/bin/
sudo install -m 644 rollover-<version>-x86_64-unknown-linux-musl/rollover.1 /usr/local/share/man/man1/
```

`provenance.json` next to the archives records the commit, the compilers and the exact
build command; [RELEASING.md](RELEASING.md) explains how to rebuild the same bytes.

**From source**: Rust 1.85 or later and a C compiler (for Capstone and the clock shim of
`confirm`):

```
cargo build --release --locked      # target/release/rollover
```

**Optional tools** (only for the commands that need them):

| Needed for | Install (Debian/Ubuntu) |
|---|---|
| firmware images (`scan IMAGE`, `unpack`) | `bubblewrap`, `util-linux` (`prlimit`), [unblob](https://unblob.org) 26.11.26 or later with its extractors (`unblob --show-external-dependencies`) |
| `confirm` | `bubblewrap`, `util-linux`, `qemu-user` (dynamically linked; not `qemu-user-static`), x86-64 or AArch64 host with glibc 2.34 or later |
| sandboxed heuristic workers of `scan` (default; required by `--isolate`) | `bubblewrap`, `util-linux` (without them the workers run as plain processes) |

bubblewrap needs unprivileged user namespaces. Ubuntu 24.04 restricts them through
AppArmor; allow them with `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`
(or an AppArmor profile for `bwrap`).

## 2. Quick start

```
rollover scan rootfs/                         # text report on standard output
rollover scan rootfs/ --format json --format html -o out/
rollover scan firmware.bin --isolate          # unpack and analyse with every sandbox required
rollover explain RO-ABI-001                   # what a rule means and how to fix it
```

Exit status: 0 nothing at or above `--fail-on` (default `high`), 1 such findings, 2 usage
or configuration error, 3 the analysis could not run.

## 3. Inputs

| Input | What Rollover does |
|---|---|
| Directory | Treats it as a root file system (`--rootfs SUB` picks a subdirectory) |
| ELF file | Analyses that one object (no library resolution beyond it) |
| Any other file | Firmware image: unblob unpacks it in the sandbox, the largest Linux root found is analysed (`--rootfs` picks another, relative to the extraction directory) |

Symbolic links are never followed outside the root: an absolute link inside the root is
resolved relative to the root, as on the device. Special files are skipped. Hard links are
analysed once. Files larger than `--max-file-size` (default 256 MiB) are listed as skipped.

## 4. Reading a report

Example (v1.0.0 on a small root file system built from the test corpus, armhf glibc 2.39
toolchain; the exact objects are listed in `corpus/README.md`):

```
EXAMPLE-OUTPUT-PLACEHOLDER
```

**Object status.**

| Status | Meaning |
|---|---|
| at risk | at least one finding of risk high or medium |
| review | only low-risk findings, or a heuristic that needs a human look |
| no issue found | nothing found; never "safe" - see the blind spots (RO-META-002) |
| not analysable | Rollover cannot tell (for example a static binary whose C library is not recognised) |

**Time ABI** of an object: `time32` (calls the 32-bit `time_t` entry points of its C
library), `time64`, `mixed` (both; RO-ABI-007), `none-observed` (no time functions
imported) or `unknown`. For a dynamic object this comes from its imports and their
symbol versions; for a static one from the heuristics (section 6).

**Risk** says how bad the failure is if it happens (high: wrong wall clock, missed
deadlines; low: relative timeouts); **confidence** says how sure Rollover is that it
happens (high: direct evidence such as an import with a 32-bit symbol version; low:
heuristics or inference). Each finding also names its rollover (`unix2038`, `ntp2036`,
`gps2038`, `unix2106` or `already-now` for code that computes far-future dates today),
its evidence and a remediation. `rollover explain RULE` prints the rule with sources;
[rule-reference.md](rule-reference.md) lists all rules.

**System findings** concern the image or root as a whole: the C library has no time64
entry points (RO-LIB-001), the kernel is too old for 64-bit time on a 32-bit system
(RO-KRN-001/002), file systems store 32-bit times (RO-FS), zoneinfo files end in 2037
(RO-TZ-001), known-bad component versions (RO-NTP-001, RO-GPS-002).

**Typical fixes**, in order of preference: rebuild with a C library that has 64-bit
`time_t` and, for glibc on 32-bit targets, `-D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64`
(glibc 2.34 or later); upgrade the named component; for a library edge (RO-LIB-002),
rebuild both sides with the same `time_t`. Ask the vendor for an updated image when you
cannot rebuild.

The JSON report (`--format json`, schema printed by `rollover schema`) is the canonical
output; the HTML report is a single file without JavaScript that can be attached to a
ticket; SARIF 2.1.0 feeds code-scanning dashboards.

## 5. Firmware images

`rollover scan IMAGE` and `rollover unpack IMAGE -o DIR` run unblob inside a bubblewrap
sandbox: no network, a minimal read-only view of the host, uid 65534 without
capabilities, one writable work directory and limits on time (600 s), output (4 GiB),
entries (200,000) and file size (1 GiB), all configurable in `[unpack]`. Rollover
refuses to unpack when the sandbox cannot be created. The extraction goes to a private
temporary directory that is removed afterwards; `--work-dir DIR` keeps it.

Besides the root file system, the report lists what unblob found (chunks, problems, all
candidate roots), the kernel version from its banner, whether the kernel configuration
(when embedded) keeps the legacy 32-bit time calls, ext2/3/4 and XFS superblocks, and
zoneinfo files.

Encrypted or vendor-specific formats that unblob cannot unpack show up as unknown chunks
and extraction problems; Rollover never decrypts or bypasses protection.

## 6. Heuristics and `--isolate`

Dynamic objects are judged from their imports. Static binaries have none, so a heuristic
stage reads their code: C library markers, system-call numbers loaded before system-call
instructions (ARM, AArch64, MIPS, i386, x86-64, PowerPC, RISC-V), direct calls to legacy
or time64 functions when a symbol table is present, the code of uClibc-ng's `difftime`
(the `UCLIBC_USE_TIME64` state of the C library), 32-bit truncations of `time()` results
in 64-bit code, NTP-offset constants and GPS time consumers, and DWARF debug information
for library edges. Every heuristic result has low or medium confidence and says so.

Measured on the 1,050 static binaries of the test corpus: "likely time32" (RO-HEU-001)
was right 50 times out of 50, and about half of the static binaries stay `unknown` - by
design, the stage decides only where the evidence is clear. `rollover confirm` (section
7) answers many of the rest.

The stage uses the Capstone disassembler, which is C code, and the bundled Capstone
5.0.6 has a known memory-safety advisory (CVE-2025-68114; SECURITY-REVIEW.md SR-04).
So by default the stage runs in **worker processes**, each in the bubblewrap sandbox (no
network, read-only minimal host view, uid 65534, system-call deny-list, resource limits)
when bubblewrap works, else as plain child processes with their own limits (Rollover
then prints a warning). A worker that crashes or takes longer than `--isolate-timeout`
(300 s) for one file is replaced; that file gets a note and no heuristic facts. The
report is identical to a run with the stage in-process.

| Option | Heuristic stage |
|---|---|
| (none) | sandboxed workers, or plain workers with a warning |
| `--isolate` | sandboxed workers; exit status 3 if the sandbox cannot be created (use it for untrusted firmware and in CI) |
| `--no-isolate` | inside the Rollover process (trusted input only) |
| `--no-heuristics` | off |

## 7. Dynamic confirmation

`rollover confirm ROOTFS --probe P...` runs the root's own tools under QEMU user mode with
a virtual wall clock and reports pass, fail or inconclusive per probe:

| Probe | Question |
|---|---|
| `epoch` | can `date` format 2^31 seconds (2038-01-19T03:14:08Z)? |
| `clock` | does `date` read the clock correctly at `--at` (default 2038-01-19T03:14:30Z)? |
| `filetime` | can `touch`/`stat` store and read back a file time after 2038? |
| `ntp` | does `ntpd -n -q` synchronise against a server in NTP era 1 (2036)? |
| `bin:PATH` | does `PATH --version` print the same at 2037 and 2039? |

It executes code from the firmware, so it only runs in the execution sandbox (bubblewrap
plus a seccomp deny-list that forbids, among others, every call that sets the host clock;
a throwaway copy of the root; loopback-only network; a 20 s wall-clock limit per run) and
refuses to run without it. Merge the result into a scan:

```
rollover confirm rootfs/ --probe epoch --probe clock --probe filetime --format json -o ev.json
rollover scan rootfs/ --evidence ev.json
```

A failed probe adds an RO-DYN finding; a passed probe adds evidence to the matching
findings but never removes them (the input could fake a pass). Coverage of QEMU's time
paths is measured in [SPIKE-QEMU-TIME.md](SPIKE-QEMU-TIME.md).

## 8. CI and upgrade checks

```
rollover scan rootfs/ --format sarif --format json -o out/ --fail-on medium --reproducible
```

fails the job on any unsuppressed finding of medium risk or higher and writes SARIF for
the code-scanning view. With `--reproducible` two runs on the same input give
byte-identical reports, so reports can be committed and compared.

Compare a firmware and its upgrade:

```
rollover scan v1.img --format json --reproducible > v1.json
rollover scan v2.img --format json --reproducible > v2.json
rollover diff v1.json v2.json
```

The diff lists changes of C library, kernel and components, objects per time ABI,
findings added and removed, and objects whose time ABI changed.

## 9. Configuration and suppressions

`--config FILE` reads a TOML file (see [rollover.toml.example](../rollover.toml.example)):
`[limits]`, `[report]`, `[unpack]` and `[[suppress]]`. Command-line options win.
Rollover never reads a configuration from the scanned tree (the input must not be able
to hide its own findings).

```toml
[[suppress]]
rule = "RO-ABI-005"
path = "usr/lib/legacy/**"
reason = "Relative timeouts only; reviewed with the vendor."
```

Suppressed findings stay in every report, marked with the reason, and no longer count
towards object status, summary or exit status; the report lists each suppression with
its match count.

## 10. Performance

Measured on 4 cores (docs/STATUS.md has the current numbers): a synthetic tree of
10,000 files with 2,000 ELF objects takes about 3 s with heuristics; starting the
sandboxed workers adds about 0.13 s, copying each file to a worker little more
(STATUS.md has the measurements). Memory grows with the number of ELF objects and with
`--jobs` x the largest file read. Lower `--jobs` on small machines; raise
`--max-file-size` only when large binaries are expected.

## 11. What Rollover cannot see

- Time stored in the program's own 32-bit fields, file formats or network protocols.
- Code reached only through `dlopen` or `LD_PRELOAD`; library search that depends on the
  environment (`LD_LIBRARY_PATH`, `$PLATFORM`, relative search paths).
- Whether an imported function is actually called, and whether an interface between a
  time32 and a time64 object passes time types (unless the library has DWARF).
- Many static binaries (about half of the corpus's static binaries stay `unknown`, for
  example every stripped static glibc >= 2.31 binary, which contains both time code
  paths).
- The `UCLIBC_USE_TIME64` state of uClibc-ng builds whose `difftime` and system calls do
  not show it (the `epoch` probe answers it for the root's `date`).
- NTP clients other than the ones whose era handling was read from source (chrony,
  OpenNTPD, systemd-timesyncd, BusyBox `ntpd`, lwIP SNTP, ntpdate/sntp); ntpclient was
  not examined.
- RTOS and bare-metal firmware, GPS receiver firmware on separate chips.
- Encrypted or vendor-specific images unblob cannot unpack, and file-system images
  stored as files inside a root.

## 12. Troubleshooting

| Message | Cause and fix |
|---|---|
| `bubblewrap test run failed` | user namespaces disabled: see section 1 (`sysctl`) |
| `unblob not found` | install unblob or set `[unpack] unblob = "/path/to/unblob"` |
| `heuristic workers run without the sandbox (...)` | bubblewrap unusable; workers ran as plain processes. Fix bubblewrap (section 1); `--isolate` makes this an error |
| `isolated heuristic worker failed (timed out ...)` in a report | one file took longer than `--isolate-timeout`; raise it if the file is large |
| `confirm` exits 3 with "clock shim" | Rollover was built without a C compiler, or the host is not x86-64/AArch64 |
| `confirm` probe `inconclusive` | the control run failed: the tool is missing, or QEMU cannot run it |
| exit status 3 on a directory | unreadable input; the message names the path |
