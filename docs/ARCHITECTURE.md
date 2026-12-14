# Rollover architecture

Status: release 1.0.0 (milestone M6, 2026-12-14) implements sections 5-14 for root file system directories,
single ELF files and firmware images (section 13: sandboxed unblob, root discovery,
kernel, file systems, time-zone data, component versions), with SARIF output,
`rollover diff`, dynamic confirmation (section 12: `rollover confirm` under qemu-user
with the clock shim) and the heuristic stage (section 14: static binaries, syscall-number
scan, uClibc-ng library state, truncation, NTP/GPS, DWARF assist), which runs in
sandboxed worker processes (section 14.2).
Sections 8.9, 8.10, 12.1, 13.1, 14.1 and 14.2 list how v0.1-v1.0 settle details this design
leaves open.
Facts referenced here are verified in
[RESEARCH.md](RESEARCH.md); the reasons behind major choices are in
[IDEA-REVIEW.md](IDEA-REVIEW.md) and section 15.

## 1. Purpose and scope

Rollover answers one question about a firmware image or root file system it cannot rebuild:
**which components will mishandle time at the 2036 / 2038 / 2106 rollovers, how sure are
we, and what is the evidence?**

| In scope | Out of scope |
|---|---|
| v1: ELF userland of embedded Linux and 32-bit Android root file systems; single ELF files | Source-code analysis (other tools do this) |
| v2: whole firmware images (unpacking), kernel, file-system and time-zone context, sandboxed dynamic confirmation | RTOS and bare-metal blobs (reported as not analysable; separate research track) |
| v3: static-binary heuristics, NTP era and GPS consumer analysis | Patching binaries, decrypting protected firmware, scanning live devices |

## 2. Requirements

Functional

| ID | Requirement | Version |
|---|---|---|
| FR-1 | Accept a directory (root file system) or a single ELF file. | v1 |
| FR-2 | Identify ABI, C library (family, version, time64 capability) and language runtime of every ELF object. | v1 |
| FR-3 | Determine each object's time ABI (time32, time64, mixed, none observed, unknown) with evidence. | v1 |
| FR-4 | Resolve shared-library dependencies inside the root file system and bind imported symbols to providers. | v1 |
| FR-5 | Emit findings with rule ID, risk, confidence, rollover date, evidence, failure mode, remediation. | v1 |
| FR-6 | Produce JSON (canonical), HTML and terminal output; CI-friendly exit codes. | v1 |
| FR-7 | State what could not be analysed and why, per object and per run. | v1 |
| FR-8 | Unpack firmware images and discover root file systems, kernels and file-system images. | v2 |
| FR-9 | Check kernel version/config, file-system timestamp limits, TZif data, `utmp` width. | v2 |
| FR-10 | Confirm findings by sandboxed execution with a shifted wall clock and an NTP era-1 probe. | v2 |
| FR-11 | Compare two reports (firmware versions). | v2 |
| FR-12 | Classify static and stripped binaries heuristically; detect NTP/GPS time consumers. | v3 |

Non-functional

| ID | Requirement |
|---|---|
| NFR-1 | Safe on hostile input: no host file access outside the input, no execution during static analysis, bounded memory and time per file. |
| NFR-2 | Deterministic: same input + same tool and knowledge-base versions -> byte-identical JSON (with `--reproducible`). |
| NFR-3 | Fast: a 10,000-file root file system with 2,000 ELF objects in under 10 s on 4 cores. |
| NFR-4 | Offline: no network access, no telemetry. |
| NFR-5 | Explainable: every finding traceable to evidence and a documented rule (`rollover explain <ID>`). |
| NFR-6 | Accurate where it claims to be: measured on a labelled corpus in CI (see PLAN.md). |
| NFR-7 | Portable static analysis on Linux and macOS; dynamic analysis on Linux only. |

## 3. Principles

1. **Evidence, not verdicts.** No "safe" label. Facts and findings carry evidence and confidence.
2. **Extract, model, judge - separately.** Extractors never judge; rules never parse bytes.
3. **Knowledge is data.** C-library symbol maps, ABI tables, version timelines and
   component facts live in versioned files with sources, generated from upstream where
   possible ([`tools/kbgen.py`](../tools/kbgen.py)).
4. **Hostile input by default** (see [THREAT-MODEL.md](THREAT-MODEL.md)).
5. **Static never executes.** Execution is a separate, opt-in, sandboxed command.
6. **JSON first.** Every human view is rendered from the canonical report.
7. **Say what we cannot see.**

## 4. System overview

```
 firmware image | rootfs dir | ELF file
            |
     +------v-------+   (v2) sandboxed unblob, report.json
     | Acquisition  |---> rootfs candidates, kernel images, fs images
     +------+-------+
            |
     +------v-------+   SafeRoot walk, file typing, hashing, hard-link dedupe
     |  Inventory   |
     +------+-------+
            |
     +------v-------+   parallel; ELF facts, os-release, module vermagic,
     |    Facts     |   (v2) TZif, superblocks, kernel banner/config
     +------+-------+
            |                       +----------------+
     +------v-------+               | Knowledge base |  data/*.toml
     | System model |<--------------+ (embedded,     |
     | libc, distro,|               |  overridable)  |
     | kernel, link |               +-------+--------+
     +------+-------+                       |
            |                               |
     +------v-------+<----------------------+
     | Rule engine  |
     +------+-------+
            |<------------ (v2) dynamic evidence from `rollover confirm`
     +------v-------+
     |   Report     |  JSON (canonical) -> HTML, text, SARIF, diff
     +--------------+
```

## 5. Pipeline stages

| Stage | Input | Output | Failure handling |
|---|---|---|---|
| Acquisition | user path | one or more analysis roots | v1: directory or ELF only; v2: anything else goes to the unpacker |
| Inventory | root | file list: path bytes, type, size, mode, link target, (dev, inode), SHA-256 for ELF | special files recorded, never opened; limits on entries and depth |
| Facts | inventory | per-file facts | per-file errors recorded, run continues |
| System model | facts + KB | libc instance(s), distro/build system, kernel facts, search paths, dependency graph, symbol bindings | ambiguity recorded as low confidence |
| Rules | model + KB + config | findings | a failing rule is reported as an internal error, others still run |
| Merge | findings + dynamic evidence | updated confidence | dynamic evidence never removes a static finding silently |
| Report | everything | JSON, HTML, text, exit code | report written even when parts failed |

## 6. Code layout (Rust workspace)

```
rollover/
  crates/
    rollover-model    data types, report schema (serde + schemars); no I/O
    rollover-fs       SafeRoot path resolution, walker, file typing, hashing
    rollover-elf      ELF facts: header/ABI, PT_INTERP, dynamic section, imports/exports,
                      symbol versions (sections or DT_VERSYM/DT_VERNEED), notes, .comment,
                      Go build info, Rust markers, strings of interest
    rollover-kb       knowledge-base loading and validation (TOML)
    rollover-analysis system model (libc, distro, kernel, linker, graph) + rule engine + rules
    rollover-report   JSON, HTML (askama), text, SARIF, diff (v0.3)
    rollover-cli      package `rollover`: the `rollover` binary (clap)
    rollover-image    kernel banner/config, file-system superblocks, TZif, component
                      versions (v0.3)
    rollover-unpack   unblob adapter, chunk report, root-file-system discovery (v0.3)
    rollover-sandbox  bubblewrap command builder, limits, watchdog (v0.3); seccomp
                      deny-list, uid change for execution jobs (v0.4)
    rollover-emu      qemu-user runner, time shim control, probes, strace parser, fake NTP
                      (v0.4)
    rollover-heur     disassembly heuristics (capstone; C dependency isolated here) (v0.5)
  shim/               (v0.4) small C LD_PRELOAD library for host-side qemu (own code)
  data/               knowledge base (TOML)
  tools/              kbgen.py and other maintainer tools
  corpus/             recipes for the ground-truth corpus (no third-party binaries committed)
  fuzz/               cargo-fuzz targets
  schema/             report JSON schema (generated)
```

Dependency rules: `model` and `sandbox` depend on nothing internal; `fs`, `elf`, `kb`,
`image` depend only on `model`; `analysis` depends on those; `unpack` depends on `model`,
`image` and `sandbox`; `emu` depends on `model` and `sandbox`; `heur` depends on `model`
only (the analysis reaches it through the `Heuristics` trait, so `analysis` never links
Capstone); `report` depends on `model`; only `cli` wires everything
(`tools/check-deps.py` checks this in CI). All crates use `#![forbid(unsafe_code)]`; system calls go through `rustix`.
Start with fewer crates if convenient, but keep these module boundaries.

## 7. Core data model (sketch)

```rust
pub struct ElfFacts {
    pub class: ElfClass,               // 32 | 64
    pub endian: Endian,
    pub machine: u16,                  // e_machine
    pub flags: u32,                    // e_flags (MIPS ABI2, ARM EABI version / float ABI)
    pub abi: Option<AbiId>,            // matched in data/abi.toml
    pub kind: ElfKind,                 // Exec | Pie | SharedLib | KernelModule | Other
    pub interp: Option<Bytes>,         // PT_INTERP
    pub needed: Vec<Bytes>, pub soname: Option<Bytes>,
    pub rpath: Vec<Bytes>, pub runpath: Vec<Bytes>,
    pub imports: Vec<Import>,          // undefined dynamic symbols
    pub exports: Vec<Export>,          // defined dynamic symbols (+ version, default/hidden)
    pub verdefs: Vec<Bytes>,           // e.g. GLIBC_2.34 in libc.so.6
    pub linkage: Linkage,              // Dynamic | Static | StaticPie
    pub sections: SectionState,        // Present | Stripped(no .symtab) | Missing(sstrip)
    pub runtime: Option<Runtime>,      // Go { version, goarch } | Rust | ...
    pub strings: Vec<StringHit>,       // time-symbol names (dlsym), libc banners, ...
    pub modinfo_vermagic: Option<String>,
    pub warnings: Vec<ParseWarning>,
}
pub struct Import { pub name: Bytes, pub version: Option<Bytes>, pub weak: bool }

pub enum TimeAbi { Time32, Time64, Mixed, NoneObserved, Unknown(UnknownReason) }

pub struct Finding {
    pub rule: RuleId,                  // "RO-ABI-001"
    pub subject: Subject,              // Object(ObjId) | Rootfs(RootId) | Image
    pub risk: Risk,                    // High | Medium | Low | Info
    pub confidence: Confidence,        // High | Medium | Low
    pub rollover: Rollover,            // Ntp2036 | Unix2038 | Wnro2038 | Unix2106 | AlreadyNow
    pub evidence: Vec<Evidence>,
    pub failure_mode: Option<String>,
    pub remediation: Option<String>,
    pub suppressed: Option<String>,    // reason from config; kept in JSON
}
pub enum Evidence {
    Import { symbol: Bytes, version: Option<Bytes>, provider: Option<ObjId>, category: Category },
    Abi { abi: AbiId, libc: LibcFamily, libc_version: Option<Version> },
    Dependency { from: ObjId, to: ObjId, symbols: Vec<Bytes> },
    StringRef { text: String, offset: u64 },
    Runtime { runtime: Runtime },
    Kb { key: String, source: String },
    Kernel { version: Version, source: KernelSource },
    FileSystem { kind: String, detail: String },
    Dynamic { probe: String, expected: String, observed: String, log: String },
}
```

Paths are stored as bytes (firmware names need not be UTF-8) and rendered lossily with an
extra base64 field when not valid UTF-8.

## 8. Classification logic

### 8.1 ABI
Match `(class, e_machine, e_flags & mask)` against `data/abi.toml`. `time = "always64"`
ends the ABI question for every C library. Otherwise the per-libc mode applies:
`dual` (glibc), `redirect` (musl), `switch` (uClibc-ng), `always32` (Bionic), `single64`.

### 8.2 C library of the root file system
1. Vote over executables' `PT_INTERP` (`ld-linux*`/`ld.so.1` glibc, `ld-musl-*` musl,
   `ld-uClibc*` uClibc, `/system/bin/linker` Bionic) and entry imports (`__libc_start_main`,
   `__uClibc_main`, `__libc_init`).
2. Find the library file through the loader's search rules; confirm by exports.
3. Version and time64 capability:
   - glibc: highest `GLIBC_2.x` definition; time64 entry points exist iff >= 2.34.
   - musl: exports `__clock_gettime64` etc. iff >= 1.2.0 on redirecting ABIs.
   - uClibc-ng: version from the library file name (`libuClibc-<ver>.so`, which `libc.so.0`
     links to; confirmed on the corpus for 1.0.43 and 1.0.50) or the banner string
     `uClibc-ng release ... version <ver>.`; < 1.0.46 means time32. For >= 1.0.46 the build switch decides:
     dynamic probe (v2) > `clock_gettime` syscall-number scan of `libc.so` (v3) > build-system
     hints (Buildroot enables it with headers >= 5.1) > `unknown`.
4. Several libraries (vendor `/opt` trees, Android vendor partitions) are modelled as
   separate instances; each object binds to the one its loader would use.

### 8.3 Time ABI of one object (dynamic linkage)
Only imports bound to the C library (version tag `GLIBC_*`, or provider resolved to libc,
libpthread, librt, libanl, libutil, the loader) count. Then by libc mode:

| Mode | Rule |
|---|---|
| `always64` / `single64` | `Time64` (by ABI). |
| `dual`, `redirect` | legacy names (from `data/time-symbols.toml`) only -> `Time32`; time64 names only -> `Time64`; both -> `Mixed`; neither -> `NoneObserved`. Exception: legacy `clock_gettime` plus the string `__clock_gettime64` (runtime weak lookup, e.g. Rust `std`) -> `Time64` with fallback, which holds only if the root file system's libc exports `__clock_gettime64`. |
| `switch` (uClibc-ng) | inherits the library's state from 8.2 (`Time32`, `Time64` or `Unknown`). Symbol names carry no information. |
| `always32` (Bionic) | any time import -> `Time32`. |

Static binaries: runtime rules (8.6) if a runtime is recognised, otherwise
`Unknown(StaticNoImports)` in v1 and heuristics in v3.

### 8.4 Categories and risk
Each legacy symbol has a category (`data/time-symbols.toml`). For a `Time32` object:

| Category | Examples | Risk | Typical failure after rollover |
|---|---|---|---|
| wallclock-read | `time`, `gettimeofday`, `clock_gettime` | High | `-1`/`EOVERFLOW` or wrapped 1901 value |
| wallclock-set | `settimeofday`, `clock_settime`, `adjtimex` | High | cannot set time; NTP sync fails |
| deadline | `pthread_cond_timedwait`, `sem_timedwait`, `mq_timedsend`, `clock_nanosleep` | High | waits return at once (busy loop) or never |
| conversion | `localtime`, `mktime`, `gmtime` | Medium | wrong dates in logs, UI, schedules |
| file-time | `stat`, `utimensat`, `glob`, `fts` | Medium | wrong or unsettable file times; `make`-style logic breaks |
| interval | `nanosleep`, `select`, `ppoll` | Low | relative timeouts mostly unaffected |
| usage, ipc-metadata | `getrusage`, `msgctl` | Low | cosmetic |
| abi-only | `ioctl`, `fcntl`, `setsockopt` | Info | none by itself; marks the object as time32-compiled for ABI-mixing checks |

The failure-mode text also depends on the libc version: glibc >= 2.34 and musl >= 1.2
legacy wrappers return `EOVERFLOW`; older libraries pass the kernel's truncated values.

### 8.5 Linking model
- Search order per libc: `DT_RPATH` (ignored when `DT_RUNPATH` is present), `DT_RUNPATH`,
  `/etc/ld.so.conf` (+ includes) for glibc/uClibc, `/etc/ld-musl-<arch>.path` for musl,
  default and multiarch directories, Android `/system/lib*` and `/vendor/lib*`. `$ORIGIN`,
  `$LIB`, `$PLATFORM` expanded. All lookups go through SafeRoot.
- Binding: breadth-first load order, first definition wins, version-aware. `dlopen` and
  `LD_PRELOAD` are invisible and listed as limitations.
- Graph rules: `Time64` object binding non-libc symbols to a `Time32` library (or the
  reverse) -> mixed-ABI edge; object depending on a library with High findings -> inherited
  exposure (lower confidence, symbols listed).

### 8.6 Language runtimes
- **Go** (build info `\xff Go buildinf:` gives version and GOARCH): on 32-bit Linux ports
  report file-time and time-setting breakage at 2038 (`syscall.Timespec` is `int32`) and an
  informational 2106 note for the wall clock. Versions are tracked in the KB because
  upstream may change this.
- **Rust**: recognised by panic-path strings and mangling; legacy `clock_gettime` with a
  `__clock_gettime64` lookup is treated as guarded (8.3). Direct `libc` crate use of
  `time_t` is invisible and listed as a limitation.
- Scripts inherit their interpreter's behaviour; the interpreter binary is analysed.

### 8.7 System-level checks
| Check | Source | Version |
|---|---|---|
| libc without time64 entry points (glibc < 2.34, musl < 1.2.0, uClibc-ng < 1.0.46 or switch off) | system model | v1 |
| 32-bit kernel < 5.1 (no time64 syscalls) / 5.1-5.5 (partial) | module `vermagic`, v2 banner | v1/v2 |
| `CONFIG_COMPAT_32BIT_TIME=n` while time32 binaries exist (fail now) | embedded kernel config | v2 |
| ext2/3/4 with 128-byte inodes; XFS without `bigtime` | superblocks | v2 |
| TZif version 1 only | zoneinfo headers | v2 |
| glibc < 2.40 `utmp`/`wtmp`/`lastlog` 32-bit signed fields on affected ABIs | libc version + importers of `utmp` APIs | v2 |
| known-bad components: BusyBox `ntpd` < 1.37.0, gpsd 3.20-3.22, e2fsprogs `mke2fs` < 1.46.4 | version strings + KB | v2 |
| distro baseline (OpenWrt <= 21.02, Debian <= 12 on 32-bit, Debian i386, Ubuntu armhf <= 23.10, Android 32-bit) | os-release etc. + KB | v1 (info only) |

### 8.8 Confidence, risk and status
- **High**: direct evidence (import bound to a known libc on a known ABI; confirmed probe).
- **Medium**: inferred (library-wide uClibc-ng state, versions, guarded patterns).
- **Low**: heuristics (strings, constants, baselines).
- Object status: `at-risk` (any High/Medium-risk finding with confidence >= Medium),
  `review` (only Low findings or low confidence), `no-issue-found`, `not-analysable`.

### 8.9 How v0.1 settles open details
- **C library instances** (replaced in v0.2, see 8.10): one per (C library, ABI) found
  among the library files; when several exist the one in a standard directory (`lib/`,
  `usr/lib/`, `lib32/`, `lib64/`, `system/lib/`) is chosen and the others are listed as
  evidence.
- **glibc imports**: only imports with a `GLIBC_*` version count; an object without any
  versioned import has all its imports counted.
- **Static binaries** are `Unknown(StaticNoImports)` even on `always64` ABIs (PLAN M1:
  never `no-issue-found` without evidence).
- **uClibc-ng and Bionic** have no renamed symbols; their imports are categorised by the
  plain POSIX name, and `abi-only` names (`ioctl`, `fcntl`, ...) do not count, because
  they are time-related only through glibc's redirects. Bionic objects get RO-ABI-008
  instead of RO-ABI-001..005; uClibc-ng objects RO-ABI-009.
- **Kernel modules, relocatable objects and core files** are `Unknown(NotUserland)` with
  RO-META-001.
- **Status**: `at-risk` if a finding has High or Medium risk with High or Medium
  confidence; otherwise `review` if a finding has at least Low risk; otherwise
  `not-analysable` if the time ABI is unknown; otherwise `no-issue-found`. Info findings
  do not change the status.
- **Command line**: v0.1 offers `--format text|json`; v0.2 adds `--config` and HTML;
  `--rootfs` and SARIF arrive with v0.3.
- **musl version**: reported as unknown; time64 capability comes from the
  `__clock_gettime64` export. On ABIs where a C library has only 64-bit `time_t`, the
  instance counts as time64-capable.

### 8.10 How v0.2 settles open details
- **Load scope**: every dynamically linked user-space object is loaded on its own, as
  `ldd` would load it: the object, then its `DT_NEEDED` entries breadth-first. A shared
  library is bound in its own scope, not in the scope of each program that loads it
  (that would multiply the work by the number of programs and still miss `dlopen`).
  A `DT_NEEDED` name already loaded under that `DT_SONAME` is not searched again
  (`loaded` in the report); a name with a slash is used as a path inside the root.
- **Search order** (`crates/rollover-analysis/src/link.rs`):
  - glibc (and objects whose C library is unknown): if the requesting object has no
    `DT_RUNPATH`, the `DT_RPATH` of the requesting object and of each object up the
    loading chain that has no `DT_RUNPATH`; then `DT_RUNPATH` of the requesting object;
    `/etc/ld.so.conf` with `include` globs (relative includes are relative to the directory of the
    including file); then multiarch directories (`lib/*-linux-*`, `usr/lib/*-linux-*`),
    `lib64` and `usr/lib64` on 64-bit ABIs, `lib`, `usr/lib`.
  - uClibc-ng: `DT_RPATH` of the requesting object (without `DT_RUNPATH`), `DT_RUNPATH`,
    `ld.so.conf`, `lib`, `usr/lib`.
  - musl: `DT_RUNPATH`, else `DT_RPATH`, of the requesting object and each object up the
    chain; then `/etc/ld-musl-<arch>.path` (arch from the program's `PT_INTERP`; a library
    without loader uses the path file when exactly one exists), else `lib`,
    `usr/local/lib`, `usr/lib`.
  - Bionic: `DT_RUNPATH`, then `system/lib[64]` and `vendor/lib[64]`.
  - `$ORIGIN` is the directory of the path the object was loaded from; `$LIB` is `lib64`
    on 64-bit ABIs and `lib` otherwise (glibc, uClibc-ng, Bionic; musl expands only
    `$ORIGIN`). Entries with `$PLATFORM`, other tokens or relative paths are skipped
    (they depend on the run-time environment). `LD_LIBRARY_PATH` and `ld.so.cache` are
    not read: the cache is a build artefact of `ld.so.conf`.
  - A candidate must have the root object's ELF class, machine, byte order and ABI and be
    a dynamically linked user-space object; others are skipped as loaders skip
    incompatible files.
  - Every lookup resolves inside the root through the walk snapshot (`TreeIndex`), so the
    linking model sees exactly the files the inventory saw.
- **Binding**: the first object in load order (after the object itself) that defines the
  symbol wins. A versioned import needs a definition of that version; an unversioned one
  takes an unversioned or default-version definition. Versions an object requires from a
  file (`DT_VERNEED`) that the resolved file does not define are reported as
  `missing_versions` (the loader would refuse to start the program).
- **C library instance of an object**: every C library file is an instance. An object
  binds to the first instance of its C library family in its load scope; if the search
  finds none (library missing, single-file input), it falls back to the instance in a
  standard directory as in v0.1 (`users` counts both). RO-LIB-001 is reported for each
  instance without time64 entry points that has users or is the fallback of its ABI.
- **Imports that count for the time ABI**: as in 8.3, plus: an import the linker bound to
  a library outside the C library (not a C library file and not `libc`, `libpthread`,
  `librt`, `libdl`, `libanl`, `libutil`, `libm` or a loader by soname) does not count.
  Unresolved imports still count.
- **RO-LIB-002**: one finding on the importing object per library it binds non-C-library
  symbols from, when one side is `Time32` and the other `Time64` (`Mixed` objects are not
  paired). Evidence: the edge with the bound symbols.
- **RO-LIB-003**: one finding per direct, resolved dependency outside the C library that
  has a High finding of its own (graph findings do not propagate further).
- **Suppressions** apply after all rules; the status is computed from unsuppressed
  findings only.

## 9. Knowledge base

| File | Content | Maintenance |
|---|---|---|
| `data/time-symbols.toml` | glibc (92) and musl (63) legacy -> time64 maps, version, category | generated by `tools/kbgen.py` from pinned upstream tags; CI checks for drift |
| `data/abi.toml` | ABI matching and per-libc `time_t` mode | hand-maintained, sourced |
| `data/timeline.toml` (M1) | libc, kernel, distro and component version facts | hand-maintained, each entry with `source` and `verified` date |

The KB is embedded at build time (`include_str!`), validated by tests, and can be
overridden with `--kb DIR`. It has its own version; reports record KB version and hash.

## 10. Reports

- **JSON** (`schema: "rollover.report/1"`, JSON Schema in `schema/`): tool and KB versions,
  input description and hashes, per root file system (libc, distro, kernel, summary), per
  object (path, hash, ABI, libc binding, time ABI, runtime, status, findings), limitations,
  statistics. Sorted output; `--reproducible` drops timestamps and durations.
- **HTML**: one self-contained file rendered from the report model with askama
  (auto-escaping, no `|safe` anywhere, control characters replaced), no JavaScript, CSP
  `default-src 'none'; style-src 'unsafe-inline'`. Sections: headline, system context,
  findings by risk, components (with their resolved dependencies), blind spots. A
  snapshot test with hostile file names guards the escaping (THREAT-MODEL T6).
- **Text**: summary for terminals and CI logs.
- **SARIF 2.1.0** (`--format sarif`, v0.3): the driver lists every rule; one result per
  finding at the object path (`uriBaseId` `ROOTFS`), the extraction file (`EXTRACTION`)
  or the input (`INPUT`); High -> `error`, Medium -> `warning`, Low/Info -> `note`;
  suppressed findings carry an external suppression with the reason.
- **diff** (`rollover diff OLD.json NEW.json [--format text|json]`, v0.3): compares two
  JSON reports: C libraries, distribution, kernels, components, counts by time ABI and
  status, findings per rule, findings added and removed (by rule and subject), objects
  whose time ABI changed (matched by path relative to the root). JSON schema id
  `rollover.diff/1`.
- **Exit codes**: 0 nothing at or above `--fail-on` (default `high`); 1 findings at or above
  it; 2 usage or configuration error; 3 analysis could not run.

## 11. Command line

```
rollover scan <PATH> [--format text|json|html|sarif]... [-o DIR] [--fail-on high|medium|low|never]
                     [--rootfs DIR] [--work-dir DIR] [--jobs N] [--max-file-size SIZE]
                     [--kb DIR] [--config rollover.toml] [--reproducible]
                     [--evidence FILE]... [--no-heuristics | --isolate | --no-isolate]
                     [--isolate-timeout S]                            (v0.4, v0.5, v1.0)
rollover explain <RULE-ID>
rollover rules [--format text|markdown|json]                          (v0.2)
rollover schema                                                       (v0.2)
rollover kb (list | show <KEY> | verify)
rollover diff <OLD.json> <NEW.json> [--format text|json]              (v0.3)
rollover unpack <IMAGE> -o <DIR> [--format text|json] [--config FILE] (v0.3, sandboxed)
rollover confirm <ROOTFS> --probe <epoch|clock|filetime|ntp|bin:PATH>... [--at <RFC3339>]
                 [--qemu-dir DIR] [--timeout S] [--format text|json] [-o FILE]       (v0.4)
```

`PATH` may be a directory, an ELF file or a firmware image (any other file). `--rootfs`
names one root file system relative to the input directory or to the extraction
directory of an image (one per run; the design's repeated `--rootfs` is not built:
analyse further roots with further runs). `--work-dir` keeps the extraction.

`rollover.toml` holds limits, report options, `[unpack]` options (tools, limits, depth)
and suppressions
(`rule`, path glob, mandatory `reason`); suppressed findings stay in the JSON with their
reason and no longer count towards status, summary and exit code. The file is given with
`--config` and never read from the scanned tree; unknown keys are errors
([rollover.toml.example](../rollover.toml.example)).

## 12. Dynamic confirmation (v2)

Goal: raise confidence in static findings, or add counter-evidence, by observing behaviour.

- **Sandbox first** (bubblewrap): new user, mount, PID, IPC, UTS and network namespaces
  (loopback only), throwaway copy of the root file system, read-only host binaries,
  seccomp deny-list, `RLIMIT_CPU/AS/NPROC/FSIZE/NOFILE`, wall-clock timeout, process-group
  kill, scrubbed environment. Refuses to run without it.
- **Emulation**: `qemu-<arch> -L <rootfs> -strace`, chosen from the object's ABI.
- **Virtual wall clock**: QEMU user mode serves guest time calls from the host, and time
  namespaces cannot shift `CLOCK_REALTIME`. A preload shim in the host-side (dynamically
  linked) QEMU offsets `CLOCK_REALTIME` reads and turns `settimeofday`/`clock_settime`/
  `adjtimex` into logged changes of the offset. Time32 guest calls then go through
  QEMU's 32-bit conversion, which truncates much as the kernel does. Known gap:
  absolute-deadline waits pass the guest's time to the host kernel unshifted; probes avoid
  them and timeouts mark "inconclusive".
  The M4 spike confirmed the QEMU code paths ([SPIKE-QEMU-TIME.md](SPIKE-QEMU-TIME.md));
  D8 is accepted. Fallback, not built: full-system QEMU with `-rtc base=<date>` when the
  image boots.
- **Probes** (use the image's own tools):

| Probe | Command (example) | Clock shift | Pass | Fail |
|---|---|---|---|---|
| epoch | `date -u -d @2147483648 +%Y` | no | `2038` | error, `1901` |
| clock | `date -u +%s` at 2038-01-19T03:14:30Z | yes | `2147483670` +/- | negative, `-1`, error |
| filetime | `touch -d @2147483700 f; stat -c %Y f` | no | same value | error, wrapped |
| ntp | `ntpd -n -q -p 127.0.0.1` vs fake server in era 1 | yes | sets 2036+ | sets 1900/1968/other |
| bin | `<path> --version` at 2037 vs 2039 | yes | identical | differs (reported, low specificity) |

Results attach to the matching findings as `Dynamic` evidence.

### 12.1 How v0.4 settles open details

- **Execution sandbox** (`rollover-sandbox`, jobs with `seccomp` and `drop_root`): the
  unpack sandbox of 13.1 plus a classic-BPF seccomp filter passed to bubblewrap as an
  inherited descriptor (`--seccomp FD`): system calls of a foreign architecture (on
  x86-64: `int 0x80` and x32) kill the process; `EPERM` for `ptrace`,
  `process_vm_readv/writev`, `kcmp`, `mount`, `umount2`, `pivot_root`, `chroot`, the new
  mount API, `setns`, `unshare`, module and kexec loading, keyrings, `bpf`,
  `perf_event_open`, `userfaultfd`, handle-based opens, `fanotify_init`,
  `lookup_dcookie`, `io_uring_*`, swap, `reboot`, `acct`, `quotactl`, `syslog`,
  `vhangup`, `settimeofday`, `clock_settime`, `adjtimex`, `clock_adjtime`, `iopl`,
  `ioperm`, and `clone` with a
  namespace flag; `ENOSYS` for `clone3`. Hosts other than x86-64 and AArch64 have no
  filter, and `confirm` refuses to run there. When Rollover runs as root, bubblewrap is
  started through `setpriv --reuid 65534 --regid 65534 --clear-groups`, so the sandbox
  user is 65534 outside as well and `RLIMIT_NPROC` applies. Limits per run: wall clock
  20 s (`--timeout`), CPU 30 s, address space 8 GiB (QEMU reserves 4 GiB for a 32-bit
  guest and does not start below 6 GiB), 64 processes, 64 MiB per file, 256 open files,
  64 MiB `/tmp`; output: the copied root plus 256 MiB and 10,000 entries.
- **Layout inside**: `/work` (writable, watched) holds `root/`, a copy of the analysed
  root made without following links (special files skipped, set-ID bits dropped, at most
  2 GiB and 200,000 entries), and `logs/`; `/rollover` (read-only) holds the shim, the
  QEMU executable used and, for the `ntp` probe, a copy of the `rollover` executable.
  `Confirmer::new` runs `true` with the full settings first, then `date -u -s @<now>`,
  and refuses (exit status 3) when the first fails, the second succeeds, or the shim was
  not built. The shim answers every clock set and adjust call itself, `adjtimex` reads
  included, and never forwards them to the kernel (THREAT-MODEL T15).
- **Guest run**: `/rollover/qemu-<arch> -L /work/root -U LD_PRELOAD -U ROLLOVER_* -d
  strace -D /work/logs/strace-N.log -0 <applet> /work/root/<program> <args>`, with
  `LD_PRELOAD=/rollover/rollover-timeshim.so`, `ROLLOVER_TIME_AT`, a shim log and a shared
  clock-state file. QEMU is chosen from the program's ELF header (`e_machine`, class,
  byte order, MIPS `EF_MIPS_ABI2`) and must be dynamically linked for the clock-shift
  probes. Tools are looked up in `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin` of the root,
  following links inside the root only (BusyBox applet links give the program and
  `argv[0]`). QEMU 8.2.2 maps absolute guest paths into `-L` for some calls only (not for
  `statx`), so the `filetime` probe uses a relative file name with the working directory
  in the root's `/tmp`.
- **Probes**: each makes a control run before the rollover (epoch `@2147483647`, clock
  and file time 2147480000, NTP era 0 at 2030-01-01) and is `inconclusive` when the
  control does not give the expected answer, when a run hits a limit, or when the tool
  is missing; `filetime` cross-checks a wrong `stat -c %Y` with `date -r`. The fake NTP
  server (`rollover __ntp-serve`, inside the sandbox, `127.0.0.1:12300`, no capability
  needed) answers every mode-3 request with stratum 1 and the transmit time; the client's
  virtual clock starts one hour behind the server so that it must step; the outcome comes
  from the shim's `set` events.
- **Evidence**: `rollover confirm --format json` writes `rollover.confirm/1` (probe,
  rule, program, outcome, expected, observed, runs with exit status, output, clock
  events and time-related guest system calls from `-strace`, including the
  `Unknown syscall 4xx` lines QEMU prints for some time64 calls). `rollover scan
  --evidence FILE` adds the RO-DYN finding of a failed probe to the object that ran (or
  to the report-level findings), adds `dynamic` evidence to the object's findings about
  the same rollover for a passed probe, and lists all probes in `report.dynamic`.
  Logs and outputs are produced inside the sandbox and can be forged by hostile firmware
  (THREAT-MODEL T8); a pass never removes a static finding.

## 13. Firmware images (v2)

1. Run unblob in Rollover's sandbox with `--report`; extraction size, file count and time
   limits.
2. Read the chunk report (`handler_name`, offsets) to map file-system images and kernels
   back to the original image.
3. Discover root file systems: directories with several of `bin`, `sbin`, `lib`, `usr`,
   `etc` and a loader or BusyBox; Android `system/`. Overridable with `--rootfs`.
4. Kernel: uImage/zImage/FIT payloads, `Linux version x.y.z` banner, embedded config
   (`IKCFG_ST`).
5. Superblocks parsed at original offsets (ext2/3/4 inode size and features, XFS
   `bigtime`); TZif headers in each root.
6. Each root file system is analysed as in v1; image-level findings are added.

### 13.1 How v0.3 settles open details

- **Sandbox** (`rollover-sandbox`, D7): `bwrap --unshare-user --unshare-ipc
  --unshare-pid --unshare-net --unshare-uts --unshare-cgroup-try --uid 65534 --gid 65534
  --cap-drop ALL --die-with-parent --new-session --clearenv`; read-only binds of `/usr`,
  the `/bin`, `/sbin`, `/lib*` entries (recreated as symlinks where the host has
  symlinks), `/etc/ld.so.cache`, `/etc/alternatives` and the tool's own installation
  (a Python virtual environment is bound whole; an interpreter outside `/usr` too);
  fresh `/proc` and `/dev`; `/tmp` a tmpfs with `--size`; the sandbox root remounted
  read-only; the input image bound read-only at `/in/image`; the work directory bound
  writable at `/out`. Inside, `prlimit` sets `RLIMIT_FSIZE`, `RLIMIT_NOFILE`,
  `RLIMIT_CPU`, `RLIMIT_AS` and `RLIMIT_NPROC` (the kernel exempts root from the last
  one). A watchdog outside measures wall-clock time, total size and entry count of the
  work directory, every 2-100 ms (more often while a measurement is cheap or the output
  grows fast toward a limit; since 1.0.0); it kills bubblewrap when a limit is passed
  (the PID namespace dies with it). Defaults: 600 s, 4 GiB, 200,000 entries, 1 GiB per file,
  600 CPU s and 4 GiB address space per process, 1,024 open files, 256 processes,
  512 MiB `/tmp`. `Sandbox::new` runs `true` in a sandbox first and fails if that does
  not work; Rollover then refuses to unpack (exit status 3). The unpack sandbox has no
  seccomp filter; the execution sandbox of 12.1 has one.
- **unblob** runs as `unblob --extract-dir /out/extract --depth 10 --process-num 1
  --report /out/unblob-report.json --log /out/unblob.log /in/image`, its own Landlock
  sandbox left on. The report (at most 256 MiB) gives chunks (`ChunkReport`:
  `handler_name`, offsets, in the input or in an extracted file), unknown stretches and
  problems (reports with a `severity`, `*Problem` reports, skipped extractions, also
  nested in `extraction_reports`). Extraction status: `complete`, `partial` (unblob
  finished and reported problems, e.g. an extractor killed by `SIGXFSZ` or a removed
  symlink), `failed` or `limit`. Afterwards the owner gets read and search permission on
  every extracted directory and read permission on every file (extractors keep the
  image's modes).
- **Root discovery**: breadth-first, real directories only (no symlink is followed),
  at most 24 levels and 200,000 directories; a directory with three of `bin`, `sbin`,
  `lib`, `usr`, `etc` and a loader (`ld-*`, `ld.so*`, `ld64.so*` in `lib`, `lib64`,
  `lib32`, `usr/lib`, `usr/lib64`) or `bin/busybox`, or with `build.prop` and `bin` or
  `lib` (Android); the search does not enter a root it found. The largest root (by
  entry count) is analysed unless `--rootfs` names another. unblob also extracts files
  inside the root that carry further chunks (an ELF file with appended data) into
  `<file>_extract`; those directories are moved to `<work>/nested` before the analysis
  and listed in `image.detached`.
- **Kernel**: every regular file outside the roots (and the input) of at most 128 MiB,
  2 GiB in total, is searched for `Linux version <digit>`; one entry per distinct
  banner. `IKCFG_ST` gives the embedded configuration (gzip, at most 1 MiB decoded):
  `CONFIG_64BIT` and `CONFIG_COMPAT_32BIT_TIME`. The word size comes from the
  configuration, else from the compiler triplet in the banner (`arm-...-gcc` -> 32-bit);
  a kernel of unknown word size is listed but not used by RO-KRN-001/002.
- **File systems**: superblocks are read at every chunk start and every unknown stretch
  start in the file that holds them, and at offset 0 of the input: ext2/3/4 (magic at
  1024 + 0x38, inode size, features), XFS (`XFSB`, version, `bigtime` = bit 3 of
  `sb_features_incompat` on version 5), SquashFS. JFFS2, FAT and exFAT are named from
  the unblob handler only.
- **Time zones**: TZif files under `usr/share/zoneinfo` of the analysed root (at most
  5,000), counted by version.
- **Components**: ELF objects named `busybox` (banner `BusyBox v<version> (`, applet
  table entry `ntpd`), `gpsd` (the `3.x` string closest to `%s: %s (revision %s)`) and
  `mke2fs`/`mkfs.ext*` (the `1.x.y` string closest to `mke2fs %s (%s)`), each within
  4 KiB of its marker; facts and ranges in `data/timeline.toml` `[[component]]`.
  Version strings alone give Medium confidence (T8), except BusyBox's banner.
- **Report**: `input.kind = image`, `input.rootfs`, an `image` section (size, SHA-256,
  extractor, extraction status and limits, chunks, unknown stretches, problems, root
  candidates, detached directories, kernels, file systems), `system.components` and
  `system.zoneinfo`. Paths in `image` are relative to the extraction directory; `image`
  names the input itself.

## 14. Heuristics (v3)

- Static binaries: libc fingerprints (glibc tunables strings, banners, musl/uClibc
  markers) and **syscall-number scans** with Capstone: per ABI, find syscall instructions
  (`svc #0` + r7 on ARM EABI, `syscall` + v0 on MIPS with 4000/6000 bases, `int 0x80` +
  eax on i386, `sc` + r0 on PPC, `ecall` + a7 on RISC-V) and the constant loaded into the
  number register; time32 calls only -> likely Time32; time64 calls (403-423) present ->
  time64-capable libc.
- uClibc-ng library state from the same scan over `clock_gettime`/`gettimeofday`/`time`.
- Truncation in 64-bit code (x86-64, AArch64 first): 32-bit stores of a `time()` /
  `clock_gettime()` result; DWARF-assisted when debug info exists. Low confidence.
- NTP: offset constant `0x83AA7E80`, era constant `0x7C558180`, known clients from the KB;
  only the dynamic probe can confirm.
- GPS: gpsd/refclock/PTP presence, GPS-epoch constants (315964800, 604800, `0x3FF`
  masks); reported as an external-receiver dependency.

### 14.1 How v0.5 settles open details

- **Where the stage runs**: once per unique ELF file, inside the inventory's parallel
  read (the bytes are already in memory), when `ScanOptions::heuristics` is set (the CLI
  sets it unless `--no-heuristics`). `heuristics::request` decides what to look at:
  static binaries without a recognised runtime get everything; the uClibc-ng library
  gets the syscall scan and `difftime`; every other user-space object gets the constant
  search, and x86-64/AArch64 objects the truncation scan. Panics are caught per file;
  facts land in `ObjectReport::heuristics`.
- **Syscall-number scan** (`rollover-heur/src/syscalls.rs`): system-call instructions
  are found by encoding (`svc #0` ARM and Thumb, `svc #0` AArch64, `syscall` MIPS,
  `int 0x80`/`call *%gs:0x10`/`sysenter` i386, `syscall` x86-64, `sc` PowerPC, `ecall`
  RISC-V) in executable sections (segments for `sstrip`ed files). A window of up to
  48 bytes before each is decoded with Capstone from every possible start; a small
  constant tracker (immediate moves, `movw`/`movt`, `lui`/`ori`, `mov`/`movk`, literal
  pools, copies) gives the number register's value per decode, and the value most
  decodes agree on wins; any branch forgets everything. glibc's Thumb helper
  `__libc_do_syscall` (`mov r7, ip`) is followed to its callers. Numbers map to names
  and classes (time32, time64, native) through `data/syscalls.toml`, generated by
  `tools/sysgen.py` from the kernel's `syscall.tbl` files (v6.12).
- **C library markers** of static binaries: glibc `GLIBC_TUNABLES` / `Fatal glibc
  error`, musl's printf flag string `-0X+0X 0X-0x+0x 0x`, uClibc-ng's
  `npxXoudifFeEgGaACScs`; markers of two families decide nothing.
- **Static classification** (`classify_static`): ABIs with only 64-bit `time_t` give
  time64. glibc (dual): with a symbol table, direct calls to legacy wrappers (from any
  caller outside the wrappers; categories interval, usage, ipc and abi-only do not
  decide because glibc calls some of them itself) give time32; legacy calls only from
  C++ standard library code give mixed (RO-HEU-003); time64 calls from global,
  unprefixed functions give time64; otherwise none-observed. Without a symbol table,
  time32 needs 32-bit time calls and no time64 call anywhere (glibc < 2.31); glibc
  >= 2.31 makes time64 calls internally, so the binary stays `unknown`
  (`static-undecided`). musl (redirect): time64 calls give time64, 32-bit time calls
  without any give time32 (musl < 1.2.0 never tries time64). uClibc-ng (switch):
  `uclibc_switch` below. Futex calls never decide (used without timeouts).
- **uClibc-ng library state** (`system::uclibc_switch`, research item 2): time64 system
  calls mean `UCLIBC_USE_TIME64=y`; else `difftime` decides: an int-to-double
  instruction (`vcvt.f64.s32`, `cvt.d.w`, `fild dword`) means 32-bit `time_t`, a
  long-long conversion (helper call on hard-float ARM/MIPS, `fild qword`) 64-bit; a
  `time` system call means off (uClibc-ng's `time()` uses it only without the switch).
  A library with 64-bit `time_t`, no time64 call and a legacy `clock_gettime` call gets
  RO-LIB-004. RO-LIB-001 from a heuristic state has Medium confidence.
- **Truncation** (`trunc.rs`): calls to `time`/`mktime` are found through PLT entries,
  GOT slots and symbols; the first use of the result within eight instructions decides
  (32-bit store or copy, sign extension: RO-HEU-004; any 64-bit use: none); seeds
  passed to `srand`/`srandom` and byte extraction do not count. `clock_gettime` and
  `gettimeofday` results are in memory and are not followed.
- **NTP and GPS**: the NTP offset as a 32-bit word, built by an instruction pair, or as
  a double; known clients (`[[ntp_client]]`) with era handling are skipped, clients known
  to fail raise the confidence. GPS consumers by path or string (`[[time_consumer]]`).
- **DWARF assist** (`rollover-elf/src/dwarf.rs`, gimli): external functions of a
  library with `.debug_info` (uncompressed) and the time types their parameters and
  return type reach (typedefs `time_t`, `__time64_t`, `suseconds_t`, ...; structures
  `timespec`, `timeval`, `stat`, ...; through pointers, qualifiers, arrays and members,
  depth 8). RO-LIB-002 gets Medium confidence when a bound function passes one, and risk
  Info when every bound function is described and none does.
- **Limits**: 20,000 system-call sites, 4 million decoded instructions per scan, 1 MiB
  per function, 200,000 symbols, DWARF 10,000 units / 2 million entries / 50,000
  functions; a limit adds a note and never a verdict.

### 14.2 How v1.0 settles open details: heuristic workers

- **Default**: the CLI passes an `Isolated` implementation of the `Heuristics` trait
  (`crates/rollover-cli/src/isolate.rs`) instead of the in-process engine. It starts
  worker processes from its own executable (`rollover __heur-worker [--kb DIR]`), at most
  one per analysis thread, and reuses them.
- **Sandbox**: when bubblewrap works (`rollover_sandbox::Sandbox::new`), each worker runs
  through `Sandbox::spawn_piped` with the confirm sandbox's settings minus the root copy:
  new namespaces, no network, read-only system directories, the executable and a custom
  knowledge base bound read-only under `/rollover`, an empty `/out`, uid 65534 (also
  outside when Rollover runs as root), the seccomp deny-list, `prlimit` (4 GiB address
  space, 1 MiB files, 64 open files). Otherwise the workers are plain child processes
  with a cleared environment. Every worker limits itself (address space, no core files,
  no file writes, 16 descriptors, `no_new_privs`) before it reads a request.
- **Protocol** (standard input and output, little-endian): the worker greets with
  `RHWORK01`; a request is one flag byte (the `HeurRequest` fields), a `u64` length and
  the file's bytes; the answer is a `u64` length (at most 64 MiB) and the JSON of
  `HeurFacts`. A reader and a writer thread per worker let the caller wait with a time
  limit (`--isolate-timeout`, 300 s per file).
- **Failure**: a worker that dies, times out, closes a pipe or answers something that is
  not valid `HeurFacts` JSON is killed; the file gets the note "isolated heuristic worker
  failed (...)" and no heuristic facts (so `unknown` where the heuristics would have
  decided); the next file starts a new worker. A panic inside a worker is caught there and
  answered like the in-process stage does.
- **Options**: `--isolate` makes a missing sandbox an error (exit 3), `--no-isolate` runs
  the stage in-process, `--no-heuristics` skips it. The report is byte-identical in all
  three modes that run the stage. Reasons: docs/SECURITY-REVIEW.md SR-04 and section 3.

## 15. Cross-cutting concerns

- **Performance**: rayon over files; memory-mapped reads with size caps; facts computed
  once per unique hash (BusyBox hard links); no whole-file string scans in v1 beyond the
  dynamic string table and small sections.
- **Determinism**: stable sorting everywhere; no hash-map iteration order leaks into output.
- **Errors**: per-file problems become report entries; only an unreadable input or invalid
  configuration stops a run.
- **Logging**: `tracing` to stderr; never logs file contents.
- **Extensibility**: new C library = KB entries + identification hints + one strategy;
  new rule = one type implementing `Rule` + documentation + tests.

## 16. Decisions

| # | Decision | Status | Why / alternatives |
|---|---|---|---|
| D1 | Rust for all analysis code | accepted | memory safety on hostile input, single binary, speed; Python only for maintainer tools |
| D2 | ELF parsing with `goblin`, wrapped behind `rollover-elf` | accepted | `goblin` parses the ELF, program and section headers. Its version parsing needs section headers, so Rollover reads the dynamic segment, dynamic symbols and `DT_VERSYM`/`DT_VERNEED`/`DT_VERDEF` itself from `PT_DYNAMIC` and `PT_LOAD`; `sstrip`ed files give the same facts. The symbol count comes from `DT_HASH`, `DT_GNU_HASH` (only when it hashes a symbol: it covers defined symbols only), `.dynsym` or the table layout. `object` was considered (zero-copy, robust) but is section-based. Fuzzing and per-file panic isolation either way. |
| D3 | Knowledge as generated/curated TOML embedded in the binary | accepted | reviewable diffs, provenance, updates without code changes |
| D4 | No "safe" verdict; risk x confidence x evidence | accepted | static analysis cannot prove absence |
| D5 | Static analysis never executes code | accepted | safety; execution only via `confirm` in a sandbox |
| D6 | unblob as an external, sandboxed process | accepted | best extraction coverage; its own sandbox limits writes only |
| D7 | bubblewrap for the sandbox | accepted (M3) | widely packaged, unprivileged, refuses cleanly where user namespaces are disabled; `prlimit` for rlimits because setting them in the child needs `unsafe` (`pre_exec`); native namespaces later if needed |
| D8 | Host-side clock shim on dynamic qemu-user; full-system QEMU fallback | accepted (M4) | only workable way to shift `CLOCK_REALTIME`; the M4 spike measured that every guest wall-clock read and set on arm, i386 and mips reaches the shim, absolute waits and kernel timestamps do not ([SPIKE-QEMU-TIME.md](SPIKE-QEMU-TIME.md)); fallback not built |
| D9 | Capstone only in `rollover-heur` | accepted (M5) | keeps the C dependency out of every other crate: `rollover-analysis` defines the `Heuristics` trait and the CLI passes the engine; `tools/check-deps.py` enforces it; `--no-heuristics` runs without it |
| D10 | License MIT OR Apache-2.0 | accepted | Rust ecosystem convention; permissive |
| D11 | Rust edition 2024, MSRV pinned in `Cargo.toml` | proposed | |
| D12 | Heuristic stage in sandboxed worker processes by default | accepted (M6) | Capstone 5.0.6 has a reachable memory-safety advisory (CVE-2025-68114, SECURITY-REVIEW SR-04) and no fixed `capstone-sys` exists; workers cost about 0.13 s per run and give identical reports (section 14.2); `--no-isolate` keeps the in-process path |
| D13 | Release binaries: static musl builds with pinned Bootlin toolchains, reproducible | accepted (M6) | one binary per architecture without run-time dependencies for static analysis; `tools/release.py` and docs/RELEASING.md |
