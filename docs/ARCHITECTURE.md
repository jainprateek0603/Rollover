# Rollover architecture

Status: v0.2 (milestone M2) implements sections 5-11 for root file system directories and
single ELF files, including the linking model of 8.5, the HTML report and `rollover.toml`;
the v2/v3 parts (images, dynamic confirmation, heuristics, SARIF, diff) are not built yet.
Sections 8.9 and 8.10 list how v0.1 and v0.2 settle details this design leaves open.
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
    rollover-report   JSON, HTML (askama), text, SARIF (v2), diff (v2)
    rollover-cli      the `rollover` binary (clap)
    -- v2 --
    rollover-image    kernel banner/config, file-system superblocks, TZif
    rollover-unpack   unblob adapter, root-file-system discovery
    rollover-sandbox  bubblewrap command builder, seccomp profile, limits
    rollover-emu      qemu-user runner, time shim control, probes, strace parser, fake NTP
    -- v3 --
    rollover-heur     disassembly heuristics (capstone; C dependency isolated here)
  shim/               (v2) small C LD_PRELOAD library for host-side qemu (own code)
  data/               knowledge base (TOML)
  tools/              kbgen.py and other maintainer tools
  corpus/             recipes for the ground-truth corpus (no third-party binaries committed)
  fuzz/               cargo-fuzz targets
  schema/             report JSON schema (generated)
```

Dependency rules: `model` depends on nothing internal; `fs`, `elf`, `kb` depend only on
`model`; `analysis` depends on those; `report` depends on `model`; only `cli` wires
everything. All crates use `#![forbid(unsafe_code)]`; system calls go through `rustix`.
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
- **SARIF 2.1** (v2) for code-scanning dashboards; **diff** (v2) for firmware upgrades.
- **Exit codes**: 0 nothing at or above `--fail-on` (default `high`); 1 findings at or above
  it; 2 usage or configuration error; 3 analysis could not run.

## 11. Command line

```
rollover scan <PATH> [--format text|json|html|sarif]... [-o DIR] [--fail-on high|medium|low|never]
                     [--rootfs DIR]... [--jobs N] [--max-file-size SIZE] [--kb DIR]
                     [--config rollover.toml] [--reproducible]
rollover explain <RULE-ID>
rollover rules [--format text|markdown|json]                          (v0.2)
rollover schema                                                       (v0.2)
rollover kb (list | show <KEY> | verify)
rollover diff <OLD.json> <NEW.json>                                   (v2)
rollover unpack <IMAGE> -o <DIR>                                      (v2, sandboxed)
rollover confirm <ROOTFS> --probe <epoch|clock|filetime|ntp|bin:PATH> [--at <RFC3339>]  (v2)
```

`rollover.toml` holds limits, report options and suppressions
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
  **Spike in M4 must confirm the QEMU code paths before this design is final.** Fallback:
  full-system QEMU with `-rtc base=<date>` when the image boots.
- **Probes** (use the image's own tools):

| Probe | Command (example) | Clock shift | Pass | Fail |
|---|---|---|---|---|
| epoch | `date -u -d @2147483648 +%Y` | no | `2038` | error, `1901` |
| clock | `date -u +%s` at 2038-01-19T03:14:30Z | yes | `2147483670` +/- | negative, `-1`, error |
| filetime | `touch -d @2147483700 f; stat -c %Y f` | no | same value | error, wrapped |
| ntp | `ntpd -n -q -p 127.0.0.1` vs fake server in era 1 | yes | sets 2036+ | sets 1900/1968/other |
| bin | `<path> --version` at 2037 vs 2039 | yes | identical | differs (reported, low specificity) |

Results attach to the matching findings as `Dynamic` evidence.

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
| D7 | bubblewrap for the v2 sandbox | proposed | widely packaged, unprivileged; native namespaces later if needed |
| D8 | Host-side clock shim on dynamic qemu-user; full-system QEMU fallback | proposed | only workable way to shift `CLOCK_REALTIME`; gated by the M4 spike |
| D9 | Capstone only in `rollover-heur` | proposed | keeps the C dependency out of v1 |
| D10 | License MIT OR Apache-2.0 | accepted | Rust ecosystem convention; permissive |
| D11 | Rust edition 2024, MSRV pinned in `Cargo.toml` | proposed | |
