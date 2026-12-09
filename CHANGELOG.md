# Changelog

## 0.2.0 (milestone M2, linking and reports)

- Linking model: each dynamic object is loaded in its own scope through the search rules
  of its C library (`DT_RPATH`, `DT_RUNPATH`, `/etc/ld.so.conf` with includes,
  `/etc/ld-musl-<arch>.path`, default and multiarch directories, `$ORIGIN`, `$LIB`),
  resolved inside the root through the walk snapshot. Imports bind to the first
  definition in load order with a matching symbol version. The JSON report gains a
  `link` section per object (resolved `DT_NEEDED` entries and how each was found, the
  bound C library, unresolved symbols, missing symbol versions).
- Objects bind to the C library their search finds; every C library file is listed as
  an instance with its ABI and the number of objects bound to it (v0.1 chose one per
  C library and ABI). RO-ABI-012 judges the guarded fallback against the bound library.
  Imports bound to libraries outside the C library no longer count for the time ABI.
- New rules RO-LIB-002 (mixed-ABI edge between a time32 and a time64 object) and
  RO-LIB-003 (inherited exposure from a library with High findings).
- HTML report (`--format html`): one self-contained file, askama auto-escaping, CSP
  `default-src 'none'`, no JavaScript; snapshot tests with hostile file names.
- `--config rollover.toml`: limits, report options and suppressions (rule, optional path
  glob, mandatory reason). Suppressed findings stay in the reports and no longer count
  towards status, summary and exit status; the report lists each suppression with its
  match count. Example: `rollover.toml.example`.
- JSON Schema of the report in `schema/report.schema.json`, generated from the model
  (`rollover schema`); a test keeps it in sync and the CLI tests validate reports
  against it.
- `rollover rules [--format text|markdown|json]`; `docs/rule-reference.md` is generated
  from the rule metadata.
- `--reproducible` output checked to be byte-identical across runs and thread counts
  (CLI tests and `corpus/evaluate.py`).
- `corpus/evaluate.py` checks the M2 criteria: libmix pairs in both directions,
  reproducible JSON, HTML for every staged root file system. The synthetic performance
  tree links every program against a C library and shared libraries.
- New fuzz target `loader_config` (ld.so.conf and musl path parsers, glob matcher).

## 0.1.0 (milestone M1, static core)

First usable release: static analysis of a root file system directory or a single ELF file.

- `rollover scan` with text and JSON (`rollover.report/1`) output, `--fail-on`, `--jobs`,
  `--max-file-size`, `--kb`, `--reproducible`; exit codes 0/1/2/3.
- `rollover explain <RULE-ID>` for every rule of docs/RULES.md; `rollover kb list | show |
  verify`.
- Safe file access: lexical resolution inside the root, `openat2(RESOLVE_IN_ROOT)` on
  Linux, regular files only, no link following, walk limits, hard-link and content
  deduplication, per-file panic isolation.
- ELF facts from the dynamic segment, including symbol versions without section headers
  (`sstrip`), Go build information, Rust markers and strings of interest.
- C library identification (glibc, musl, uClibc-ng, Bionic) with version and time64
  capability; distribution from os-release, OpenWrt and Android files; kernel version
  from module `vermagic`.
- Per-object time ABI and the rules RO-ABI-001..012, RO-LIB-001, RO-RT-001/002,
  RO-KRN-001/002, RO-BASE-001, RO-META-001/002.
- Knowledge base: new `data/timeline.toml` (C library, kernel, distribution and Go facts
  with sources); all files validated on load.
- Corpus: Bootlin toolchains pinned (MIPS, PowerPC, RISC-V, AArch64, arm soft-float, musl
  1.1.24/1.2.5, uClibc-ng 1.0.43/1.0.50); `corpus/evaluate.py` checks the M1 acceptance
  criteria in CI.
- Fuzz targets for the ELF parser, the dynamic-segment reader and the SafeRoot resolver.
