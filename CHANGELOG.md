# Changelog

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
