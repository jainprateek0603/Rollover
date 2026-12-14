# Security policy

Rollover reads hostile input by design: firmware images, file systems and ELF binaries
from unknown vendors. Bugs that let such input escape the intended boundaries are
taken seriously.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |
| 1.0.0-rc.1 and earlier | no |

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub's
[private vulnerability reporting](https://github.com/jainprateek0603/Rollover/security/advisories/new)
("Report a vulnerability" on the repository's Security tab).

Include the Rollover version (`rollover --version`), the command line, the host
operating system and, if possible, a minimal input that triggers the problem (a
fuzzer-generated file is ideal; do not send vendor firmware you are not allowed to
share). You can expect an acknowledgement within 7 days and an assessment within 30
days. Fixes are released as a patch version with a GitHub security advisory; reporters
are credited unless they ask not to be.

## Scope

In scope:

- Memory-safety or logic bugs in the parsers (ELF, DWARF, file-system superblocks,
  TZif, kernel configuration, loader configuration, unblob reports) that crash,
  hang or exhaust memory beyond the documented limits on crafted input.
- Path traversal: anything that makes Rollover read or write outside the analysed root
  or the output directory (symbolic links, `..`, extraction output).
- Sandbox escapes or weakened isolation of unblob, the heuristic worker processes or
  `rollover confirm` (bubblewrap, seccomp deny-list, limits), including any way for
  analysed firmware to change the host clock.
- Report injection: input that makes the HTML or SARIF report execute script or
  misrepresent findings.
- Supply-chain problems in the release process (`tools/release.py`, checksums,
  provenance).

Out of scope:

- Wrong or missing findings without a security impact (please use the
  "False positive / missed finding" issue form).
- Vulnerabilities in bubblewrap, unblob, QEMU or the kernel themselves (report them
  upstream; tell us if Rollover's use makes them worse).
- Running `--no-isolate` on untrusted input, or running firmware outside
  `rollover confirm`, against the documentation.
- The known, contained Capstone advisories listed in
  [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) (SR-04), unless you can reach them
  outside the sandboxed worker processes.

The threat model is in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and the review of
1.0.0 in [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).
