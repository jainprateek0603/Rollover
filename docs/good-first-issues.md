# Good first issues

Well-scoped tasks for a first contribution. Each one is self-contained, has a clear
acceptance test and touches a small part of the code. They are also filed as GitHub
issues labelled
[`good first issue`](https://github.com/jainprateek0603/Rollover/labels/good%20first%20issue);
comment on the issue before you start so that work is not duplicated. Build and test
instructions: [CONTRIBUTING.md](../CONTRIBUTING.md).

<!-- Each section below is the body of one GitHub issue; the heading is its title. -->

## 1. Read the musl version from `libc.so`

**Area:** analysis - issue [#9](https://github.com/jainprateek0603/Rollover/issues/9)

**Context.** Rollover detects musl and whether it has time64 entry points, but reports
its version as unknown (`C library: musl (version unknown) at lib/libc.so` on the real
OpenWrt 21.02.7 image). musl keeps no version symbol, but its `libc.so` contains the bare
version string (for example `1.1.24`), which `ldd --version` prints. glibc and uClibc-ng
versions are already read (`glibc_version` and `uclibc_version` in
`crates/rollover-analysis/src/system.rs`). This is STATUS.md future-work item 8.

**Files to touch.** `crates/rollover-analysis/src/system.rs` (a `musl_version` next to
the existing helpers), possibly `crates/rollover-elf` if the string has to be collected
from `.rodata`; tests in `crates/rollover-analysis/src/tests.rs`.

**Acceptance.**
- A unit test with a synthetic musl `libc.so` containing a version string reports that
  version; one without a recognisable string still reports "version unknown" (never a
  guess).
- On the corpus musl toolchains (`corpus/build.py`, 1.1.24 and 1.2.5) the reported
  version matches `corpus/toolchains.toml`.
- `cargo test --workspace` and `corpus/verify.py` pass.

## 2. Shell completions: `rollover completions <shell>`

**Area:** cli - issue [#10](https://github.com/jainprateek0603/Rollover/issues/10)

**Context.** Rollover's CLI is built with clap (derive). `clap_complete` can generate
completion scripts for bash, zsh, fish, PowerShell and elvish from the same definition.

**Files to touch.** `Cargo.toml` (workspace dependency `clap_complete`),
`crates/rollover-cli/Cargo.toml`, `crates/rollover-cli/src/main.rs` (new subcommand),
`docs/rollover.1` (a test checks that the manual page names every command and option),
`docs/USER-GUIDE.md` section 1 (how to install the completions).

**Acceptance.**
- `rollover completions bash` (and zsh, fish) prints a script to stdout and exits 0; an
  unknown shell is a usage error (exit 2).
- A CLI test in `crates/rollover-cli/tests/cli.rs` checks that the bash script mentions
  `scan` and `--fail-on`.
- `cargo deny --locked check` still passes (new dependency licences).

## 3. Example GitHub Actions workflow with SARIF upload

**Area:** docs - issue [#11](https://github.com/jainprateek0603/Rollover/issues/11)

**Context.** `rollover scan --format sarif --fail-on medium` is meant for CI, and SARIF
can be shown in GitHub's code-scanning view, but there is no copy-paste example.

**Files to touch.** New `docs/examples/github-actions.yml`; `docs/USER-GUIDE.md`
(CI section) linking to it; `README.md` quick start (one line).

**Acceptance.**
- The workflow downloads the release binary for a pinned version, verifies it against
  `SHA256SUMS`, scans a root file system directory produced by an earlier build step,
  and uploads the SARIF file with `github/codeql-action/upload-sarif` (actions pinned by
  commit SHA, as in `.github/workflows/ci.yml`).
- The file is valid YAML and the documented `--fail-on` exit codes match
  `docs/rollover.1`.
- Tried once in a fork, with a link to the run in the pull request.

## 4. `corpus/openwrt.py`: different targets for the old and the new release

**Area:** corpus - issue [#12](https://github.com/jainprateek0603/Rollover/issues/12)

**Context.** `corpus/openwrt.py` compares two OpenWrt releases of one target
(`armvirt/32`). From 23.05 that target is called `armsr/armv7`, so 22.03 cannot be
compared with 23.05 today. Real-firmware coverage is the project's biggest gap (STATUS.md
future-work item 3).

**Files to touch.** `corpus/openwrt.py` (options `--old-target` and `--new-target`,
defaulting to `--target`), `corpus/README.md`.

**Acceptance.**
- `python3 corpus/openwrt.py --old 22.03.7 --old-target armvirt/32 --new 23.05.5
  --new-target armsr/armv7 --require` downloads both images, checks their SHA-256
  against the release `sha256sums` and runs `corpus/evaluate-firmware.py` on them.
- Without the new options the behaviour and output are unchanged.
- The results (time ABI counts, at-risk objects, scan time) are posted in the pull
  request; they can be added to `docs/STATUS.md` "Real firmware".

## 5. Container image with bubblewrap and unblob

**Area:** packaging - issue [#13](https://github.com/jainprateek0603/Rollover/issues/13)

**Context.** Scanning firmware images needs bubblewrap, `prlimit` and unblob with its
extractors (the CI `unpack` job lists the packages). A container image would make a
first scan a one-liner on any machine with Docker or Podman.

**Files to touch.** New `contrib/Containerfile` (Ubuntu 24.04 base, the packages of the
`unpack` job in `.github/workflows/ci.yml`, unblob pinned to the CI version, the
release binary verified against `SHA256SUMS`); `docs/USER-GUIDE.md` section 1.

**Acceptance.**
- `podman build -f contrib/Containerfile .` succeeds, and
  `podman run --rm -v "$PWD:/work" <image> scan /work/<image file>` scans a firmware
  image with the sandbox working; the documentation states the container options
  bubblewrap needs (user namespaces, seccomp profile) and that `confirm` is not
  supported in the container unless they are given.
- The image runs as a non-root user.

## 6. `rollover explain`: link to the online rule reference

**Area:** cli - issue [#14](https://github.com/jainprateek0603/Rollover/issues/14)

**Context.** `rollover explain RO-ABI-001` prints a rule's description and fix. The
generated [rule reference](rule-reference.md) has more context and is easy to share, but
the command does not point to it.

**Files to touch.** `crates/rollover-report/src/lib.rs` (`explain`, called by the
`explain` command in `crates/rollover-cli/src/main.rs`; the anchor of `## RO-ABI-001`
in `docs/rule-reference.md` is `#ro-abi-001`), `crates/rollover-cli/tests/cli.rs`.

**Acceptance.**
- `rollover explain RO-ABI-001` ends with a line
  `More: https://github.com/jainprateek0603/Rollover/blob/main/docs/rule-reference.md#<anchor>`
  where the anchor exists in the rendered Markdown (a test checks, for every rule, that
  `docs/rule-reference.md` has the matching `## <ID>` heading).
- `docs/rule-reference.md` itself is unchanged (it is generated from the same rule
  metadata and must not link to itself).
