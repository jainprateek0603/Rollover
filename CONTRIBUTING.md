# Contributing to Rollover

Thank you for helping. Rollover finds 2036/2038/2106 time problems in firmware without
source code, so the most valuable contributions are **real-world evidence**: a firmware
image or root file system where Rollover is wrong (a false positive, a missed finding,
an `unknown` that should be decided), and rules or knowledge-base entries backed by a
source.

Good places to start: issues labelled
[`good first issue`](https://github.com/jainprateek0603/Rollover/labels/good%20first%20issue)
and [docs/good-first-issues.md](docs/good-first-issues.md).

## Ground rules

- Be kind; the [Code of Conduct](CODE_OF_CONDUCT.md) applies everywhere.
- Report security problems privately, not in an issue: see [SECURITY.md](SECURITY.md).
- Analyse and share only firmware you are allowed to. Never attach vendor images to an
  issue; describe them (vendor, model, version, download URL, SHA-256) instead.
- One topic per pull request. Open an issue first for larger changes (a new rule, a new
  input format, a new dependency) so the design can be agreed before you write code.

## Build

Rust 1.85 or later and a C compiler (for the bundled Capstone and the clock shim):

```
cargo build --release --locked        # target/release/rollover
```

The binary package is `rollover` (its sources live in `crates/rollover-cli/`), so
`cargo run -p rollover -- scan <path>` runs it. The crates and their allowed
dependencies are described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) section 6
and checked by `python3 tools/check-deps.py`.

Scanning firmware images (not only directories and ELF files) additionally needs
bubblewrap, `prlimit` and unblob; `rollover confirm` needs qemu-user. See
[docs/USER-GUIDE.md](docs/USER-GUIDE.md) section 1.

## Test

Before you open a pull request, run what CI runs:

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tools/check-deps.py
```

Tests that need bubblewrap, unblob or QEMU skip themselves when the tool is missing; set
`ROLLOVER_REQUIRE_SANDBOX=1` and `ROLLOVER_REQUIRE_UNBLOB=1` to make them fail instead.

If you change a rule, regenerate the generated references and commit them:

```
cargo run -p rollover -- rules --format markdown > docs/rule-reference.md
ROLLOVER_UPDATE_SCHEMA=1 cargo test -p rollover-model   # when report types change
```

## Corpus

The validation corpus cross-compiles probe programs with 18 pinned toolchains and checks
Rollover's answers against known labels. Nothing it builds is committed
(`corpus/out/` is ignored). On Ubuntu 24.04:

```
sudo $(python3 corpus/fetch-toolchains.py --apt)
python3 corpus/fetch-toolchains.py
python3 corpus/build.py
python3 corpus/verify.py
cargo build --release && python3 corpus/evaluate.py
python3 corpus/openwrt.py --require      # real OpenWrt 21.02.7 / 22.03.5 images
```

A change to classification logic should keep `corpus/verify.py` at 0 mismatches and the
acceptance scripts (`evaluate*.py`) passing. Details: [corpus/README.md](corpus/README.md).

**Clock safety.** Never run firmware or cross-compiled probe binaries directly on your
machine (including under `qemu-user` outside the sandbox); a binary that sets the clock
will change your real clock if you run as root. Use `rollover confirm`, which runs them
in a sandbox that forbids setting the host clock.

## Fuzzing

Parsers that read untrusted input have `cargo-fuzz` targets in `fuzz/` (nightly
toolchain, outside the workspace):

```
cargo install cargo-fuzz@0.13.2 --locked
cd fuzz && cargo +nightly fuzz run -O elf_facts -- -max_total_time=600
```

New parsing code should come with a fuzz target or an extension of an existing one.
Crashes found by fuzzing are security bugs: report them as described in
[SECURITY.md](SECURITY.md).

## Commit style

- Imperative, specific subject line of at most about 72 characters; prefix with the
  area when it helps (`Analysis: ...`, `Sandbox watchdog: ...`, `docs: ...`).
- A body that explains *why*, with measurements where relevant (corpus results,
  timings, the firmware a fix was found on).
- Keep commits focused; formatting-only changes go in their own commit.
- Update `CHANGELOG.md` (section "Unreleased") for user-visible changes.

## Licensing of contributions

There is no CLA and no sign-off (DCO) requirement. Unless you explicitly state otherwise,
any contribution intentionally submitted for inclusion in Rollover, as defined in the
Apache-2.0 licence, is dual licensed under the MIT licence and the Apache License,
Version 2.0, without any additional terms or conditions. By opening a pull request you
confirm that you have the right to submit the contribution under these terms.
