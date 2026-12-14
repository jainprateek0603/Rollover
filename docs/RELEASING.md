# Releasing Rollover

The release is built by one script, `tools/release.py`, from a tagged commit of `main`.
It produces statically linked (musl) `rollover` binaries for x86-64 and AArch64 Linux,
archives, SHA-256 checksums and a provenance record. Nothing is published automatically:
the steps that publish (tag, GitHub release, crates.io) are manual and listed below.

## 1. Build host

An x86-64 Linux host (the script refuses others), tested on Ubuntu 24.04:

```
sudo apt-get install -y git curl xz-utils binutils gcc=4:13.2.0-7ubuntu1 \
    gcc-aarch64-linux-gnu=4:13.2.0-7ubuntu1
rustup toolchain install 1.97.0 --profile minimal
rustup target add --toolchain 1.97.0 x86_64-unknown-linux-musl aarch64-unknown-linux-musl
```

What is pinned, and where:

| Input | Pin |
|---|---|
| Rust | 1.97.0 (`RUST_VERSION` in `tools/release.py`) |
| Rust dependencies | `Cargo.lock`, `cargo build --locked` |
| C compiler and linker for Capstone and the binary | Bootlin `x86-64--musl--stable-2024.05-1` and `aarch64--musl--stable-2024.05-1` (GCC 13.3, musl 1.2.5), SHA-256 in `tools/release.py`, equal to the `.sha256` files Bootlin publishes |
| Clock shim of `confirm` (a glibc shared object preloaded into the host's qemu-user) | Ubuntu 24.04 `gcc` / `gcc-aarch64-linux-gnu` 4:13.2.0-7ubuntu1 (glibc 2.39 headers); the shim needs glibc >= 2.34 on the machine that runs `confirm` |
| Timestamps | `SOURCE_DATE_EPOCH` = commit time; archive entries with fixed owner, mode, order and time; gzip header time 0 |
| Paths | `--remap-path-prefix` and `-ffile-prefix-map` for the checkout, `$CARGO_HOME` and the toolchain |

## 2. Checklist

1. **Main is green.** Every job of `.github/workflows/ci.yml` passes on GitHub Actions
   for the commit to be tagged (fmt, clippy, test, msrv, deny, audit, corpus, unpack,
   confirm, heuristics, kb-reproducible, perf, fuzz). If Actions cannot run, run every
   job locally and record the results in `docs/STATUS.md`, as was done for 1.0.0.
2. **Fuzzing.** Each target of `fuzz/` has run for one hour without a crash on the
   release commit's parsers (`docs/SECURITY-REVIEW.md` section 4 records the last runs).
3. **Advisories.** `cargo deny --locked check advisories bans licenses sources` and
   `cargo audit --deny warnings` pass. Check Capstone's own advisories
   (https://github.com/capstone-engine/capstone/security/advisories) against the version
   bundled by `capstone-sys` (`CS_VERSION_*` in its `capstone.h`); see SECURITY-REVIEW
   SR-04.
4. **Version.** `version` in `[workspace.package]` of `Cargo.toml`, the exact `=<v>`
   requirements of the internal crates in `[workspace.dependencies]`, `Cargo.lock`
   (`cargo update --workspace`), the `.TH` line of `docs/rollover.1`, `CHANGELOG.md`
   (date the section), `README.md` status, and the release notes `docs/releases/<v>.md`.
   `cargo run -p rollover -- --version` prints it.
5. **Knowledge base.** `python3 tools/kbgen.py -o /tmp/t.toml && diff data/time-symbols.toml /tmp/t.toml`
   and the same for `tools/sysgen.py`; `rollover kb verify`.
6. **Build and verify**, from a clean checkout of the commit to be tagged:

   ```
   python3 tools/release.py --verify
   ```

   It builds both targets twice from scratch (`target/release-build` and
   `target/release-build-verify`) and stops if the two builds differ, then writes
   `dist/`. Run it on a second machine (or in a fresh container) and compare
   `dist/SHA256SUMS`: equal files mean the binaries are reproducible across machines.
7. **Smoke test** the x86-64 binary: `dist/rollover-<v>-x86_64-unknown-linux-musl
   --version`, a scan of a root file system with and without `--isolate`, and
   `confirm --probe epoch` on a corpus root (in its sandbox, as always). Check the
   AArch64 binary on an AArch64 machine (do not run it under qemu-user outside the
   sandbox).
8. **Tag and publish** (owner only):

   ```
   git tag -a v<v> -m "Rollover <v>" && git push origin v<v>
   gh release create v<v> dist/* --title "Rollover <v>" --notes-file <notes>
   ```

   `<notes>` is `docs/releases/<v>.md`: the paste-ready release notes, written and
   committed as part of the release preparation (step 4). They contain the version's
   `CHANGELOG.md` section plus the content of `dist/SHA256SUMS`. Attach `provenance.json`.
9. **crates.io**: see section 5. Publish only after the tag and the GitHub release.

## 3. What the provenance record says

`dist/provenance.json` lists the commit, whether the checkout was modified (a release
must say `false`), `SOURCE_DATE_EPOCH`, the SHA-256 of `Cargo.lock`, the `rustc` and
`cargo` versions, and per target the Bootlin toolchain (URL and SHA-256), the compiler of
the clock shim, the exact `cargo` command, `RUSTFLAGS` and `CFLAGS`, the SHA-256 of the
binary and the archive, and whether the double build was compared. It is a plain record,
not a signed attestation; signing (for example Sigstore or `gh attestation`) is future
work.

## 4. Release contents

```
rollover-<v>-x86_64-unknown-linux-musl.tar.gz    static-pie, x86-64
rollover-<v>-aarch64-unknown-linux-musl.tar.gz   static, AArch64
    rollover-<v>-<target>/rollover               the binary
    rollover-<v>-<target>/rollover.1             manual page
    rollover-<v>-<target>/README.md, CHANGELOG.md, docs/USER-GUIDE.md
    rollover-<v>-<target>/LICENSE-MIT, LICENSE-APACHE
rollover-<v>-<target>                            the bare binaries
SHA256SUMS
provenance.json
```

The binaries embed the knowledge base and need nothing at run time for static analysis;
firmware images need bubblewrap, `prlimit` and unblob, `confirm` needs bubblewrap and
qemu-user (USER-GUIDE.md section 1).

## 5. Publishing to crates.io

`cargo install rollover` installs the binary from crates.io. All twelve crates must be
published, because the binary depends on every library crate. Publication of 1.0.0
started on 2026-12-14, after the GitHub release, from `main`: the packaging metadata was
added after the `v1.0.0` tag and changes package names, metadata and the paths of the
embedded data files, not the analysis.

- The binary package is **`rollover`** (directory `crates/rollover-cli/`, binary name
  `rollover`). The library crates keep their `rollover-*` names and a short README
  (`crates/README.md`) that points to the binary.
- Every crate inherits `publish = true`, licence, repository, homepage and version from
  `[workspace.package]` and has its own description, keywords (at most five) and
  categories.
- Internal dependencies are `path` plus an exact version (`version = "=1.0.0"` in
  `[workspace.dependencies]`), so the published crates always use each other at the same
  version. Bump these together with the workspace version (checklist step 4).
- Files outside a crate's directory are not packaged. The knowledge base
  (`crates/rollover-kb/data/*.toml`) and the clock shim
  (`crates/rollover-emu/shim/rollover-timeshim.c`) are therefore symbolic links to
  `data/` and `shim/`; `cargo package` stores the files they point to. Tests that read
  `docs/`, `schema/` or `rollover.toml.example` are not run from the packaged crates.
- All twelve names were free on crates.io on 2026-12-14, before the first publication
  (`https://crates.io/api/v1/crates/<name>` returned 404 for `rollover` and every
  `rollover-*` name).

**Check** (no upload; builds every crate from its packaged form against the others,
using a temporary local registry):

```
cargo publish --workspace --dry-run --locked
cargo package --list -p rollover-kb     # shows data/*.toml as regular files
```

The dry run passed for all twelve crates on the 1.0.0 metadata commit (Rust 1.97.0).

**Publish order.** A crate can only be published after the crates it depends on.
With Cargo 1.90 or later, one command publishes the workspace in dependency order and
waits for each crate to appear in the index:

```
cargo login                       # token from https://crates.io/settings/tokens
cargo publish --workspace --locked
```

The equivalent manual sequence (each command waits until the crate is available):

```
cargo publish --locked -p rollover-model
cargo publish --locked -p rollover-sandbox
cargo publish --locked -p rollover-fs
cargo publish --locked -p rollover-elf
cargo publish --locked -p rollover-kb
cargo publish --locked -p rollover-image
cargo publish --locked -p rollover-report
cargo publish --locked -p rollover-heur
cargo publish --locked -p rollover-emu
cargo publish --locked -p rollover-analysis
cargo publish --locked -p rollover-unpack
cargo publish --locked -p rollover
```

Before the dependencies exist on crates.io, `cargo publish --dry-run -p <crate>` fails
for every crate except `rollover-model` and `rollover-sandbox` (their dependencies are
not found in the index); use the `--workspace` dry run above, or
`cargo package --no-verify -p <crate>` to inspect a single crate's contents.

**Rate limit.** crates.io limits how fast new crate names can be registered: after a
short burst it accepts only about one new crate every ten minutes, and an upload over
the limit is refused with a message that says when to retry. Twelve new crates
therefore cannot be published in one go, and a workspace publish is likely to stop
part-way.
Continue with the manual sequence above from the first crate that is not yet on
crates.io, waiting as the message says (an already published version cannot be uploaded
again). The limit concerns new names, so it matters mainly for the first publication.

A published version cannot be replaced, only yanked: if a crate fails half-way, fix the
problem, bump the patch version of the whole workspace and publish all crates again.

**After publishing**: check `cargo install rollover --locked` in a clean container (it
needs a C compiler for Capstone and the clock shim), add the crates.io badge
(`https://img.shields.io/crates/v/rollover`) to the README and remove "coming soon" from
its install section.

