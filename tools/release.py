#!/usr/bin/env python3
"""Build the release artefacts: static (musl) `rollover` binaries, archives, checksums
and build provenance (docs/RELEASING.md).

    python3 tools/release.py                       both targets into dist/
    python3 tools/release.py --target x86_64-unknown-linux-musl
    python3 tools/release.py --verify              build twice, compare the binaries
    python3 tools/release.py --allow-dirty         build from a modified checkout (test)

The build is pinned: Rust RUST_VERSION through rustup, the C compiler for Capstone (and
the linker) from Bootlin's musl toolchains, downloaded once into
target/release-toolchains/ and checked against the SHA-256 values below (the same values
Bootlin publishes next to each tarball). Paths of this machine are removed from the
binaries (--remap-path-prefix, -ffile-prefix-map) and timestamps come from the commit
(SOURCE_DATE_EPOCH), so two builds of one commit give the same bytes.

Output in dist/ (removed first):
    rollover-<version>-<target>.tar.gz   rollover, rollover.1, README.md, CHANGELOG.md,
                                         docs/USER-GUIDE.md, LICENSE-MIT, LICENSE-APACHE
    rollover-<version>-<target>          the bare binary
    SHA256SUMS                           sha256sum format, for every file above
    provenance.json                      inputs and commands of the build

Standard library only. Runs on an x86-64 Linux host with rustup, git, curl or network
access for the toolchain download, and readelf (binutils).
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RUST_VERSION = "1.97.0"
BOOTLIN = "https://toolchains.bootlin.com/downloads/releases/toolchains"

# Rust target -> pinned Bootlin toolchain (stable 2024.05-1: GCC 13.3, musl 1.2.5).
TARGETS = {
    "x86_64-unknown-linux-musl": {
        "toolchain": "x86-64--musl--stable-2024.05-1",
        "url": f"{BOOTLIN}/x86-64/tarballs/x86-64--musl--stable-2024.05-1.tar.xz",
        "sha256": "f3cf417d28e7df95bdab632ff837de66ac03145bd0e1dd78cc89aadfa6e31526",
        "prefix": "x86_64-buildroot-linux-musl",
        "machine": "Advanced Micro Devices X86-64",
        "shim_cc": "x86_64-linux-gnu-gcc",
    },
    "aarch64-unknown-linux-musl": {
        "toolchain": "aarch64--musl--stable-2024.05-1",
        "url": f"{BOOTLIN}/aarch64/tarballs/aarch64--musl--stable-2024.05-1.tar.xz",
        "sha256": "f847da1195325525f3f07eef045ef40c6b48464a37e0f7fea77360dfe0bc1aa1",
        "prefix": "aarch64-buildroot-linux-musl",
        "machine": "AArch64",
        "shim_cc": "aarch64-linux-gnu-gcc",
    },
}

# The clock shim of `rollover confirm` is preloaded into the host's dynamically linked
# qemu-user, so it is a glibc shared object for the target's architecture, built by
# crates/rollover-emu/build.rs with $CC: Ubuntu 24.04's gcc 13 packages (glibc 2.39
# headers; the shim needs glibc >= 2.34 on the host, see docs/RELEASING.md).

# Files packed next to the binary (source path -> path in the archive).
PAYLOAD = [
    ("docs/rollover.1", "rollover.1"),
    ("README.md", "README.md"),
    ("CHANGELOG.md", "CHANGELOG.md"),
    ("docs/USER-GUIDE.md", "docs/USER-GUIDE.md"),
    ("LICENSE-MIT", "LICENSE-MIT"),
    ("LICENSE-APACHE", "LICENSE-APACHE"),
]


def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run(cmd, check=True, **kw)


def out(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def version():
    text = (REPO / "Cargo.toml").read_text()
    m = re.search(r'^\[workspace\.package\][^\[]*?^version = "([^"]+)"', text, re.M | re.S)
    if not m:
        sys.exit("release: no workspace version in Cargo.toml")
    return m.group(1)


def fetch_toolchain(spec):
    base = REPO / "target" / "release-toolchains"
    base.mkdir(parents=True, exist_ok=True)
    tarball = base / f"{spec['toolchain']}.tar.xz"
    if not tarball.exists() or sha256_file(tarball) != spec["sha256"]:
        print(f"downloading {spec['url']}", flush=True)
        tmp = tarball.with_suffix(".part")
        with urllib.request.urlopen(spec["url"], timeout=300) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f)
        tmp.rename(tarball)
    got = sha256_file(tarball)
    if got != spec["sha256"]:
        tarball.unlink()
        sys.exit(f"release: {tarball.name}: SHA-256 {got}, expected {spec['sha256']}")
    root = base / spec["toolchain"]
    gcc = root / "bin" / f"{spec['prefix']}-gcc"
    if not gcc.exists():
        if root.exists():
            shutil.rmtree(root)
        with tarfile.open(tarball) as t:
            members = []
            for m in t.getmembers():
                try:
                    tarfile.data_filter(m, str(base))
                except tarfile.FilterError:
                    continue  # absolute links into the build machine; not used
                members.append(m)
            t.extractall(base, members=members, filter="data")
    if not gcc.exists():
        sys.exit(f"release: {gcc} missing after extraction")
    return root


def check_rust(target):
    try:
        v = out(["rustc", f"+{RUST_VERSION}", "--version"])
    except (subprocess.CalledProcessError, FileNotFoundError):
        sys.exit(
            f"release: Rust {RUST_VERSION} missing: rustup toolchain install {RUST_VERSION}"
            f" --profile minimal && rustup target add --toolchain {RUST_VERSION} {target}"
        )
    targets = out(["rustup", "target", "list", "--installed", "--toolchain", RUST_VERSION])
    if target not in targets.split():
        run(["rustup", "target", "add", "--toolchain", RUST_VERSION, target])
    return v.strip()


def build(target, spec, tc_root, target_dir, epoch):
    triple = target.replace("-", "_")
    gcc = tc_root / "bin" / f"{spec['prefix']}-gcc"
    ar = tc_root / "bin" / f"{spec['prefix']}-ar"
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    maps = [(REPO, "/rollover"), (cargo_home, "/cargo"), (tc_root, "/toolchain")]
    rustflags = ["-C", "target-feature=+crt-static", "-C", "strip=symbols"]
    rustflags += [f"--remap-path-prefix={a}={b}" for a, b in maps]
    cflags = " ".join(f"-ffile-prefix-map={a}={b}" for a, b in maps) + " -O2"
    env = {
        k: v
        for k, v in os.environ.items()
        if not (k.startswith("CARGO_") or k.startswith("RUST") or k in ("CFLAGS", "CC", "AR"))
    }
    env.update(
        {
            "CARGO_HOME": str(cargo_home),
            "SOURCE_DATE_EPOCH": str(epoch),
            "CARGO_TARGET_DIR": str(target_dir),
            f"CC_{triple}": str(gcc),
            f"AR_{triple}": str(ar),
            f"CFLAGS_{triple}": cflags,
            f"CARGO_TARGET_{triple.upper()}_LINKER": str(gcc),
            "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(rustflags),
            "CC": spec["shim_cc"],
            "LC_ALL": "C",
            "TZ": "UTC",
        }
    )
    cmd = [
        "cargo",
        f"+{RUST_VERSION}",
        "build",
        "--release",
        "--locked",
        "--target",
        target,
        "-p",
        "rollover-cli",
    ]
    run(cmd, cwd=REPO, env=env)
    binary = target_dir / target / "release" / "rollover"
    check_static(binary, spec)
    shims = sorted((target_dir / target / "release" / "build").glob("rollover-emu-*/out/rollover-timeshim.so"))
    shims = [s for s in shims if s.stat().st_size > 0]
    if not shims:
        sys.exit(f"release: the clock shim was not built (is {spec['shim_cc']} installed?)")
    for shim in shims:
        if spec["machine"] not in out(["readelf", "-h", str(shim)]):
            sys.exit(f"release: {shim}: wrong machine for the clock shim")
    return binary, cmd, rustflags, cflags


def check_static(binary, spec):
    hdr = out(["readelf", "-h", "-l", str(binary)])
    if spec["machine"] not in hdr:
        sys.exit(f"release: {binary}: wrong machine")
    if "INTERP" in hdr or "DYNAMIC" in hdr.split("Section to Segment")[0]:
        # static-pie has a PT_DYNAMIC but no interpreter; plain static has neither
        if "INTERP" in hdr:
            sys.exit(f"release: {binary} is dynamically linked")


def archive(dest, binary, epoch, name):
    """A tar.gz with fixed order, owners, modes and timestamps."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        entries = [(binary, "rollover", 0o755)] + [
            (REPO / src, dst, 0o644) for src, dst in PAYLOAD
        ]
        dirs = sorted({str(Path(d).parent) for _, d, _ in entries if "/" in d})
        for d in dirs:
            ti = tarfile.TarInfo(f"{name}/{d}")
            ti.type, ti.mode, ti.mtime = tarfile.DIRTYPE, 0o755, epoch
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            t.addfile(ti)
        for src, dst, mode in sorted(entries, key=lambda e: e[1]):
            data = Path(src).read_bytes()
            ti = tarfile.TarInfo(f"{name}/{dst}")
            ti.size, ti.mode, ti.mtime = len(data), mode, epoch
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            t.addfile(ti, io.BytesIO(data))
    with open(dest, "wb") as f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0, compresslevel=9) as g:
            g.write(buf.getvalue())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", action="append", choices=sorted(TARGETS))
    ap.add_argument("--out", default=str(REPO / "dist"))
    ap.add_argument("--verify", action="store_true", help="build twice and compare")
    ap.add_argument("--allow-dirty", action="store_true")
    args = ap.parse_args()
    targets = args.target or list(TARGETS)

    if platform.system() != "Linux" or platform.machine() != "x86_64":
        sys.exit("release: run on an x86-64 Linux host")
    dirty = out(["git", "status", "--porcelain", "--untracked-files=no"], cwd=REPO).strip()
    if dirty and not args.allow_dirty:
        sys.exit("release: the checkout has uncommitted changes (--allow-dirty to test)")
    commit = out(["git", "rev-parse", "HEAD"], cwd=REPO).strip()
    epoch = int(out(["git", "log", "-1", "--format=%ct", "HEAD"], cwd=REPO).strip())
    ver = version()
    for src, _ in PAYLOAD:
        if not (REPO / src).exists():
            sys.exit(f"release: {src} missing")

    dist = Path(args.out).resolve()
    if dist.exists():
        shutil.rmtree(dist)
    dist.mkdir(parents=True)
    provenance = {
        "name": "rollover",
        "version": ver,
        "source": {
            "repository": "https://github.com/jainprateek0603/rollover",
            "commit": commit,
            "dirty": bool(dirty),
            "source_date_epoch": epoch,
            "cargo_lock_sha256": sha256_file(REPO / "Cargo.lock"),
        },
        "builder": {
            "script": "tools/release.py",
            "host": f"{platform.system()} {platform.machine()}",
            "cargo": out(["cargo", f"+{RUST_VERSION}", "--version"]).strip(),
        },
        "artifacts": [],
    }
    sums = []
    # Always from scratch: no build product of an earlier run can end up in the binary.
    for d in ("release-build", "release-build-verify"):
        if (REPO / "target" / d).exists():
            shutil.rmtree(REPO / "target" / d)
    for target in targets:
        spec = TARGETS[target]
        rustc = check_rust(target)
        provenance["builder"]["rustc"] = rustc
        tc = fetch_toolchain(spec)
        tdir = REPO / "target" / "release-build"
        binary, cmd, rustflags, cflags = build(target, spec, tc, tdir, epoch)
        if args.verify:
            # A second build from scratch in another directory must give the same bytes.
            tdir2 = REPO / "target" / "release-build-verify"
            if tdir2.exists():
                shutil.rmtree(tdir2)
            b2, *_ = build(target, spec, tc, tdir2, epoch)
            h1, h2 = sha256_file(binary), sha256_file(b2)
            if h1 != h2:
                sys.exit(f"release: {target}: builds differ ({h1} vs {h2})")
            print(f"{target}: two builds identical ({h1})")
        name = f"rollover-{ver}-{target}"
        bare = dist / name
        shutil.copyfile(binary, bare)
        bare.chmod(0o755)
        tgz = dist / f"{name}.tar.gz"
        archive(tgz, binary, epoch, name)
        for f in (tgz, bare):
            sums.append(f"{sha256_file(f)}  {f.name}")
        provenance["artifacts"].append(
            {
                "target": target,
                "binary": {"name": bare.name, "sha256": sha256_file(bare)},
                "archive": {"name": tgz.name, "sha256": sha256_file(tgz)},
                "c_toolchain": {
                    "name": spec["toolchain"],
                    "url": spec["url"],
                    "sha256": spec["sha256"],
                },
                "shim_compiler": out([spec["shim_cc"], "--version"]).splitlines()[0],
                "command": " ".join(cmd),
                "rustflags": rustflags,
                "cflags": cflags,
                "reproducibility_checked": args.verify,
            }
        )
    (dist / "SHA256SUMS").write_text("\n".join(sorted(sums, key=lambda s: s[66:])) + "\n")
    (dist / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print(f"release: artefacts in {dist}")
    print((dist / "SHA256SUMS").read_text(), end="")


if __name__ == "__main__":
    main()
