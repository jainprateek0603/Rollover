#!/usr/bin/env python3
"""Download real BusyBox binaries for the M4 evaluation (corpus/evaluate-dynamic.py).

Ubuntu's statically linked `busybox-static` packages for armhf and i386, pinned by
version and SHA-256 (as listed in the archive's signed Packages index on 2026-12-10).
Each .deb is checked, unpacked with `dpkg-deb -x` into a fresh directory, and the
`busybox` binary is copied to corpus/out/busybox/<name>/busybox. Nothing is committed.

| Name | Release | Arch | time_t |
|---|---|---|---|
| jammy-armhf | Ubuntu 22.04, BusyBox 1.30.1 | armhf | 32-bit (before Ubuntu's 64-bit time_t transition) |
| noble-armhf | Ubuntu 24.04, BusyBox 1.36.1 | armhf | 64-bit (after the transition) |
| jammy-i386 | Ubuntu 22.04, BusyBox 1.30.1 | i386 | 32-bit |
| noble-i386 | Ubuntu 24.04, BusyBox 1.36.1 | i386 | 32-bit (i386 kept 32-bit time_t) |

Usage: python3 corpus/fetch-busybox.py
"""
import hashlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "out" / "busybox"

PACKAGES = {
    "jammy-armhf": ("http://ports.ubuntu.com/ubuntu-ports/pool/main/b/busybox/busybox-static_1.30.1-7ubuntu3_armhf.deb",
                    "2640912ceb8668d8e3db6dbbbe11b8a3c0aed0db8da79f10dfc0a6c9496071d5", 32),
    "noble-armhf": ("http://ports.ubuntu.com/ubuntu-ports/pool/main/b/busybox/busybox-static_1.36.1-6ubuntu3_armhf.deb",
                    "fdcc7a041fa4c652aa8914bf79559703ea226f8516e63279e85b8a0dfc4aac76", 64),
    "jammy-i386": ("http://archive.ubuntu.com/ubuntu/pool/main/b/busybox/busybox-static_1.30.1-7ubuntu3_i386.deb",
                   "f0ad9c029a925b7128d8d59c116f88a8907c65bc6cfe476adcb60d67c0e6c79a", 32),
    "noble-i386": ("http://archive.ubuntu.com/ubuntu/pool/main/b/busybox/busybox-static_1.36.1-6ubuntu3_i386.deb",
                   "490e003b198a43f251387b86ebde6c607ca1477169fd15fc0a222ded7b48ba95", 32),
}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, (url, sha, _) in PACKAGES.items():
        dst = OUT / name / "busybox"
        if dst.exists():
            print(f"{name}: present")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            deb = Path(tmp) / "p.deb"
            with urllib.request.urlopen(url, timeout=120) as r:
                deb.write_bytes(r.read())
            got = hashlib.sha256(deb.read_bytes()).hexdigest()
            if got != sha:
                sys.exit(f"{name}: SHA-256 mismatch: {got} != {sha}")
            x = Path(tmp) / "x"
            x.mkdir()
            subprocess.run(["dpkg-deb", "-x", str(deb), str(x)], check=True)
            found = [p for p in x.rglob("busybox") if p.is_file() and not p.is_symlink()]
            if len(found) != 1:
                sys.exit(f"{name}: expected one busybox binary, found {found}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(found[0], dst)
        print(f"{name}: ok ({sha})")


if __name__ == "__main__":
    main()
