#!/usr/bin/env python3
"""M3 acceptance on real OpenWrt images (docs/PLAN.md M3, docs/STATUS.md open issue 1).

    python3 corpus/openwrt.py [--target armvirt/32] [--old 21.02.7] [--new 22.03.5]
        [--old-target TARGET] [--new-target TARGET]

Downloads the release `sha256sums` of both releases for one 32-bit target from
downloads.openwrt.org, picks the root file system image (`*rootfs-squashfs*`, else
`*squashfs*`) listed there, downloads it into corpus/out/openwrt/ (ignored by git; never
commit these images), checks its SHA-256 against the list and runs
`corpus/evaluate-firmware.py --old OLD --new NEW`.

When downloads.openwrt.org cannot be reached the script prints "skipped" and exits 0,
so it can sit in a job that sometimes runs offline; `--require` makes that an error.
The default target `armvirt/32` (armv7, renamed `armsr/armv7` from 23.05) exists in
both releases; the file names are taken from the sha256sums, not assumed. Across a
rename, give each release its own target (both default to `--target`):

    python3 corpus/openwrt.py --old 22.03.7 --old-target armvirt/32 \
        --new 23.05.5 --new-target armsr/armv7 --require
Standard library only.
"""
import argparse
import hashlib
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matrix  # noqa: E402

BASE = "https://downloads.openwrt.org/releases"
OUT = matrix.OUT / "openwrt"


def fetch(url, dest=None):
    with urllib.request.urlopen(url, timeout=60) as r:
        if dest is None:
            return r.read()
        with open(dest, "wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
    return None


def pick(sums):
    entries = []
    for line in sums.decode().splitlines():
        parts = line.split()
        if len(parts) == 2 and len(parts[0]) == 64:
            entries.append((parts[0], parts[1].lstrip("*")))
    for pattern in ("rootfs-squashfs", "squashfs"):
        hits = sorted(e for e in entries if pattern in e[1])
        if hits:
            return hits[0]
    return None


def get_release(version, target):
    url = f"{BASE}/{version}/targets/{target}"
    sums = fetch(f"{url}/sha256sums")
    chosen = pick(sums)
    if chosen is None:
        sys.exit(f"openwrt.py: no squashfs image listed in {url}/sha256sums")
    digest, name = chosen
    dest = OUT / version / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists() or hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
        print(f"downloading {url}/{name}")
        fetch(f"{url}/{name}", dest)
    have = hashlib.sha256(dest.read_bytes()).hexdigest()
    if have != digest:
        dest.unlink()
        sys.exit(f"openwrt.py: {name}: sha256 {have} does not match the release list {digest}")
    print(f"{dest}: sha256 {digest} matches {url}/sha256sums")
    return dest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="armvirt/32",
                    help="target of both releases (default armvirt/32)")
    ap.add_argument("--old", default="21.02.7")
    ap.add_argument("--new", default="22.03.5")
    ap.add_argument("--old-target", help="target of the old release (default --target)")
    ap.add_argument("--new-target", help="target of the new release (default --target)")
    ap.add_argument("--require", action="store_true",
                    help="fail instead of skipping when the host is unreachable")
    a = ap.parse_args()
    try:
        old = get_release(a.old, a.old_target or a.target)
        new = get_release(a.new, a.new_target or a.target)
    except urllib.error.HTTPError as e:
        sys.exit(f"openwrt.py: {e.url}: HTTP {e.code}")  # reachable, but wrong release/target
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        msg = f"downloads.openwrt.org unreachable ({e})"
        if a.require:
            sys.exit(f"openwrt.py: {msg}")
        print(f"skipped: {msg}")
        return
    r = subprocess.run([sys.executable, str(matrix.CORPUS / "evaluate-firmware.py"),
                        "--old", str(old), "--new", str(new)])
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
