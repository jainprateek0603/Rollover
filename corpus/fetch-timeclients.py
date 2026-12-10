#!/usr/bin/env python3
"""Download real NTP and GPS time clients for the M5 evaluation (corpus/evaluate-heuristics.py).

Ubuntu 24.04 (noble) armhf packages, pinned by version and SHA-256 as listed in the
archive's Packages index on 2026-12-10. Each .deb is checked, unpacked with
`dpkg-deb -x` into a fresh directory, and the listed files are copied to their package
paths under corpus/out/timeclients/<package>/, so each directory is a small root file
system for `rollover scan` (one per package: ntpsec and OpenNTPD both install
usr/sbin/ntpd). Nothing is committed.

| Package | File | What the evaluation expects |
|---|---|---|
| chrony 4.5 | usr/sbin/chronyd | no RO-NTP-002 (era handling known, data/timeline.toml) |
| ntpsec 1.2.2 | usr/sbin/ntpd | RO-GPS-001 (NMEA reference clock string) |
| gpsd 3.25 | usr/sbin/gpsd | RO-GPS-001 (path) |
| linuxptp 4.0 | usr/sbin/ts2phc | RO-GPS-001 (path) |
| systemd-timesyncd 255.4 | usr/lib/systemd/systemd-timesyncd | RO-NTP-002, Medium (no era handling) |
| openntpd 6.2p3 | usr/sbin/ntpctl (= usr/sbin/ntpd) | no RO-NTP-002 (era handling known) |

Usage: python3 corpus/fetch-timeclients.py
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "out" / "timeclients"
PORTS = "http://ports.ubuntu.com/ubuntu-ports/"

# name: (pool path, sha256, files to copy)
PACKAGES = {
    "chrony": ("pool/main/c/chrony/chrony_4.5-1ubuntu4_armhf.deb",
               "517b87bdd9c6206b30c6467814dd03370b95a29329633e7ed4ef2d649001e2c6",
               ["usr/sbin/chronyd"]),
    "ntpsec": ("pool/universe/n/ntpsec/ntpsec_1.2.2+dfsg1-4build2_armhf.deb",
               "ebc600adb57a786d3124636af3d9dc1917ede8e8060b85d89d02f750a784af8f",
               ["usr/sbin/ntpd"]),
    "gpsd": ("pool/main/g/gpsd/gpsd_3.25-3ubuntu3_armhf.deb",
             "9dfc86de1b374c8fc9eea1e8901a3f19271e252e81ab1936b3b1bb6e469535ce",
             ["usr/sbin/gpsd"]),
    "linuxptp": ("pool/universe/l/linuxptp/linuxptp_4.0-1ubuntu1_armhf.deb",
                 "7e0bc48b93ac91136fbefad76e26565164b8d6cf204b574c883abd214ed444f6",
                 ["usr/sbin/ts2phc", "usr/sbin/ptp4l"]),
    "systemd-timesyncd": ("pool/main/s/systemd/systemd-timesyncd_255.4-1ubuntu8_armhf.deb",
                          "6d86be94881a1af34da4c612d88715682d97a38735f0647ceb9b0b1b8c6443c5",
                          ["usr/lib/systemd/systemd-timesyncd"]),
    "openntpd": ("pool/universe/o/openntpd/openntpd_6.2p3-4.2_armhf.deb",
                 "b6e3b8b74dc310de7ac9b0862f7748554bee283b4df2e69c6fc4a75b7b2b8d4d",
                 ["usr/sbin/ntpctl"]),
}


def main():
    for name, (pool, sha, files) in PACKAGES.items():
        root = OUT / name
        if all((root / f).exists() for f in files):
            print(f"{name}: present")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            deb = Path(tmp) / "p.deb"
            with urllib.request.urlopen(PORTS + pool, timeout=120) as r:
                deb.write_bytes(r.read())
            got = hashlib.sha256(deb.read_bytes()).hexdigest()
            if got != sha:
                sys.exit(f"{name}: SHA-256 mismatch: {got} != {sha}")
            x = Path(tmp) / "x"
            x.mkdir()
            subprocess.run(["dpkg-deb", "-x", str(deb), str(x)], check=True)
            for f in files:
                src = x / f
                if not src.is_file() or src.is_symlink():
                    sys.exit(f"{name}: {f} missing from the package")
                dst = root / f
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            if name == "openntpd":
                # The package installs ntpd as a hard link to ntpctl.
                os.link(root / "usr/sbin/ntpctl", root / "usr/sbin/ntpd")
        print(f"{name}: ok ({sha})")


if __name__ == "__main__":
    main()
