#!/usr/bin/env python3
"""Build synthetic firmware images for the M3 acceptance test (docs/PLAN.md M3).

    python3 corpus/firmware.py            write corpus/out/firmware/*.bin

The images stand in for OpenWrt 21.02 and 22.03 sysupgrade images of the 32-bit
armv7 target when the real ones cannot be downloaded (docs/STATUS.md says which were
used). Each image has the OpenWrt layout: a legacy uImage with an LZMA-compressed
kernel, padding to 64 KiB, a SquashFS root file system, and a small ext4 data partition.

    openwrt-like-21.02  musl 1.1.24 (Bootlin armv7-eabihf musl 2020.02-2): time32 userland
    openwrt-like-22.03  musl 1.2.5  (Bootlin armv7-eabihf musl 2024.05-1): time64 userland

The root file systems hold the C library and loader from the toolchain sysroot, the
corpus probes (dynamic, stripped) as programs, stand-ins for BusyBox (with the ntpd
applet), gpsd and mke2fs built from corpus/firmware/*.c (they reproduce the version
strings Rollover reads, nothing else), /etc/openwrt_release and /etc/os-release, and a
zoneinfo directory (TZif version 1 in the old image, version 2 in the new one). The
kernel is not a kernel: an LZMA stream holding a Linux version banner in OpenWrt's
format. Component and kernel versions are chosen to exercise the rules, they are not
claims about OpenWrt releases.

Needs: the two Bootlin toolchains (corpus/fetch-toolchains.py), the corpus built for
them (corpus/build.py), mksquashfs, mkimage (u-boot-tools), xz and mkfs.ext4.
Standard library only.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build  # noqa: E402
import matrix  # noqa: E402

OUT = matrix.OUT / "firmware"
SRC = matrix.CORPUS / "firmware"
PROBES = ["wallclock", "deadline", "convert", "filetime", "interval", "abionly", "dlsym",
          "none", "utmp"]

IMAGES = [
    {
        "name": "openwrt-like-21.02",
        "toolchain": "bootlin-armv7-eabihf-musl-old",
        "release": "21.02.7",
        "kernel": "5.4.238",
        "gcc": "8.4.0 r16325-88151b8303",
        "busybox": "1.33.2",
        "gpsd": "3.22",
        "e2fsprogs": "1.45.6",
        "tzif": 1,
        "data_inode": 128,
    },
    {
        "name": "openwrt-like-22.03",
        "toolchain": "bootlin-armv7-eabihf-musl",
        "release": "22.03.5",
        "kernel": "5.10.176",
        "gcc": "11.2.0 r20134-5f15225c1e",
        "busybox": "1.35.0",
        "gpsd": "3.23.1",
        "e2fsprogs": "1.46.5",
        "tzif": 2,
        "data_inode": 256,
    },
]


def run(cmd, **kw):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)
    if r.returncode != 0:
        sys.exit(f"firmware.py: {' '.join(map(str, cmd))} failed:\n{r.stderr.strip()}")
    return r.stdout


def tzif(version):
    """A minimal TZif file for UTC: version 1 (32-bit data only) or 2 (with the 64-bit
    block and a POSIX TZ footer)."""
    def block():
        # isutcnt isstdcnt leapcnt timecnt typecnt charcnt, then one ttinfo and "UTC\0"
        counts = struct.pack(">6l", 0, 0, 0, 0, 1, 4)
        return counts + struct.pack(">lBB", 0, 0, 0) + b"UTC\0"
    v = b"\0" if version == 1 else b"2"
    head = b"TZif" + v + b"\0" * 15
    data = head + block()
    if version >= 2:
        data += head + block() + b"\nUTC0\n"
    return data


def kernel_blob(img):
    banner = (
        f"Linux version {img['kernel']} (builder@buildhost) "
        f"(arm-openwrt-linux-muslgnueabi-gcc (OpenWrt GCC {img['gcc']}) "
        f"{img['gcc'].split()[0]}, GNU ld (GNU Binutils) 2.37) #0 SMP Thu Apr 27 20:28:15 2023\n"
    ).encode()
    # Some incompressible-looking filler so the stream is not trivially small.
    filler = hashlib.sha256(img["name"].encode()).digest() * 2048
    return b"\0" * 64 + banner + b"\0" + filler


def compile_standin(tools, src, out, defines):
    cc, _, strip = tools
    run([cc, "-O2", *[f"-D{k}=\"{v}\"" for k, v in defines.items()], "-o", out, src])
    run([strip, out])


def rootfs(img, tc, tools, root):
    cc = tools[0]
    sysroot = Path(run([cc, "-print-sysroot"]).strip())
    for d in ["bin", "sbin", "lib", "etc", "usr/bin", "usr/sbin", "usr/lib", "tmp",
              "usr/share/zoneinfo/Etc"]:
        (root / d).mkdir(parents=True, exist_ok=True)
    shutil.copy2(sysroot / "lib" / "libc.so", root / "lib" / "libc.so")
    os.symlink("libc.so", root / "lib" / "ld-musl-armhf.so.1")
    if (sysroot / "lib" / "libgcc_s.so.1").exists():
        shutil.copy2(sysroot / "lib" / "libgcc_s.so.1", root / "lib" / "libgcc_s.so.1")
    variant = matrix.OUT / tc["name"] / "default-dynamic-strip"
    for p in PROBES:
        src = variant / p
        if not src.exists():
            sys.exit(f"firmware.py: {src} missing; run corpus/build.py {tc['name']}")
        shutil.copy2(src, root / "usr" / "bin" / p)
    compile_standin(tools, SRC / "busybox.c", root / "bin" / "busybox", {"BB_VER": img["busybox"]})
    for name, target in [("bin/sh", "busybox"), ("bin/ls", "busybox"), ("bin/date", "busybox"),
                         ("usr/sbin/ntpd", "../../bin/busybox")]:
        os.symlink(target, root / name)
    compile_standin(tools, SRC / "gpsd.c", root / "usr" / "sbin" / "gpsd",
                    {"GPSD_VERSION": img["gpsd"]})
    compile_standin(tools, SRC / "mke2fs.c", root / "usr" / "sbin" / "mke2fs",
                    {"E2FSPROGS_VERSION": img["e2fsprogs"]})
    os.symlink("mke2fs", root / "usr" / "sbin" / "mkfs.ext4")
    rel = img["release"]
    (root / "etc" / "openwrt_release").write_text(
        f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{rel}'\nDISTRIB_TARGET='armvirt/32'\n"
        f"DISTRIB_ARCH='arm_cortex-a15_neon-vfpv4'\nDISTRIB_DESCRIPTION='OpenWrt {rel} (synthetic test image)'\n")
    (root / "etc" / "os-release").write_text(
        f'NAME="OpenWrt"\nVERSION="{rel}"\nID="openwrt"\nVERSION_ID="{rel}"\n'
        f'PRETTY_NAME="OpenWrt {rel} (synthetic test image)"\n')
    for z in ["UTC", "Etc/UTC"]:
        (root / "usr" / "share" / "zoneinfo" / z).write_bytes(tzif(img["tzif"]))


def build_image(img, tcs, work):
    tc = tcs[img["toolchain"]]
    tools = build.find_tools(tc)
    root = work / "root"
    rootfs(img, tc, tools, root)
    sq = work / "root.squashfs"
    run(["mksquashfs", root, sq, "-comp", "xz", "-noappend", "-quiet", "-no-progress",
         "-all-root", "-mkfs-time", "1682000000", "-all-time", "1682000000"])
    raw = work / "kernel.bin"
    raw.write_bytes(kernel_blob(img))
    lz = work / "kernel.lzma"
    with open(lz, "wb") as f:
        subprocess.run(["xz", "--format=lzma", "-9", "-c", str(raw)], stdout=f, check=True)
    uimage = work / "uImage"
    run(["mkimage", "-A", "arm", "-O", "linux", "-T", "kernel", "-C", "lzma", "-a", "0x8000",
         "-e", "0x8000", "-n", f"ARM OpenWrt Linux-{img['kernel']}", "-d", lz, uimage])
    data = work / "data.ext4"
    with open(data, "wb") as f:
        f.truncate(4 << 20)
    run(["mkfs.ext4", "-q", "-F", "-I", str(img["data_inode"]), "-E",
         "root_owner=0:0", "-U", "00000000-0000-4000-8000-000000000000", data])
    blob = bytearray(uimage.read_bytes())
    blob += b"\xff" * (-len(blob) % 65536)
    blob += sq.read_bytes()
    blob += b"\xff" * (-len(blob) % 65536)
    blob += data.read_bytes()
    out = OUT / f"{img['name']}.bin"
    out.write_bytes(blob)
    return out


def main():
    for tool in ["mksquashfs", "mkimage", "xz", "mkfs.ext4"]:
        if shutil.which(tool) is None and not Path("/usr/sbin", tool).exists():
            sys.exit(f"firmware.py: {tool} not found")
    tcs = {t["name"]: t for t in matrix.load_toolchains()}
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for img in IMAGES:
        with tempfile.TemporaryDirectory() as tmp:
            out = build_image(img, tcs, Path(tmp))
        digest = hashlib.sha256(out.read_bytes()).hexdigest()
        manifest[img["name"]] = {"file": out.name, "sha256": digest, **img}
        print(f"{out}: {out.stat().st_size} bytes, sha256 {digest}")
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
