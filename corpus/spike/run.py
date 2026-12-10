#!/usr/bin/env python3
"""Runs the QEMU time-path spike (docs/SPIKE-QEMU-TIME.md).

    python3 corpus/spike/run.py --shim SHIM.so --out DIR BINARY...

Each BINARY is a build of corpus/spike/timepaths.c for one guest; its architecture
(arm, mips, mipsel, i386) is read from the ELF header. Every run happens inside
bubblewrap (new user namespace, no capabilities), because the probe tries to set the
clock and an unconfined QEMU forwards that to the host kernel.

For each binary three runs are made:
  plain    qemu-<arch> without the shim (host clock)
  shim     qemu-<arch> with LD_PRELOAD=SHIM and ROLLOVER_TIME_AT=2147483670
           (2038-01-19T03:14:30Z, 23 s before the signed 32-bit limit)
  strace   as shim, with qemu's -strace, to see which guest system call served each line

The script writes DIR/<binary>.<run>.txt and DIR/<binary>.shim.log and prints a table:
each probe line with the value seen and a verdict against the virtual clock
(shifted / host / truncated / blocked / expired / ...). Standard library only.
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

VIRTUAL = 2147483670
ARCH = {(40, 1): "arm", (8, 2): "mips", (8, 1): "mipsel", (3, 1): "i386"}


def elf_arch(path):
    with open(path, "rb") as f:
        h = f.read(20)
    if h[:4] != b"\x7fELF":
        raise SystemExit(f"{path}: not ELF")
    data = h[5]
    machine = struct.unpack("<H" if data == 1 else ">H", h[18:20])[0]
    return ARCH[(machine, data)]


def bwrap_cmd(qemu, binary, shim, extra_env, qemu_args):
    cmd = [
        "bwrap", "--unshare-all", "--uid", "65534", "--gid", "65534", "--cap-drop", "ALL",
        "--die-with-parent", "--new-session", "--clearenv",
        "--ro-bind", "/usr", "/usr",
    ]
    for name in ["bin", "sbin", "lib", "lib32", "lib64", "libx32"]:
        p = Path("/") / name
        if p.is_symlink():
            cmd += ["--symlink", os.readlink(p), str(p)]
        elif p.is_dir():
            cmd += ["--ro-bind", str(p), str(p)]
    cmd += ["--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache"]
    cmd += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    cmd += ["--ro-bind", str(binary), "/probe"]
    if shim:
        cmd += ["--ro-bind", str(shim), "/shim.so", "--setenv", "LD_PRELOAD", "/shim.so"]
    for k, v in extra_env.items():
        cmd += ["--setenv", k, v]
    cmd += ["--setenv", "PATH", "/usr/bin:/bin", "--", qemu, "-U", "LD_PRELOAD"]
    cmd += qemu_args + ["/probe"]
    return cmd


def parse(text):
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and not line.startswith(("rollover-shim", "[")):
            out.setdefault(parts[0], parts[1:])
    return out


def verdict(name, vals, host_now, sizeof_t):
    v = vals[0]
    if v in ("blocked", "expired"):
        return v
    if name in ("sizeof_time_t",) or name.startswith(("set_", "slew_")):
        return ""
    if name.startswith("file_explicit"):
        return "stored" if v == "2147483700" else "wrong"
    try:
        n = int(v)
    except ValueError:
        return v
    if abs(n - VIRTUAL) < 120 or (name.startswith("after_") and n >= 1_999_999_000):
        return "shifted"
    if abs(n - host_now) < 120:
        return "host"
    if n < 0 and abs(n + 2**32 - VIRTUAL) < 120:
        return "truncated"
    return "other"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--shim", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("binaries", nargs="+", type=Path)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    if not shutil.which("bwrap"):
        raise SystemExit("bubblewrap is required (the probe sets the clock)")
    rows = []
    for b in a.binaries:
        arch = elf_arch(b)
        qemu = shutil.which(f"qemu-{arch}")
        if not qemu:
            raise SystemExit(f"qemu-{arch} not found")
        res = {}
        for run in ["plain", "shim", "strace"]:
            shim = a.shim.resolve() if run != "plain" else None
            env = {}
            qargs = []
            log_inside = "/tmp/shim.log"
            if run != "plain":
                env = {"ROLLOVER_TIME_AT": str(VIRTUAL), "ROLLOVER_SHIM_LOG": log_inside}
            if run == "strace":
                qargs = ["-strace"]
            cmd = bwrap_cmd(qemu, b.resolve(), shim, env, qargs)
            if run == "shim":
                # Copy the shim log out: run the guest, then cat the log, inside one sandbox.
                cmd = cmd[: cmd.index("--") + 1] + ["/bin/sh", "-c",
                    " ".join(cmd[cmd.index("--") + 1:]) + "; echo '--- shim log'; cat /tmp/shim.log"]
            host_now = int(time.time())
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            text = p.stdout + p.stderr
            (a.out / f"{b.name}.{run}.txt").write_text(text)
            if run == "shim":
                main_part, _, log = text.partition("--- shim log\n")
                (a.out / f"{b.name}.shim.log").write_text(log)
                res[run] = (parse(main_part), host_now)
            elif run == "plain":
                res[run] = (parse(text), host_now)
        shim_vals, now = res["shim"]
        plain_vals, pnow = res["plain"]
        size = shim_vals.get("sizeof_time_t", ["?"])[0]
        for name, vals in shim_vals.items():
            rows.append((b.name, arch, size, name, " ".join(vals),
                         verdict(name, vals, now, size),
                         verdict(name, plain_vals.get(name, ["-"]), pnow, size)
                         if name in plain_vals else "-"))
    w = [max(len(str(r[i])) for r in rows) for i in range(7)]
    hdr = ("binary", "arch", "time_t", "probe", "value (shim)", "shim", "plain")
    print("  ".join(h.ljust(w[i]) for i, h in enumerate(hdr)))
    for r in rows:
        print("  ".join(str(c).ljust(w[i]) for i, c in enumerate(r)))


if __name__ == "__main__":
    sys.exit(main())
