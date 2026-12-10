#!/usr/bin/env python3
"""M4 spike (docs/SPIKE-QEMU-TIME.md): which guest time paths of qemu-user does the
host-side shim (shim/rollover-timeshim.c) reach?

For every installed arm, i386 and mips toolchain and each of its flag sets, builds
corpus/spike/timepaths.c statically, then runs it under the host's dynamically linked
qemu-<arch> inside a bubblewrap sandbox (no capabilities: guest attempts to set the
clock can never reach the host clock) in three modes:

  plain     no shim (baseline: what QEMU does by itself)
  pre2038   shim, virtual time 2038-01-01T00:00:00Z (2145916800)
  post2038  shim, virtual time 2038-01-19T03:14:30Z (2147483670)

Each line the probe prints is classified against the virtual time and written to
corpus/out/spike/results.json and a Markdown table (results.md). Standard library only.

Usage: python3 corpus/spike/run.py [TOOLCHAIN ...]
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import build  # noqa: E402
import matrix  # noqa: E402

OUT = matrix.OUT / "spike"
SHIM_SRC = matrix.ROOT / "shim" / "rollover-timeshim.c"
MODES = {"plain": None, "pre2038": 2145916800, "post2038": 2147483670}
QEMU = {"arm": "qemu-arm", "i386": "qemu-i386"}
ARCHES = ("arm", "i386", "mips-o32")


def qemu_for(tc, exe):
    if tc["abi"] == "mips-o32":
        # EI_DATA: 1 little endian, 2 big endian
        return "qemu-mipsel" if exe.read_bytes()[5] == 1 else "qemu-mips"
    return QEMU[tc["abi"]]


def bwrap(work, argv, env):
    cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
           "--uid", "65534", "--gid", "65534", "--cap-drop", "ALL",
           "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev",
           "--tmpfs", "/tmp", "--ro-bind", str(work), "/s", "--clearenv"]
    for name in ("bin", "sbin", "lib", "lib32", "lib64"):
        p = Path("/") / name
        if p.is_symlink():
            cmd += ["--symlink", os.readlink(p), str(p)]
        elif p.is_dir():
            cmd += ["--ro-bind", str(p), str(p)]
    for k, v in env.items():
        cmd += ["--setenv", k, v]
    return subprocess.run(cmd + ["--"] + argv, capture_output=True, text=True, timeout=120)


def classify(name, value, at):
    """Return a short verdict for one probe line."""
    if name.startswith("abs_"):
        return value
    if name.startswith(("set_", "slew_")):
        return "ok" if value.split()[0].endswith("=0") or "r=5" in value or "r=0" in value else value
    try:
        v = int(value.split()[0])
    except ValueError:
        return value
    if name in ("file_explicit",):
        return "stored" if v == 2147483700 else f"wrapped ({v})"
    if name.startswith("after_"):
        return "virtual" if abs(v - {"after_settimeofday": 2000000000,
                                     "after_clock_settime": 2100000000,
                                     "after_adjtimex": 2100001000}[name]) <= 5 else f"host ({v})"
    if name == "sizeof_time_t":
        return str(v)
    if at is None:
        return "host"
    if abs(v - at) <= 30:
        return "virtual"
    if abs(v - (at - 2**32)) <= 30:
        return "truncated"
    return f"host ({v})"


def main(argv):
    abis = matrix.load_abis()
    wanted = set(argv)
    OUT.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="spike-", dir=OUT))
    subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-o", str(work / "timeshim.so"),
                    str(SHIM_SRC), "-ldl"], check=True)
    qemu_version = subprocess.run(["qemu-arm", "--version"], capture_output=True,
                                  text=True).stdout.splitlines()[0]
    results = {"qemu": qemu_version, "runs": []}
    for tc in matrix.load_toolchains():
        if tc["abi"] not in ARCHES or (wanted and tc["name"] not in wanted):
            continue
        tools = build.find_tools(tc)
        if tools is None or not tc.get("static", False):
            continue
        cc = tools[0]
        for fs in matrix.flagsets(tc, abis):
            exe = work / f"{tc['name']}-{fs}"
            r = subprocess.run([cc, "-O1", "-static", *matrix.FLAGSETS[fs], "-o", str(exe),
                                str(HERE / "timepaths.c"), "-lpthread"],
                               capture_output=True, text=True)
            if r.returncode != 0:
                print(f"{exe.name}: build failed\n{r.stderr}", file=sys.stderr)
                continue
            qemu = qemu_for(tc, exe)
            for mode, at in MODES.items():
                env = {"PATH": "/usr/bin:/bin"}
                argv_ = [qemu]
                if at is not None:
                    env.update({"LD_PRELOAD": "/s/timeshim.so", "ROLLOVER_TIME_AT": str(at)})
                    argv_ += ["-U", "LD_PRELOAD", "-U", "ROLLOVER_TIME_AT"]
                p = bwrap(work, argv_ + [f"/s/{exe.name}", "--set"], env)
                lines = {}
                for line in p.stdout.splitlines():
                    name, _, value = line.partition(" ")
                    lines[name] = {"raw": value, "verdict": classify(name, value, at)}
                results["runs"].append({
                    "toolchain": tc["name"], "flagset": fs, "qemu": qemu, "mode": mode,
                    "time_bits": matrix.time_bits(tc, abis, fs), "exit": p.returncode,
                    "stderr": p.stderr[-2000:], "lines": lines})
                print(f"{tc['name']:32} {fs:8} {mode:9} exit={p.returncode} "
                      f"lines={len(lines)}")
    shutil.rmtree(work)
    (OUT / "results.json").write_text(json.dumps(results, indent=1, sort_keys=True) + "\n")
    (OUT / "results.md").write_text(table(results))
    print(f"wrote {OUT / 'results.json'} and {OUT / 'results.md'}")


def table(results):
    names = []
    for run in results["runs"]:
        for n in run["lines"]:
            if n not in names:
                names.append(n)
    out = [f"QEMU: {results['qemu']}", ""]
    for mode in MODES:
        runs = [r for r in results["runs"] if r["mode"] == mode]
        if not runs:
            continue
        out.append(f"### Mode `{mode}`\n")
        head = ["path"] + [f"{r['toolchain'].replace('bootlin-', '').replace('ubuntu-', '')}"
                           f" {r['flagset']} (t{r['time_bits']})" for r in runs]
        out.append("| " + " | ".join(head) + " |")
        out.append("|" + "---|" * len(head))
        for n in names:
            cells = [r["lines"].get(n, {}).get("verdict", "-") for r in runs]
            out.append(f"| `{n}` | " + " | ".join(cells) + " |")
        out.append("")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    main(sys.argv[1:])
