#!/usr/bin/env python3
"""M4 acceptance: `rollover confirm` probes give the expected pass/fail on arm, mips and
i386 for each C library / _TIME_BITS combination of the corpus, and on real BusyBox
binaries (docs/PLAN.md M4 "Done when").

For every installed arm, i386 and mips-o32 toolchain and flag set, corpus/dynprobe/
minibox.c is linked statically twice (era-aware NTP client and -DNTP_NAIVE) and staged
as a root with date, touch, stat and ntpd links. `rollover confirm` runs the epoch, clock,
filetime and ntp probes on the first root and the ntp probe on the second. The real
BusyBox binaries from corpus/fetch-busybox.py (if fetched) get epoch, clock and filetime.
Finally one failing probe is merged into a scan with `rollover scan --evidence`.

Expected outcomes follow from the time_t width (matrix.time_bits) and the mechanisms in
docs/SPIKE-QEMU-TIME.md:

  epoch, clock, filetime  pass with 64-bit time_t, fail with 32-bit time_t
  ntp (era-aware client)  pass everywhere (era 1 starts in 2036, before 2038)
  ntp (naive client)      fail with 64-bit time_t (it sets 1900); pass with 32-bit
                          time_t, where the subtraction wraps into era 1 by accident

  Exception: the uClibc-ng 1.0.50 time64 toolchains (Bootlin 2024.05-1, kernel headers
  4.19) pass 64-bit structures to the legacy 32-bit system calls, so clock reads, file
  times and settimeofday are wrong even before 2038. Their control runs fail and the
  clock and filetime probes (and the naive ntp probe, whose settimeofday gets EINVAL)
  are inconclusive.

Writes corpus/out/dynamic/evaluation.json; exits 1 on any mismatch. Standard library
only. Usage: python3 corpus/evaluate-dynamic.py [--rollover PATH] [TOOLCHAIN ...]
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build  # noqa: E402
import matrix  # noqa: E402

OUT = matrix.OUT / "dynamic"
SRC = HERE / "dynprobe" / "minibox.c"
ARCHES = ("arm", "i386", "mips-o32")
APPLETS = ("date", "touch", "stat", "ntpd")
# uClibc-ng 1.0.50 time64 builds whose kernel headers lack the time64 calls.
BROKEN_TIME64 = {"bootlin-armv7-eabihf-uclibc", "bootlin-mips32el-uclibc"}

BUSYBOX = {
    # name: expected epoch, clock, filetime (filetime: the time is stored, but BusyBox
    # 1.36.1 `stat -c %Y` prints it through a 32-bit long on armhf)
    "jammy-armhf": {"epoch": "fail", "clock": "fail", "filetime": "fail"},
    "noble-armhf": {"epoch": "pass", "clock": "pass", "filetime": "fail"},
    "jammy-i386": {"epoch": "fail", "clock": "fail", "filetime": "fail"},
    "noble-i386": {"epoch": "fail", "clock": "fail", "filetime": "fail"},
}


def stage(root, exe):
    if root.exists():
        shutil.rmtree(root)
    (root / "bin").mkdir(parents=True)
    shutil.copy2(exe, root / "bin" / exe.name)
    for a in APPLETS:
        os.symlink(exe.name, root / "bin" / a)


def confirm(rollover, root, probes):
    cmd = [rollover, "confirm", str(root), "--format", "json"]
    for p in probes:
        cmd += ["--probe", p]
    t0 = time.monotonic()
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    took = time.monotonic() - t0
    if r.returncode not in (0, 1):
        raise SystemExit(f"rollover confirm failed on {root} ({r.returncode}): {r.stderr}")
    return json.loads(r.stdout), took


def expect(tc, bits, probe, naive=False):
    broken = tc in BROKEN_TIME64
    if probe == "ntp":
        if naive and bits == 64:
            return "inconclusive" if broken else "fail"
        return "pass"
    if bits == 32:
        return "fail"
    if broken and probe in ("clock", "filetime"):
        return "inconclusive"
    return "pass"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rollover", default=str(matrix.ROOT / "target" / "release" / "rollover"))
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()
    abis = matrix.load_abis()
    OUT.mkdir(parents=True, exist_ok=True)
    rows, mismatches = [], []

    def record(subject, probe, want, res, took):
        got = res["outcome"]
        row = {"subject": subject, "probe": probe, "expected": want, "got": got,
               "observed": res["observed"], "detail": res["detail"], "seconds": round(took, 2)}
        rows.append(row)
        mark = "ok" if got == want else "MISMATCH"
        print(f"{subject:44} {probe:9} expected {want:5} got {got:12} {mark}  ({res['observed'][:60]})")
        if got != want:
            mismatches.append(row)

    for tc in matrix.load_toolchains():
        if tc["abi"] not in ARCHES or (args.names and tc["name"] not in args.names):
            continue
        tools = build.find_tools(tc)
        if tools is None or not tc.get("static"):
            continue
        for fs in matrix.flagsets(tc, abis):
            bits = matrix.time_bits(tc, abis, fs)
            for naive in (False, True):
                tag = f"{tc['name']}-{fs}{'-naive' if naive else ''}"
                exe = OUT / "bin" / tag / "minibox"
                exe.parent.mkdir(parents=True, exist_ok=True)
                cmd = [tools[0], "-O1", "-static", *matrix.FLAGSETS[fs], "-o", str(exe), str(SRC)]
                if naive:
                    cmd.insert(1, "-DNTP_NAIVE")
                subprocess.run(cmd, check=True, capture_output=True)
                root = OUT / "roots" / tag
                stage(root, exe)
                probes = ["ntp"] if naive else ["epoch", "clock", "filetime", "ntp"]
                rep, took = confirm(args.rollover, root, probes)
                subject = f"{tc['name']} {fs} (t{bits}){' naive' if naive else ''}"
                for res in rep["probes"]:
                    record(subject, res["probe"], expect(tc["name"], bits, res["probe"], naive),
                           res, took / len(rep["probes"]))

    bb = matrix.OUT / "busybox"
    for name, want in BUSYBOX.items():
        exe = bb / name / "busybox"
        if not exe.exists() or args.names:
            continue
        root = OUT / "roots" / f"busybox-{name}"
        stage(root, exe)
        rep, took = confirm(args.rollover, root, list(want))
        for res in rep["probes"]:
            record(f"busybox {name}", res["probe"], want[res["probe"]], res, took / len(want))

    # Evidence merge: a failing epoch probe becomes RO-DYN-001 in the scan report.
    merge_ok = None
    roots = sorted((OUT / "roots").glob("*-time32")) + sorted((OUT / "roots").glob("bootlin-armv7-eabihf-musl-old-default"))
    if roots:
        root = roots[0]
        ev = OUT / "evidence.json"
        subprocess.run([args.rollover, "confirm", str(root), "--probe", "epoch", "--format",
                        "json", "-o", str(ev)], capture_output=True, timeout=600)
        r = subprocess.run([args.rollover, "scan", str(root), "--format", "json",
                            "--fail-on", "never", "--evidence", str(ev)],
                           capture_output=True, text=True, timeout=600)
        report = json.loads(r.stdout)
        rules = [f["rule"] for f in report["findings"]] + [
            f["rule"] for o in report["objects"] for f in o["findings"]]
        merge_ok = "RO-DYN-001" in rules and bool(report.get("dynamic"))
        print(f"evidence merge on {root.name}: RO-DYN-001 in scan report: {merge_ok}")
        if not merge_ok:
            mismatches.append({"subject": "evidence merge", "probe": "epoch"})

    (OUT / "evaluation.json").write_text(json.dumps(
        {"rows": rows, "mismatches": mismatches, "merge_ok": merge_ok}, indent=1) + "\n")
    print(f"{len(rows)} probe results, {len(mismatches)} mismatches; wrote {OUT / 'evaluation.json'}")
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
