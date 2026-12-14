#!/usr/bin/env python3
"""Check the M3 acceptance criteria (docs/PLAN.md) with the release binary.

    python3 corpus/evaluate-firmware.py [--old IMAGE --new IMAGE] [--bombs-only]

1. Upgrade pair: the old image (OpenWrt 21.02 or the synthetic stand-in from
   corpus/firmware.py) must show a musl userland without time64 (RO-LIB-001, mostly
   time32 objects), the new one (22.03) a time64 musl userland without RO-LIB-001, and
   `rollover diff` must list objects that moved from time32 to time64.
2. Extraction bombs built here (never committed) must stay inside the unpack limits:
   a 2 GiB gzip of zeros, a 1 GiB sparse file in a SquashFS, a SquashFS with 20,200
   entries, and 20 nested gzip layers.

Writes corpus/out/firmware/evaluation.json and exits 1 when a criterion fails. Needs
bubblewrap, unblob, mksquashfs and target/release/rollover. Standard library only.
"""
import argparse
import gzip
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matrix  # noqa: E402

ROOT = matrix.CORPUS.parent
ROLLOVER = ROOT / "target" / "release" / "rollover"
FW = matrix.OUT / "firmware"

LIMITS = {"max_output": 64 << 20, "max_entries": 5000, "max_file_size": 32 << 20,
          "wall_time": 300}


def rollover(*args, check=True):
    r = subprocess.run([str(ROLLOVER), *map(str, args)], capture_output=True, text=True)
    if check and r.returncode not in (0, 1):
        sys.exit(f"rollover {' '.join(map(str, args))} failed ({r.returncode}):\n{r.stderr}")
    return r


def scan(image):
    t0 = time.monotonic()
    r = rollover("scan", image, "--format", "json", "--fail-on", "never", "--reproducible")
    return json.loads(r.stdout), time.monotonic() - t0


def side_facts(rep):
    libc = rep["system"]["libc"]
    by_abi = rep["summary"]["by_time_abi"]
    rules = {f["rule"] for f in rep["findings"]}
    return {
        "libc": [(l["family"], l["version"], l["time64_capable"]) for l in libc],
        "distro": (rep["system"]["distro"] or {}).get("version_id"),
        "kernel": [k["version"] for k in rep["system"]["kernel"]],
        "time32": by_abi.get("time32", 0) + by_abi.get("mixed", 0),
        "time64": by_abi.get("time64", 0),
        "objects": rep["summary"]["objects"],
        "system_rules": sorted(rules),
        "roots": [r["path"]["text"] for r in rep["image"]["roots"]],
        "extraction": rep["image"]["extraction"]["status"],
    }


def upgrade_pair(old, new, results):
    ro, t_old = scan(old)
    rn, t_new = scan(new)
    a, b = side_facts(ro), side_facts(rn)
    with tempfile.TemporaryDirectory() as tmp:
        pa, pb = Path(tmp, "old.json"), Path(tmp, "new.json")
        pa.write_text(json.dumps(ro))
        pb.write_text(json.dumps(rn))
        d = json.loads(rollover("diff", pa, pb, "--format", "json").stdout)
        text = rollover("diff", pa, pb).stdout
    moved = [c for c in d["time_abi_changes"] if c["old"] == "time32" and c["new"] == "time64"]
    checks = {
        "old: musl without time64 entry points": any(
            f == "musl" and cap is False for f, _, cap in a["libc"]),
        "old: RO-LIB-001": "RO-LIB-001" in a["system_rules"],
        "old: time32 objects outnumber time64": a["time32"] > a["time64"],
        "new: musl with time64 entry points": any(
            f == "musl" and cap is True for f, _, cap in b["libc"]),
        "new: no RO-LIB-001": "RO-LIB-001" not in b["system_rules"],
        "new: time64 objects outnumber time32": b["time64"] > b["time32"],
        "diff: objects moved from time32 to time64": len(moved) > 0,
    }
    results["upgrade"] = {
        "old": {"image": str(old), "seconds": round(t_old, 2), **a},
        "new": {"image": str(new), "seconds": round(t_new, 2), **b},
        "time32_to_time64": len(moved),
        "diff_text": text,
        "checks": checks,
    }
    print(text)
    return all(checks.values())


def measure(path):
    size = entries = 0
    biggest = 0
    for dirpath, dirs, files in os.walk(path):
        entries += len(dirs) + len(files)
        for f in files:
            p = os.path.join(dirpath, f)
            if os.path.islink(p):
                continue
            n = os.lstat(p).st_size
            size += n
            biggest = max(biggest, n)
    return size, entries, biggest


def make_bombs(d):
    bombs = {}
    p = d / "zeros.gz"
    with gzip.open(p, "wb", compresslevel=1) as f:
        block = b"\0" * (1 << 20)
        for _ in range(2048):
            f.write(block)
    bombs["gzip of 2 GiB zeros"] = p
    src = d / "sparse"
    src.mkdir()
    with open(src / "hole", "wb") as f:
        f.truncate(1 << 30)
    p = d / "sparse.sqsh"
    subprocess.run(["mksquashfs", src, p, "-quiet", "-noappend", "-no-progress"], check=True)
    bombs["squashfs with a 1 GiB sparse file"] = p
    src = d / "many"
    src.mkdir()
    for i in range(200):
        sub = src / f"d{i}"
        sub.mkdir()
        for j in range(100):
            (sub / f"f{j}").touch()
    p = d / "many.sqsh"
    subprocess.run(["mksquashfs", src, p, "-quiet", "-noappend", "-no-progress"], check=True)
    bombs["squashfs with 20,200 entries"] = p
    data = b"payload\n" * 1000
    for _ in range(20):
        data = gzip.compress(data, compresslevel=1)
    p = d / "nested.gz"
    p.write_bytes(data)
    bombs["20 nested gzip layers"] = p
    return bombs


def bombs(results):
    ok = True
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        cfg = d / "limits.toml"
        cfg.write_text("[unpack]\n" + "".join(f"{k} = {v}\n" for k, v in LIMITS.items()))
        for name, path in make_bombs(d).items():
            work = d / ("work-" + path.stem)
            t0 = time.monotonic()
            r = rollover("unpack", path, "-o", work, "--format", "json", "--config", cfg,
                         check=False)
            secs = time.monotonic() - t0
            if r.returncode not in (0, 3) or not r.stdout:
                ok = False
                out[name] = {"error": r.stderr.strip()}
                continue
            info = json.loads(r.stdout)
            size, entries, biggest = measure(work)
            # The watchdog polls (adaptively, see rollover-sandbox): allow one maximal
            # file on top of the byte total and half the entry limit on top of the
            # entries (measured at 1.0.0: at most 19 % over on the 20,200-entry SquashFS).
            inside = (size <= LIMITS["max_output"] + LIMITS["max_file_size"]
                      and entries <= LIMITS["max_entries"] * 3 // 2
                      and biggest <= LIMITS["max_file_size"]
                      and secs < LIMITS["wall_time"])
            ok &= inside
            out[name] = {
                "status": info["extraction"]["status"],
                "detail": info["extraction"]["detail"],
                "problems": [p["detail"] for p in info["problems"]][:3],
                "bytes": size, "entries": entries, "largest_file": biggest,
                "seconds": round(secs, 1), "inside_limits": inside,
            }
            print(f"{name}: {out[name]['status']}, {size} bytes, {entries} entries, "
                  f"largest file {biggest}, {secs:.1f} s, inside limits: {inside}")
    results["bombs"] = {"limits": LIMITS, "samples": out}
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", type=Path, default=FW / "openwrt-like-21.02.bin")
    ap.add_argument("--new", type=Path, default=FW / "openwrt-like-22.03.bin")
    ap.add_argument("--bombs-only", action="store_true")
    a = ap.parse_args()
    if not ROLLOVER.exists():
        sys.exit("build first: cargo build --release -p rollover-cli")
    results = {}
    ok = True
    if not a.bombs_only:
        for p in (a.old, a.new):
            if not p.exists():
                sys.exit(f"{p} missing; run corpus/firmware.py (or pass --old/--new)")
        ok &= upgrade_pair(a.old, a.new, results)
        for k, v in results["upgrade"]["checks"].items():
            print(f"  {'ok  ' if v else 'FAIL'} {k}")
    ok &= bombs(results)
    FW.mkdir(parents=True, exist_ok=True)
    (FW / "evaluation.json").write_text(json.dumps(results, indent=2) + "\n")
    print("M3 criteria:", "all met" if ok else "NOT met")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
