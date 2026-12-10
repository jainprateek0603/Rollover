#!/usr/bin/env python3
"""Run Rollover on the built Tier 1 corpus and check the M1 and M2 acceptance criteria.

    python3 corpus/evaluate.py [--rollover PATH] [TOOLCHAIN ...]

For each built toolchain a small root file system is staged in corpus/out/rootfs/<name>/:
the toolchain's C library under lib/ (found with `<cc> -print-file-name`, symlink names
kept) and every built probe hard-linked under opt/corpus/<variant>/. `rollover scan
--format json --reproducible` runs on it and each probe's result is compared with
corpus/expected.toml. Criteria (docs/PLAN.md, M1 and M2 "Done when"):

  1. time ABI correct for every dynamic glibc and musl probe
  2. no time32 wall-clock probe ends as no-issue-found
  3. static probes without a runtime are not-analysable
  4. uClibc-ng < 1.0.46: RO-LIB-001 for the root file system and RO-ABI-009 on every
     dynamic probe that imports time functions; uClibc-ng >= 1.0.46 probes are unknown
  5. mixed-ABI libmix pairs detected in both directions: every object labelled with the
     hazard mixed-time-abi-library (the mixmain program of each pair) gets RO-LIB-002
     with a dependency on the libmix.so next to it, found through its $ORIGIN search
     path (DT_RUNPATH or DT_RPATH), and no object outside the pairs gets RO-LIB-002
  6. two runs give byte-identical JSON: a second scan with --jobs 1 must match the first
     (default thread count) byte for byte
  7. the HTML report renders for every root file system with its Content Security Policy
     and without script elements

The scans run with --no-heuristics: these criteria are about the symbol-level engine of
v0.1/v0.2. corpus/evaluate-heuristics.py measures the heuristic stage (v0.5) and checks
that it leaves every dynamic verdict unchanged except those of uClibc-ng >= 1.0.46,
whose library state it decides.

Also reports precision and recall per time-ABI class and the unknown rate over all
objects. Results go to corpus/out/evaluation.json. Exit status 1 if a criterion fails.
Standard library only.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matrix  # noqa: E402
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("build", matrix.CORPUS / "build.py")
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)

LIBC_FILE = {"glibc": "libc.so.6", "musl": "libc.so", "uclibc-ng": "libc.so.0"}
TIME_PROBES = {"wallclock", "deadline", "convert", "filetime", "interval"}


def is_elf(path):
    with open(path, "rb") as f:
        return f.read(4) == b"\x7fELF"


def find_libc(cc, name):
    """The real C library file the compiler links against. `-print-file-name` can name a
    linker script (musl-gcc reports the host's glibc libc.so); the linker trace of a
    trivial link names the file actually used."""
    out = subprocess.run([cc, f"-print-file-name={name}"], capture_output=True,
                         text=True, check=True).stdout.strip()
    p = Path(out)
    if p.is_absolute() and p.exists() and is_elf(p.resolve()):
        return p.resolve()
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "t.c"
        src.write_text("int main(void){return 0;}\n")
        trace = subprocess.run([cc, "-o", str(Path(d) / "t"), str(src), "-Wl,-t"],
                               capture_output=True, text=True, check=True)
    for line in (trace.stdout + trace.stderr).split():
        q = Path(line.strip("()"))
        if q.name in (name, "libc.so") and q.exists() and is_elf(q.resolve()):
            return q.resolve()
    return None


def stage(tc, expected, rootfs):
    """Create rootfs/ with the C library and the probes of one toolchain."""
    if rootfs.exists():
        shutil.rmtree(rootfs)
    lib = rootfs / "lib"
    lib.mkdir(parents=True)
    tools = build.find_tools(tc)
    name = LIBC_FILE[tc["libc"]]
    real = find_libc(tools[0], name)
    if real is None:
        raise SystemExit(f"{tc['name']}: cannot locate the C library {name}")
    shutil.copy2(real, lib / real.name)
    if real.name != name:
        os.symlink(real.name, lib / name)
    for e in expected:
        dst = rootfs / "opt" / "corpus" / e["path"].split("/", 1)[1]
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.link(matrix.OUT / e["path"], dst)
    return f"lib/{real.name}"


def scan(rollover, rootfs, fmt="json", extra=()):
    r = subprocess.run([rollover, "scan", str(rootfs), "--format", fmt, "--reproducible",
                        "--fail-on", "never", "--no-heuristics", *extra], capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"rollover failed on {rootfs}: {r.stderr.decode(errors='replace')}")
    return r.stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rollover", default=str(matrix.ROOT / "target" / "release" / "rollover"))
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()

    with open(matrix.CORPUS / "expected.toml", "rb") as f:
        expected = tomllib.load(f)["object"]
    manifest = json.loads((matrix.OUT / "manifest.json").read_text())
    tcs = {t["name"]: t for t in matrix.load_toolchains()}
    names = args.names or [n for n in tcs if n in manifest]

    failures = defaultdict(list)
    confusion = Counter()  # (expected, got)
    per_tc = {}
    total = unknown = 0
    width_notes = []
    width = Counter()  # agreement of time32/time64 verdicts with the compiled time_t width
    mixed = Counter()  # libmix pairs detected per direction
    reproducible_runs = 0
    for name in names:
        tc = tcs[name]
        exp = [e for e in expected if e["toolchain"] == name
               and e["path"] in manifest.get(name, {}).get("files", {})]
        if not exp:
            continue
        rootfs = matrix.OUT / "rootfs" / name
        libc_path = stage(tc, exp, rootfs)
        raw = scan(args.rollover, rootfs)
        report = json.loads(raw)
        if scan(args.rollover, rootfs, extra=("--jobs", "1")) != raw:
            failures["6-reproducible-json"].append(f"{name}: second run differs")
        reproducible_runs += 1
        html = scan(args.rollover, rootfs, fmt="html").decode()
        if "default-src 'none'" not in html or "<script" in html.lower():
            failures["7-html-report"].append(f"{name}: CSP missing or script element present")
        by_path = {}
        for o in report["objects"]:
            for p in [o["path"]["text"]] + [x["text"] for x in o.get("same_content", [])]:
                by_path[p] = o
        sys_rules = {f["rule"] for f in report["findings"]}
        libc = next((l for l in report["system"]["libc"] if l["path"]["text"] == libc_path), None)
        ok = 0
        for e in exp:
            o = by_path.get("opt/corpus/" + e["path"].split("/", 1)[1])
            if o is None:
                failures["missing"].append(e["path"])
                continue
            total += 1
            got, want = o["time_abi"], e["time_abi"]
            rules = {f["rule"] for f in o["findings"]}
            confusion[(want, got)] += 1
            unknown += got == "unknown"
            if got in ("time32", "time64"):
                width["agree" if int(got[4:]) == e["time_bits"] else "disagree"] += 1
                if int(got[4:]) != e["time_bits"]:
                    width_notes.append(f"{e['path']}: {got}, compiled with {e['time_bits']}-bit time_t")
            ok += got == want
            lib002 = [f for f in o["findings"] if f["rule"] == "RO-LIB-002"]
            if "mixed-time-abi-library" in e["hazards"] and e["path"].endswith("/libmix.so"):
                pass  # the library side imports nothing from the program
            elif "mixed-time-abi-library" in e["hazards"]:
                pair = e["path"].split("/")[-2]  # lib32-main64 or lib64-main32
                lib = "opt/corpus/" + e["path"].split("/", 1)[1].rsplit("/", 1)[0] + "/libmix.so"
                dep_ok = any(ev["kind"] == "dependency" and ev["to"]["text"] == lib
                             and "mix_now" in ev["symbols"]
                             for f in lib002 for ev in f["evidence"])
                # Ubuntu's linker writes DT_RUNPATH, Bootlin's DT_RPATH (no --enable-new-dtags).
                runpath = any(d["found_via"] in ("runpath", "rpath") and d["path"]
                              and d["path"]["text"] == lib
                              for d in (o["link"] or {}).get("dependencies", []))
                if dep_ok and runpath:
                    mixed[pair] += 1
                else:
                    failures["5-libmix-mixed-abi"].append(
                        f"{e['path']}: RO-LIB-002 to {lib} {'found' if dep_ok else 'missing'}, "
                        f"$ORIGIN search path {'resolved' if runpath else 'not resolved'}")
            elif lib002:
                failures["5-libmix-mixed-abi"].append(f"{e['path']}: unexpected RO-LIB-002")
            if e["linking"] == "dynamic" and e["libc"] in ("glibc", "musl") and got != want:
                failures["1-dynamic-glibc-musl-time-abi"].append(f"{e['path']}: {got}, expected {want}")
            if e["probe"] == "wallclock" and e["time_bits"] == 32 and o["status"] == "no-issue-found":
                failures["2-time32-wallclock-no-issue"].append(e["path"])
            if e["linking"] != "dynamic" and o["runtime"] is None and o["status"] != "not-analysable":
                failures["3-static-not-analysable"].append(f"{e['path']}: {o['status']}")
            if e["libc"] == "uclibc-ng" and e["linking"] == "dynamic":
                old = matrix.version_tuple(e["libc_version"]) < (1, 0, 46)
                if old and e["probe"] in TIME_PROBES and "RO-ABI-009" not in rules:
                    failures["4-uclibc-old-flagged"].append(f"{e['path']}: no RO-ABI-009")
                if not old and got != "unknown":
                    failures["4-uclibc-new-unknown"].append(f"{e['path']}: {got}")
        if tc["libc"] == "uclibc-ng" and matrix.version_tuple(tc["libc_version"]) < (1, 0, 46) \
                and "RO-LIB-001" not in sys_rules:
            failures["4-uclibc-old-flagged"].append(f"{name}: no RO-LIB-001")
        per_tc[name] = {"objects": len(exp), "time_abi_matches": ok,
                        "libc": libc and {k: libc[k] for k in ("family", "version", "time64_capable")},
                        "system_rules": sorted(sys_rules)}
        print(f"{name:32} {ok:4}/{len(exp):<4} time ABI as expected; libc "
              f"{libc and libc['family']} {libc and libc['version']} "
              f"time64={libc and libc['time64_capable']}; system rules {sorted(sys_rules)}")

    classes = sorted({c for pair in confusion for c in pair})
    metrics = {}
    for c in classes:
        tp = confusion[(c, c)]
        fp = sum(v for (w, g), v in confusion.items() if g == c and w != c)
        fn = sum(v for (w, g), v in confusion.items() if w == c and g != c)
        metrics[c] = {"precision": round(tp / (tp + fp), 4) if tp + fp else None,
                      "recall": round(tp / (tp + fn), 4) if tp + fn else None,
                      "support": tp + fn}
    result = {
        "objects": total,
        "unknown_rate": round(unknown / total, 4) if total else None,
        "per_class": metrics,
        "verdicts_vs_time_t_width": dict(width),
        "verdicts_disagreeing_with_time_t_width": width_notes,
        "confusion": {f"{w} -> {g}": v for (w, g), v in sorted(confusion.items())},
        "libmix_pairs_detected": dict(sorted(mixed.items())),
        "reproducible_runs": reproducible_runs,
        "toolchains": per_tc,
        "failures": {k: v for k, v in sorted(failures.items())},
    }
    (matrix.OUT / "evaluation.json").write_text(json.dumps(result, indent=1) + "\n")
    print(f"\n{total} objects, unknown rate {result['unknown_rate']}")
    print(f"time32/time64 verdicts vs compiled time_t width: {dict(width)}")
    print(f"libmix pairs with RO-LIB-002: {dict(sorted(mixed.items()))}; "
          f"byte-identical reruns: {reproducible_runs - len(failures.get('6-reproducible-json', []))}"
          f"/{reproducible_runs}")
    for n in width_notes[:10]:
        print(f"  {n}")
    for c, m in metrics.items():
        print(f"  {c:14} precision {m['precision']}  recall {m['recall']}  (n={m['support']})")
    crit = ["1-dynamic-glibc-musl-time-abi", "2-time32-wallclock-no-issue",
            "3-static-not-analysable", "4-uclibc-old-flagged", "4-uclibc-new-unknown",
            "5-libmix-mixed-abi", "6-reproducible-json", "7-html-report", "missing"]
    for c in crit:
        n = len(failures.get(c, []))
        print(f"{'FAIL' if n else 'ok  '} {c}: {n} failures")
        for line in failures.get(c, [])[:10]:
            print(f"       {line}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
