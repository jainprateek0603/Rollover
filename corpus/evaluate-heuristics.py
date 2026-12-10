#!/usr/bin/env python3
"""Measure the M5 heuristics on the corpus (docs/PLAN.md M5 "Done when").

    python3 corpus/evaluate-heuristics.py [--rollover PATH] [--host-dir DIR] [TOOLCHAIN ...]

Needs the built Tier 1 corpus (corpus/build.py); uses the truncation probes
(corpus/heur/build.py) and the real NTP/GPS clients (corpus/fetch-timeclients.py) when
they are present. Sections:

  A. static probes: the time ABI the heuristic stage gives every static and static-pie
     probe, against the time_t width it was compiled with (corpus/expected.toml).
     Precision and recall of "likely time32" (time_abi time32), precision of time64, the
     unknown rate, per toolchain and per stripping. Criterion: precision >= 0.95.
  B. no Tier 1 regression: every staged root is scanned with and without the heuristic
     stage. Dynamic objects must keep their time ABI, status and rules, except uClibc-ng
     >= 1.0.46 objects whose library state the stage decides, and the heuristic object
     rules (RO-NTP-002, RO-GPS-001, RO-HEU-004), which must not fire on Tier 1 probes.
  C. uClibc-ng library state: the UCLIBC_USE_TIME64 state of each uClibc-ng library
     against the toolchain's configuration (toolchains.toml); RO-LIB-004 where the
     library has 64-bit time_t but no time64 system calls (kernel headers < 5.1).
  D. truncation (RO-HEU-004): labelled probes, plus every x86-64 and AArch64 Tier 1
     object as a negative.
  E. NTP and GPS (RO-NTP-002, RO-GPS-001): real Ubuntu armhf clients with the outcome
     expected from their source (corpus/fetch-timeclients.py).
  G. DWARF assist for RO-LIB-002: library pairs built with debug information
     (corpus/heur/build.py): libmix (struct timespec in the interface) must give
     RO-LIB-002 with Medium confidence, libplain (no time type) RO-LIB-002 with risk Info.
  F. exploratory, no labels: RO-HEU-004 and RO-NTP-002 hits in a host directory
     (--host-dir, default /usr/bin) for a manual false-positive review.

Results go to corpus/out/heuristics-evaluation.json. Exit status 1 if A, B, C, D or E
fails. Standard library only.
"""
import argparse
import json
import subprocess
import sys
import tomllib
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import matrix  # noqa: E402
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("evaluate", HERE / "evaluate.py")
evaluate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evaluate)

HEUR_OBJECT_RULES = {"RO-NTP-002", "RO-GPS-001", "RO-HEU-004"}

# corpus/fetch-timeclients.py: path -> (rules expected, rules that must be absent)
TIMECLIENTS = {
    "chrony": {"usr/sbin/chronyd": (set(), {"RO-NTP-002"})},
    "ntpsec": {"usr/sbin/ntpd": ({"RO-GPS-001"}, set())},
    "gpsd": {"usr/sbin/gpsd": ({"RO-GPS-001"}, set())},
    "linuxptp": {"usr/sbin/ts2phc": ({"RO-GPS-001"}, set()),
                 "usr/sbin/ptp4l": (set(), {"RO-GPS-001", "RO-NTP-002"})},
    "systemd-timesyncd": {"usr/lib/systemd/systemd-timesyncd": ({"RO-NTP-002"}, set())},
    "openntpd": {"usr/sbin/ntpctl": (set(), {"RO-NTP-002"})},
}


def scan(rollover, root, extra=()):
    r = subprocess.run([rollover, "scan", str(root), "--format", "json", "--reproducible",
                        "--fail-on", "never", *extra], capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"rollover failed on {root}: {r.stderr.decode(errors='replace')}")
    return json.loads(r.stdout)


def by_path(report):
    out = {}
    for o in report["objects"]:
        for p in [o["path"]["text"]] + [x["text"] for x in o.get("same_content", [])]:
            out[p] = o
    return out


def rules(o):
    return sorted(f["rule"] for f in o["findings"])


def ratio(a, b):
    return round(a / b, 4) if b else None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rollover", default=str(matrix.ROOT / "target" / "release" / "rollover"))
    ap.add_argument("--host-dir", default="/usr/bin")
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()

    with open(matrix.CORPUS / "expected.toml", "rb") as f:
        expected = tomllib.load(f)["object"]
    manifest = json.loads((matrix.OUT / "manifest.json").read_text())
    tcs = {t["name"]: t for t in matrix.load_toolchains()}
    names = args.names or [n for n in tcs if n in manifest]
    failures = defaultdict(list)

    # ---- A, B, C, D (Tier 1 part) over the staged roots --------------------------------
    conf = Counter()  # (time_bits, got)
    conf_time = Counter()  # the same over probes that use time functions
    per_tc = defaultdict(Counter)
    per_strip = defaultdict(Counter)
    per_libc = defaultdict(Counter)
    fp_notes = []
    regressions = Counter()
    changed = Counter()
    uclibc = {}
    trunc_neg = Counter()
    for name in names:
        tc = tcs[name]
        exp = [e for e in expected if e["toolchain"] == name
               and e["path"] in manifest.get(name, {}).get("files", {})]
        if not exp:
            continue
        root = matrix.OUT / "rootfs" / name
        libc_path = evaluate.stage(tc, exp, root)
        on, off = scan(args.rollover, root), scan(args.rollover, root, ("--no-heuristics",))
        if scan(args.rollover, root, ("--jobs", "1")) != on:
            failures["B-reproducible"].append(f"{name}: a --jobs 1 rerun with heuristics differs")
        on_p, off_p = by_path(on), by_path(off)
        for e in exp:
            key = "opt/corpus/" + e["path"].split("/", 1)[1]
            a, b = on_p.get(key), off_p.get(key)
            if a is None or b is None:
                failures["missing"].append(e["path"])
                continue
            # D: Tier 1 x86-64 / AArch64 objects are truncation negatives.
            if e["abi"] in ("x86_64", "aarch64"):
                trunc_neg["objects"] += 1
                if "RO-HEU-004" in rules(a):
                    trunc_neg["false_positives"] += 1
                    failures["D-truncation"].append(f"{e['path']}: RO-HEU-004 on a Tier 1 probe")
            if "RO-NTP-002" in rules(a) or "RO-GPS-001" in rules(a):
                failures["B-heuristic-rules-on-tier1"].append(f"{e['path']}: {rules(a)}")
            if e["linking"] == "dynamic":
                same = (a["time_abi"], a["status"], [r for r in rules(a) if r not in HEUR_OBJECT_RULES]) == \
                    (b["time_abi"], b["status"], rules(b))
                if same:
                    continue
                if e["libc"] == "uclibc-ng" and b["time_abi"] == "unknown":
                    changed[f"uclibc-ng dynamic: unknown -> {a['time_abi']}"] += 1
                    want = "time64" if tc.get("uclibc_time64") else "time32"
                    if a["time_abi"] not in ("unknown", want) and e["probe"] in evaluate.TIME_PROBES:
                        failures["C-uclibc-state"].append(f"{e['path']}: {a['time_abi']}, built {want}")
                    continue
                regressions[name] += 1
                failures["B-tier1-regression"].append(
                    f"{e['path']}: {b['time_abi']}/{b['status']}/{rules(b)} -> "
                    f"{a['time_abi']}/{a['status']}/{rules(a)}")
                continue
            if a.get("runtime"):
                continue
            # A: static probes.
            got = a["time_abi"]
            bits = e["time_bits"]
            conf[(bits, got)] += 1
            if e["probe"] in evaluate.TIME_PROBES:
                conf_time[(bits, got)] += 1
            per_tc[name][(bits, got)] += 1
            per_strip[e["strip"]][(bits, got)] += 1
            per_libc[f"{e['libc']} {e['abi']}"][(bits, got)] += 1
            if (got == "time32" and bits != 32) or (got == "time64" and bits != 64):
                fp_notes.append(f"{e['path']}: {got}, compiled with {bits}-bit time_t ({e['probe']})")
            if b["status"] != "not-analysable":
                failures["B-tier1-regression"].append(f"{e['path']}: without heuristics {b['status']}")
        # C: library state.
        if tc["libc"] == "uclibc-ng":
            lib = next((l for l in on["system"]["libc"] if l["path"]["text"] == libc_path), None)
            sys_rules = sorted(f["rule"] for f in on["findings"])
            want = tc.get("uclibc_time64", False)
            got = lib and lib["time64_capable"]
            uclibc[name] = {"version": tc["libc_version"], "configured_time64": want,
                            "time64_capable": got, "evidence": lib and lib["evidence"],
                            "system_rules": sys_rules}
            if got is not None and got != want:
                failures["C-uclibc-state"].append(f"{name}: time64_capable {got}, configured {want}")
            # The pinned 1.0.50 toolchains use 4.19 kernel headers (docs/RESEARCH.md 2.3).
            if want and "RO-LIB-004" not in sys_rules:
                failures["C-uclibc-state"].append(f"{name}: RO-LIB-004 missing")
            if not want and "RO-LIB-004" in sys_rules:
                failures["C-uclibc-state"].append(f"{name}: unexpected RO-LIB-004")
        print(f"{name:32} static {sum(per_tc[name].values()):4}  "
              f"time32 {sum(v for (b, g), v in per_tc[name].items() if g == 'time32'):3} "
              f"(wrong {sum(v for (b, g), v in per_tc[name].items() if g == 'time32' and b != 32)})  "
              f"unknown {sum(v for (b, g), v in per_tc[name].items() if g == 'unknown'):3}  "
              f"dynamic changes {regressions[name]}")

    def summary(c):
        n = sum(c.values())
        t32 = sum(v for (b, g), v in c.items() if g == "time32")
        tp32 = c[(32, "time32")]
        all32 = sum(v for (b, g), v in c.items() if b == 32)
        t64 = sum(v for (b, g), v in c.items() if g == "time64")
        tp64 = c[(64, "time64")]
        all64 = sum(v for (b, g), v in c.items() if b == 64)
        unk = sum(v for (b, g), v in c.items() if g == "unknown")
        return {"objects": n,
                "time32": {"predicted": t32, "precision": ratio(tp32, t32), "recall": ratio(tp32, all32)},
                "time64": {"predicted": t64, "precision": ratio(tp64, t64), "recall": ratio(tp64, all64)},
                "mixed": sum(v for (b, g), v in c.items() if g == "mixed"),
                "none_observed": sum(v for (b, g), v in c.items() if g == "none-observed"),
                "unknown": unk, "unknown_rate": ratio(unk, n)}

    a_total = summary(conf)
    if a_total["time32"]["precision"] is None or a_total["time32"]["precision"] < 0.95:
        failures["A-time32-precision"].append(str(a_total["time32"]))

    # ---- D: truncation probes ----------------------------------------------------------
    trunc = Counter()
    hman = matrix.OUT / "heur" / "manifest.json"
    if hman.exists():
        items = json.loads(hman.read_text())
        rep = by_path(scan(args.rollover, matrix.OUT / "heur"))
        for it in items:
            if "truncates" not in it:
                continue
            o = rep.get(it["path"])
            hit = o is not None and "RO-HEU-004" in rules(o)
            trunc[("tp" if hit else "fn") if it["truncates"] else ("fp" if hit else "tn")] += 1
            if hit != it["truncates"]:
                failures["D-truncation"].append(f"heur/{it['path']}: RO-HEU-004 {'present' if hit else 'absent'}")
    d = {"probes": dict(trunc),
         "precision": ratio(trunc["tp"], trunc["tp"] + trunc["fp"]),
         "recall": ratio(trunc["tp"], trunc["tp"] + trunc["fn"]),
         "tier1_negatives": dict(trunc_neg)}

    # ---- G: DWARF assist ----------------------------------------------------------------
    g_res = Counter()
    if hman.exists() and (matrix.OUT / "heur" / "libdbg").exists():
        rep = by_path(scan(args.rollover, matrix.OUT / "heur"))
        for it in json.loads(hman.read_text()):
            if "time_interface" not in it:
                continue
            o = rep.get(it["path"])
            lib002 = [f for f in (o or {}).get("findings", []) if f["rule"] == "RO-LIB-002"]
            if it["time_interface"]:
                ok = any(f["confidence"] == "medium" and f["risk"] == "medium" for f in lib002)
            else:
                ok = bool(lib002) and all(f["risk"] == "info" for f in lib002)
            g_res["ok" if ok else "wrong"] += 1
            if not ok:
                failures["G-dwarf-assist"].append(f"heur/{it['path']}: {[(f['risk'], f['confidence']) for f in lib002]}")

    # ---- E: NTP and GPS clients --------------------------------------------------------
    e_res = {}
    troot = matrix.OUT / "timeclients"
    for pkg, files in TIMECLIENTS.items():
        if not (troot / pkg).exists():
            continue
        rep = by_path(scan(args.rollover, troot / pkg))
        for path, (want, absent) in files.items():
            o = rep.get(path)
            got = set(rules(o)) if o else set()
            ok = o is not None and want <= got and not (absent & got)
            e_res[f"{pkg}:{path}"] = {"rules": sorted(got & HEUR_OBJECT_RULES), "ok": ok}
            if not ok:
                failures["E-ntp-gps"].append(f"{pkg}:{path}: {sorted(got)}")

    # ---- F: exploratory host directory -------------------------------------------------
    f_res = {}
    host = Path(args.host_dir)
    if host.is_dir():
        rep = scan(args.rollover, host)
        objs = rep["objects"]
        f_res = {"directory": str(host), "objects": len(objs),
                 "RO-HEU-004": sorted(o["path"]["text"] for o in objs if "RO-HEU-004" in rules(o)),
                 "RO-NTP-002": sorted(o["path"]["text"] for o in objs if "RO-NTP-002" in rules(o)),
                 "RO-GPS-001": sorted(o["path"]["text"] for o in objs if "RO-GPS-001" in rules(o))}

    a_time = summary(conf_time)
    result = {
        "A_static": {"total": a_total,
                     "time_probes": a_time,
                     "per_toolchain": {k: summary(v) for k, v in sorted(per_tc.items())},
                     "per_strip": {k: summary(v) for k, v in sorted(per_strip.items())},
                     "per_libc_abi": {k: summary(v) for k, v in sorted(per_libc.items())},
                     "confusion": {f"{b}-bit -> {g}": v for (b, g), v in sorted(conf.items())},
                     "wrong_verdicts": fp_notes},
        "B_tier1": {"dynamic_changes_allowed": dict(changed), "regressions": sum(regressions.values())},
        "C_uclibc": uclibc,
        "D_truncation": d,
        "E_ntp_gps": e_res,
        "G_dwarf_assist": dict(g_res),
        "F_exploratory": f_res,
        "failures": {k: v for k, v in sorted(failures.items())},
    }
    (matrix.OUT / "heuristics-evaluation.json").write_text(json.dumps(result, indent=1) + "\n")

    t = a_total
    print(f"\nA. static probes: {t['objects']}; time32 precision {t['time32']['precision']} "
          f"recall {t['time32']['recall']} (predicted {t['time32']['predicted']}); "
          f"time64 precision {t['time64']['precision']} recall {t['time64']['recall']}; "
          f"mixed {t['mixed']}, none-observed {t['none_observed']}; unknown rate {t['unknown_rate']}")
    print(f"   probes that use time functions ({', '.join(sorted(evaluate.TIME_PROBES))}): "
          f"{a_time['objects']}; time32 P {a_time['time32']['precision']} R {a_time['time32']['recall']}; "
          f"time64 P {a_time['time64']['precision']} R {a_time['time64']['recall']}; unknown rate {a_time['unknown_rate']}")
    for k, v in sorted(per_strip.items()):
        s = summary(v)
        print(f"   strip={k:7} time32 P {s['time32']['precision']} R {s['time32']['recall']}  unknown rate {s['unknown_rate']}")
    for k, v in sorted(per_libc.items()):
        s = summary(v)
        print(f"   {k:22} n={s['objects']:4} time32 P {s['time32']['precision']} R {s['time32']['recall']}  "
              f"time64 P {s['time64']['precision']}  unknown rate {s['unknown_rate']}")
    for n in fp_notes[:10]:
        print(f"   wrong: {n}")
    print(f"B. dynamic objects changed by the stage: {dict(changed)}; regressions {sum(regressions.values())}")
    for n, u in uclibc.items():
        print(f"C. {n}: uClibc-ng {u['version']} configured time64={u['configured_time64']} -> "
              f"time64_capable={u['time64_capable']}; system rules {u['system_rules']}")
    print(f"D. truncation probes {dict(trunc)} precision {d['precision']} recall {d['recall']}; "
          f"Tier 1 negatives {dict(trunc_neg)}")
    for k, v in e_res.items():
        print(f"E. {k}: {v['rules']} {'ok' if v['ok'] else 'FAIL'}")
    print(f"G. DWARF assist on library pairs: {dict(g_res)}")
    if f_res:
        print(f"F. {f_res['directory']}: {f_res['objects']} objects; RO-HEU-004 {len(f_res['RO-HEU-004'])}, "
              f"RO-NTP-002 {len(f_res['RO-NTP-002'])}, RO-GPS-001 {len(f_res['RO-GPS-001'])}")
    for k, v in sorted(failures.items()):
        print(f"FAIL {k}: {len(v)}")
        for x in v[:5]:
            print(f"   {x}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
