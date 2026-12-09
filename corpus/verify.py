#!/usr/bin/env python3
"""Cross-check built corpus files against corpus/expected.toml with readelf.

    python3 corpus/verify.py [TOOLCHAIN ...]

A small reference classifier, independent of the Rust code: it reads each built file's
undefined dynamic symbols with binutils `readelf` and applies the symbol rule of
docs/ARCHITECTURE.md 8.3 with the names in data/time-symbols.toml. Every expected object
that was built must get the expected `time_abi`; the build manifest's hashes must match.
This checks the expectations and the builds against each other before Rollover exists.
sstrip'ed files are checked through their unstripped sibling (see main()).
Standard library only; needs `readelf` (GNU binutils, any target).
"""
import hashlib
import json
import subprocess
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matrix  # noqa: E402


def symbol_sets():
    with open(matrix.ROOT / "data" / "time-symbols.toml", "rb") as f:
        kb = tomllib.load(f)
    sets = {}
    for libc in ("glibc", "musl"):
        legacy = {n for e in kb[libc] for n in e["legacy"]}
        time64 = {e["time64"] for e in kb[libc]}
        sets[libc] = (legacy, time64)
    return sets


def readelf(path):
    """Return (is_dynamic, [(name, version)]) for undefined dynamic symbols."""
    # Dynamically linked = has DT_NEEDED entries (static-pie has a dynamic section too).
    dyn = subprocess.run(["readelf", "-dW", str(path)], capture_output=True, text=True,
                         check=True).stdout
    dynamic = "(NEEDED)" in dyn
    syms = subprocess.run(["readelf", "--dyn-syms", "-W", str(path)], capture_output=True,
                          text=True, check=True).stdout
    imports = []
    for line in syms.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] == "UND" and parts[7]:
            name, _, version = parts[7].partition("@")
            imports.append((name, version.lstrip("@") or None))
    return dynamic, imports


def dynamic_section(path):
    out = subprocess.run(["readelf", "-dW", str(path)], capture_output=True, text=True,
                         check=True).stdout
    return [line for line in out.splitlines() if line.strip().startswith("0x")]


def classify(exp, abis, sets, path):
    dynamic, imports = readelf(path)
    if not imports or not dynamic:
        return "unknown"
    tc = {"abi": exp["abi"], "libc": exp["libc"]}
    mode = matrix.time_mode(tc, abis)
    if mode in ("always64", "single64"):
        return "time64"
    if mode == "switch":
        # uClibc-ng: names carry no information; the library's build decides. Only
        # versions before UCLIBC_USE_TIME64 existed (< 1.0.46) are known to be time32.
        return "time32" if matrix.version_tuple(exp["libc_version"]) < (1, 0, 46) else "unknown"
    legacy, time64 = sets[exp["libc"]]
    names = set()
    for name, version in imports:
        if exp["libc"] == "glibc" and not (version or "").startswith("GLIBC_"):
            continue  # only imports bound to the C library count
        names.add(name)
    old, new = bool(names & legacy), bool(names & time64)
    if old and new:
        return "mixed"
    return "time32" if old else "time64" if new else "none-observed"


def main():
    only = set(sys.argv[1:])
    abis = matrix.load_abis()
    sets = symbol_sets()
    with open(matrix.CORPUS / "expected.toml", "rb") as f:
        expected = tomllib.load(f)["object"]
    manifest_path = matrix.OUT / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}

    checked = missing = 0
    errors = []
    for exp in expected:
        if only and exp["toolchain"] not in only:
            continue
        built = manifest.get(exp["toolchain"], {}).get("files", {})
        path = matrix.OUT / exp["path"]
        if exp["path"] not in built or not path.exists():
            missing += 1
            continue
        if hashlib.sha256(path.read_bytes()).hexdigest() != built[exp["path"]]:
            errors.append(f"{exp['path']}: hash differs from manifest")
            continue
        if exp["strip"] == "sstrip":
            # binutils cannot list symbols without section headers when only DT_GNU_HASH
            # is present, so classify the unstripped sibling and require the dynamic
            # section (what the loader sees) to be unchanged.
            sibling = matrix.OUT / exp["path"].replace("-sstrip/", "-none/")
            if dynamic_section(path) != dynamic_section(sibling):
                errors.append(f"{exp['path']}: dynamic section differs from {sibling.name}")
                continue
            path = sibling
        got = classify(exp, abis, sets, path)
        checked += 1
        if got != exp["time_abi"]:
            errors.append(f"{exp['path']}: readelf says {got}, expected {exp['time_abi']}")
    for e in errors:
        print("error:", e, file=sys.stderr)
    print(f"checked {checked} objects, {len(errors)} mismatches, "
          f"{missing} expected objects not built")
    if checked == 0 or errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
