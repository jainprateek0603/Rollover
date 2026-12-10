#!/usr/bin/env python3
"""Check the internal crate dependency rules of docs/ARCHITECTURE.md section 6.

Reads `cargo metadata` and fails if a workspace crate depends on another workspace crate
it is not allowed to use. Standard library only. Usage: python3 tools/check-deps.py
"""
import json
import subprocess
import sys

ALLOWED = {
    "rollover-model": set(),
    "rollover-fs": {"rollover-model"},
    "rollover-elf": {"rollover-model"},
    "rollover-kb": {"rollover-model"},
    "rollover-analysis": {"rollover-model", "rollover-fs", "rollover-elf", "rollover-kb", "rollover-image"},
    "rollover-image": {"rollover-model"},
    "rollover-report": {"rollover-model"},
    "rollover-sandbox": set(),
    "rollover-unpack": {"rollover-model", "rollover-image", "rollover-sandbox"},
    "rollover-emu": {"rollover-model", "rollover-sandbox"},
    # Capstone (a C library) is confined to rollover-heur (decision D9); only the CLI
    # links it, through the Heuristics trait of rollover-analysis.
    "rollover-heur": {"rollover-model"},
    "rollover-cli": {
        "rollover-model", "rollover-fs", "rollover-elf", "rollover-kb",
        "rollover-analysis", "rollover-report", "rollover-image", "rollover-sandbox",
        "rollover-unpack", "rollover-emu", "rollover-heur",
    },
}


def main():
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"]))
    names = {p["name"] for p in meta["packages"]}
    errors = []
    for pkg in meta["packages"]:
        name = pkg["name"]
        if name not in ALLOWED:
            errors.append(f"{name}: not listed in tools/check-deps.py")
            continue
        for dep in pkg["dependencies"]:
            if dep["name"] in names and dep["name"] not in ALLOWED[name]:
                errors.append(f"{name} must not depend on {dep['name']}")
    for e in errors:
        print("error:", e, file=sys.stderr)
    if errors:
        sys.exit(1)
    print(f"dependency rules ok ({len(names)} crates)")


if __name__ == "__main__":
    main()
