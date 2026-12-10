#!/usr/bin/env python3
"""Build the truncation probes of the M5 heuristics evaluation.

    python3 corpus/heur/build.py

Each probe in this directory is compiled for x86-64 (Ubuntu gcc) and AArch64 (pinned
Bootlin glibc toolchain), at -O0 and -O2, dynamically linked, into
corpus/out/heur/<toolchain>/<opt>/<probe>. `trunc_*` probes keep a time() or mktime()
result in a 32-bit variable (expected: RO-HEU-004); `notrunc*` probes keep it 64 bits
wide (expected: no RO-HEU-004). corpus/out/heur/manifest.json lists every file with its
label. Toolchains that are not installed are skipped. Standard library only.
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import matrix  # noqa: E402
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("build", matrix.CORPUS / "build.py")
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)

TOOLCHAINS = ["ubuntu-x86_64-glibc", "bootlin-aarch64-glibc"]
OPTS = ["-O0", "-O2"]
OUT = matrix.OUT / "heur"


def main():
    tcs = {t["name"]: t for t in matrix.load_toolchains()}
    manifest = []
    for name in TOOLCHAINS:
        tools = build.find_tools(tcs[name])
        if tools is None:
            print(f"{name}: not installed, skipped")
            continue
        cc = tools[0]
        n = 0
        for src in sorted(HERE.glob("*.c")):
            for opt in OPTS:
                dst = OUT / name / opt.lstrip("-") / src.stem
                dst.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run([cc, opt, "-o", str(dst), str(src)], check=True)
                manifest.append({
                    "path": str(dst.relative_to(OUT)),
                    "toolchain": name,
                    "opt": opt,
                    "probe": src.stem,
                    "truncates": src.stem.startswith("trunc_"),
                })
                n += 1
        print(f"{name}: built {n} files")
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")


if __name__ == "__main__":
    main()
