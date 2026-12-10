#!/usr/bin/env python3
"""Build the truncation probes of the M5 heuristics evaluation.

    python3 corpus/heur/build.py

Each probe in this directory is compiled for x86-64 (Ubuntu gcc) and AArch64 (pinned
Bootlin glibc toolchain), at -O0 and -O2, dynamically linked, into
corpus/out/heur/<toolchain>/<opt>/<probe>. `trunc_*` probes keep a time() or mktime()
result in a 32-bit variable (expected: RO-HEU-004); `notrunc*` probes keep it 64 bits
wide (expected: no RO-HEU-004). corpus/out/heur/manifest.json lists every file with its
label.

It also builds library pairs with debug information (-g) for the DWARF assist of
RO-LIB-002, for the glibc toolchains that offer both time_t widths: libmix (struct
timespec crosses the interface; expected: RO-LIB-002 with Medium confidence) and
libplain (no time type in the interface; expected: RO-LIB-002 lowered to Info), each as
lib32-main64 and lib64-main32, into corpus/out/heur/libdbg/<toolchain>/<kind>-<pair>/.
Toolchains that are not installed are skipped. Standard library only.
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
DBG_TOOLCHAINS = ["ubuntu-armhf-glibc", "bootlin-armv7-eabihf-glibc"]
LIBS = {"libmix": ("libmix.c", "mixmain.c", "mix", matrix.PROBES / "libmix", True),
        "libplain": ("libplain.c", "plainmain.c", "plain", HERE / "libplain", False)}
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
    abis = matrix.load_abis()
    for name in DBG_TOOLCHAINS:
        tc = tcs[name]
        tools = build.find_tools(tc)
        if tools is None:
            print(f"{name}: not installed, skipped")
            continue
        cc = tools[0]
        by_bits = {matrix.time_bits(tc, abis, fs): fs for fs in matrix.flagsets(tc, abis)}
        n = 0
        for kind, (lib_c, main_c, short, src, time_iface) in LIBS.items():
            for lib_bits, main_bits in matrix.LIBMIX_PAIRS:
                d = OUT / "libdbg" / name / f"{kind}-lib{lib_bits}-main{main_bits}"
                d.mkdir(parents=True, exist_ok=True)
                so = d / f"lib{short}.so"
                subprocess.run([cc, "-g", "-O2", "-shared", "-fPIC",
                                *matrix.FLAGSETS[by_bits[lib_bits]], f"-Wl,-soname,lib{short}.so",
                                "-o", str(so), str(src / lib_c)], check=True)
                exe = d / "main"
                subprocess.run([cc, "-g", "-O2", *matrix.FLAGSETS[by_bits[main_bits]],
                                "-I", str(src), "-o", str(exe), str(src / main_c), "-L", str(d),
                                f"-l{short}", "-Wl,-rpath,$ORIGIN"], check=True)
                manifest.append({
                    "path": str(exe.relative_to(OUT)),
                    "toolchain": name,
                    "kind": kind,
                    "library": str(so.relative_to(OUT)),
                    "time_interface": time_iface,
                })
                n += 2
        print(f"{name}: built {n} files with debug information")
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")


if __name__ == "__main__":
    main()
