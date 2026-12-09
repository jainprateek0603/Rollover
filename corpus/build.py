#!/usr/bin/env python3
"""Build the Tier 1 probe matrix with the toolchains of corpus/toolchains.toml.

    python3 corpus/build.py [NAME ...]        build for the named toolchains (default: every
                                             toolchain that is installed or fetched)

Output: corpus/out/<toolchain>/<flagset>-<linking>-<strip>/<probe>, plus
corpus/out/<toolchain>/libmix/lib<bits>-main<bits>/{libmix.so,mixmain} and
corpus/out/manifest.json (toolchain facts as detected, file hashes).

Before building, the toolchain facts in toolchains.toml (C library version, default
time_t width, uClibc-ng time64 switch, apt package versions) are checked against the
toolchain itself; a mismatch stops the build. Standard library only.
"""
import argparse
import csv
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matrix  # noqa: E402

TOOLCHAINS = matrix.CORPUS / "toolchains"


class BuildError(Exception):
    pass


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise BuildError(f"command failed: {' '.join(map(str, cmd))}\n{r.stderr.strip()}")
    return r.stdout


def find_tools(tc):
    """Return (cc, cxx or None, strip) for a toolchain, or None if it is not installed."""
    if tc["kind"] == "apt":
        prefix = tc.get("prefix", "")
        cc = tc.get("cc", prefix + "gcc")
        cxx = prefix + "g++" if tc.get("cxx") else None
        strip = prefix + "strip"
        if shutil.which(cc) is None:
            return None
        return cc, cxx, strip
    root = TOOLCHAINS / tc["name"]
    if not (root / ".sha256").exists():
        return None
    # Bootlin ships <arch>-buildroot-linux-<libc>-gcc plus a short <arch>-linux-gcc alias
    # for the same wrapper; use the full triplet.
    gccs = sorted(p for p in root.glob("*/bin/*-buildroot-linux-*-gcc") if p.is_file())
    if len(gccs) != 1:
        raise BuildError(f"{tc['name']}: expected one */bin/*-buildroot-linux-*-gcc, "
                         f"found {gccs}")
    prefix = str(gccs[0])[: -len("gcc")]
    cxx = prefix + "g++"
    return prefix + "gcc", cxx if Path(cxx).exists() else None, prefix + "strip"


def check_packages(tc):
    for pkg, want in tc.get("packages", {}).items():
        r = subprocess.run(["dpkg-query", "-W", "-f", "${Version}", pkg],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise BuildError(f"{tc['name']}: package {pkg} is not installed")
        if r.stdout != want:
            raise BuildError(f"{tc['name']}: {pkg} is {r.stdout}, toolchains.toml pins {want}")


def macros(cc, header, extra=()):
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "m.c"
        src.write_text(f"#include <{header}>\n")
        out = run([cc, *extra, "-dM", "-E", str(src)])
    defs = {}
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) >= 2 and parts[0] == "#define":
            defs[parts[1]] = parts[2] if len(parts) == 3 else ""
    return defs


def time_t_bits(cc, extra=()):
    """sizeof(time_t) * 8, found by compiling (no execution: works for any target)."""
    with tempfile.TemporaryDirectory() as d:
        for bits in (32, 64):
            src = Path(d) / "t.c"
            src.write_text("#include <time.h>\n"
                           f"_Static_assert(sizeof(time_t) * 8 == {bits}, \"w\");\n")
            r = subprocess.run([cc, *extra, "-c", "-o", str(Path(d) / "t.o"), str(src)],
                               capture_output=True, text=True)
            if r.returncode == 0:
                return bits
    raise BuildError(f"{cc}: cannot determine sizeof(time_t)")


def summary_versions(tc):
    """Package versions from a Bootlin toolchain's summary.csv, or None for apt entries."""
    if tc["kind"] != "tarball":
        return None
    files = sorted((TOOLCHAINS / tc["name"]).glob("*/summary.csv"))
    if len(files) != 1:
        raise BuildError(f"{tc['name']}: expected one summary.csv, found {files}")
    with open(files[0], newline="", encoding="utf-8") as f:
        return {row["PACKAGE"]: row["VERSION"] for row in csv.DictReader(f)}


def detect(tc, cc):
    """Check toolchains.toml facts against the toolchain; return the detected facts."""
    facts = {"time_t_bits_default": time_t_bits(cc)}
    defs = macros(cc, "features.h")
    if tc["libc"] == "glibc":
        if "__GLIBC__" not in defs:
            raise BuildError(f"{tc['name']}: not a glibc toolchain")
        facts["libc_version"] = f"{defs['__GLIBC__']}.{defs['__GLIBC_MINOR__']}"
    elif tc["libc"] == "uclibc-ng":
        if "__UCLIBC__" not in defs:
            raise BuildError(f"{tc['name']}: not a uClibc-ng toolchain")
        facts["libc_version"] = ".".join(
            defs[k] for k in ("__UCLIBC_MAJOR__", "__UCLIBC_MINOR__", "__UCLIBC_SUBLEVEL__"))
        facts["uclibc_time64"] = "__UCLIBC_USE_TIME64__" in defs
    elif tc["libc"] == "musl":
        # musl exposes no version macro: an apt package pins it, and a Bootlin tarball
        # lists it in summary.csv (checked below).
        if "__GLIBC__" in defs or "__UCLIBC__" in defs:
            raise BuildError(f"{tc['name']}: not a musl toolchain")
        summary = summary_versions(tc)
        if summary is not None:
            if "musl" not in summary:
                raise BuildError(f"{tc['name']}: summary.csv lists no musl")
            facts["libc_version"] = summary["musl"]
    for key, want in (("libc_version", tc.get("libc_version")),
                      ("uclibc_time64", tc.get("uclibc_time64"))):
        if key in facts and want is not None and facts[key] != want:
            raise BuildError(f"{tc['name']}: {key} is {facts[key]!r}, toolchains.toml says {want!r}")
    want_bits = tc.get("default_time_bits")
    if want_bits is not None and facts["time_t_bits_default"] != want_bits:
        raise BuildError(f"{tc['name']}: default time_t is {facts['time_t_bits_default']} bits, "
                         f"toolchains.toml says {want_bits}")
    return facts


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def has_interp(path):
    """True if the ELF file has a PT_INTERP program header (minimal reader)."""
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        raise BuildError(f"{path}: not an ELF file")
    is64, little = data[4] == 2, data[5] == 1
    end = "<" if little else ">"
    if is64:
        phoff, = struct.unpack_from(end + "Q", data, 0x20)
        phentsize, phnum = struct.unpack_from(end + "HH", data, 0x36)
    else:
        phoff, = struct.unpack_from(end + "I", data, 0x1C)
        phentsize, phnum = struct.unpack_from(end + "HH", data, 0x2A)
    for i in range(phnum):
        p_type, = struct.unpack_from(end + "I", data, phoff + i * phentsize)
        if p_type == 3:  # PT_INTERP
            return True
    return False


def compile_probe(tc, tools, abis, flagset, linking, probe, dest):
    cc, cxx, _ = tools
    src, lang, _ = matrix.PROBES_TABLE[probe]
    compiler = cxx if lang == "cxx" else cc
    link = {"dynamic": [], "static": ["-static"], "static-pie": ["-static-pie"]}[linking]
    cmd = [compiler, "-O2", "-Wall", *matrix.FLAGSETS[flagset], *link,
           "-o", str(dest), str(matrix.PROBES / src), *matrix.PROBE_LIBS.get(probe, [])]
    run(cmd)
    if linking != "dynamic" and has_interp(dest):
        # Some GCC builds accept -static-pie but silently link a dynamic executable.
        raise BuildError(f"{tc['name']}: {linking} link of {probe} has PT_INTERP; "
                         f"set {linking.replace('-', '_')} = false in toolchains.toml")
    want = matrix.time_bits(tc, abis, flagset)
    got = time_t_bits(compiler, matrix.FLAGSETS[flagset]) if lang == "c" else want
    if got != want:
        raise BuildError(f"{tc['name']} {flagset}: time_t is {got} bits, matrix expects {want}")


def sstrip_cmd():
    """ELFkickers' sstrip if installed, else the minimal equivalent in corpus/sstrip.py."""
    tool = shutil.which("sstrip")
    return [tool] if tool else [sys.executable, "-I", str(matrix.CORPUS / "sstrip.py")]


def strip_variants(tools, src_dir, out_root, flagset, linking, files):
    _, _, strip = tools
    made = []
    for kind in ("strip", "sstrip"):
        d = out_root / matrix.variant(flagset, linking, kind)
        d.mkdir(parents=True, exist_ok=True)
        for f in files:
            dst = d / f
            shutil.copy2(src_dir / f, dst)
            run([strip, "--strip-all", str(dst)] if kind == "strip" else [*sstrip_cmd(), str(dst)])
            made.append(dst)
    return made


def build_libmix(tc, tools, abis, out_root):
    cc = tools[0]
    by_bits = {matrix.time_bits(tc, abis, fs): fs for fs in matrix.flagsets(tc, abis)}
    made = []
    if set(by_bits) != {32, 64}:
        return made
    src = matrix.PROBES / "libmix"
    for lib_bits, main_bits in matrix.LIBMIX_PAIRS:
        d = out_root / "libmix" / f"lib{lib_bits}-main{main_bits}"
        d.mkdir(parents=True, exist_ok=True)
        run([cc, "-O2", "-Wall", "-shared", "-fPIC", *matrix.FLAGSETS[by_bits[lib_bits]],
             "-Wl,-soname,libmix.so", "-o", str(d / "libmix.so"), str(src / "libmix.c")])
        run([cc, "-O2", "-Wall", *matrix.FLAGSETS[by_bits[main_bits]], "-I", str(src),
             "-o", str(d / "mixmain"), str(src / "mixmain.c"), "-L", str(d), "-lmix",
             "-Wl,-rpath,$ORIGIN"])
        made += [d / "libmix.so", d / "mixmain"]
    return made


def build(tc, tools, abis):
    if not matrix.has_facts(tc):
        raise BuildError(f"{tc['name']}: toolchains.toml lacks facts; fill them in first")
    check_packages(tc)
    facts = detect(tc, tools[0])
    out_root = matrix.OUT / tc["name"]
    if out_root.exists():
        shutil.rmtree(out_root)
    made = []
    for flagset in matrix.flagsets(tc, abis):
        for linking in matrix.linkings(tc):
            d = out_root / matrix.variant(flagset, linking, "none")
            d.mkdir(parents=True)
            names = matrix.probes(tc)
            for probe in names:
                compile_probe(tc, tools, abis, flagset, linking, probe, d / probe)
                made.append(d / probe)
            made += strip_variants(tools, d, out_root, flagset, linking, names)
    made += build_libmix(tc, tools, abis, out_root)
    files = {str(p.relative_to(matrix.OUT)): sha256(p) for p in sorted(made)}
    print(f"{tc['name']}: built {len(files)} files")
    return {"facts": facts, "sstrip": sstrip_cmd()[0], "files": files}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()
    abis = matrix.load_abis()
    tcs = matrix.load_toolchains()
    selected = [t for t in tcs if not args.names or t["name"] in args.names]
    if args.names and len(selected) != len(args.names):
        sys.exit("unknown toolchain name")

    manifest_path = matrix.OUT / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    failed = False
    for tc in selected:
        try:
            tools = find_tools(tc)
            if tools is None:
                msg = f"{tc['name']}: not installed, skipped"
                if args.names:
                    raise BuildError(msg)
                print(msg)
                continue
            manifest[tc["name"]] = build(tc, tools, abis)
        except BuildError as e:
            print(f"error: {e}", file=sys.stderr)
            failed = True
    matrix.OUT.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
