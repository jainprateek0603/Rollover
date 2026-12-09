"""Shared definition of the Tier 1 corpus matrix (docs/PLAN.md, "Validation corpus").

Used by build.py (what to compile) and gen-expected.py (what the right answer is).
Standard library only; Python 3.12 or later (tomllib, tarfile filters).
"""
import tomllib
from pathlib import Path

CORPUS = Path(__file__).resolve().parent
ROOT = CORPUS.parent
PROBES = CORPUS / "probes"
OUT = CORPUS / "out"

LINKINGS = ["dynamic", "static", "static-pie"]
STRIPS = ["none", "strip", "sstrip"]

# Compiler flags per flag set. "default" means whatever the toolchain does by itself
# (see default_time_bits in toolchains.toml).
FLAGSETS = {
    "default": [],
    "time64": ["-D_TIME_BITS=64", "-D_FILE_OFFSET_BITS=64"],
    "time32": ["-U_TIME_BITS", "-U_FILE_OFFSET_BITS"],
}

# Probe -> (source, language, how it uses time).
#   symbols  imports time functions from the C library directly
#   abionly  imports only calls whose symbols glibc redirects for time64 (ioctl, fcntl);
#            musl does not redirect them
#   none     no time-related C library imports
#   dlsym    obtains clock_gettime through dlsym() only
#   rawsys   calls the clock through syscall() only
#   cxx      uses time through libstdc++ (std::chrono)
#   utmp     login accounting (struct utmp), no time-symbol imports
PROBES_TABLE = {
    "wallclock": ("wallclock.c", "c", "symbols"),
    "deadline": ("deadline.c", "c", "symbols"),
    "convert": ("convert.c", "c", "symbols"),
    "filetime": ("filetime.c", "c", "symbols"),
    "interval": ("interval.c", "c", "symbols"),
    "abionly": ("abionly.c", "c", "abionly"),
    "dlsym": ("dlsym.c", "c", "dlsym"),
    "rawsys": ("rawsys.c", "c", "rawsys"),
    "none": ("none.c", "c", "none"),
    "chrono": ("chrono.cpp", "cxx", "cxx"),
    "utmp": ("utmp.c", "c", "utmp"),
}

# Extra link libraries per probe (glibc < 2.34 keeps these out of libc).
PROBE_LIBS = {"deadline": ["-pthread"], "dlsym": ["-ldl"]}

# libmix pairs: (library time bits, program time bits). Only mixed pairs: the library
# and the program disagree on the width of time_t across the interface.
LIBMIX_PAIRS = [(32, 64), (64, 32)]


def load_toolchains():
    with open(CORPUS / "toolchains.toml", "rb") as f:
        return tomllib.load(f)["toolchain"]


def load_abis():
    with open(ROOT / "data" / "abi.toml", "rb") as f:
        return {a["id"]: a for a in tomllib.load(f)["abi"]}


def libc_key(libc):
    return {"uclibc-ng": "uclibc_ng"}.get(libc, libc)


def time_mode(tc, abis):
    """The data/abi.toml time mode for this toolchain's ABI and C library."""
    abi = abis[tc["abi"]]
    if abi["time"] == "always64":
        return "always64"
    return abi[libc_key(tc["libc"])]


def version_tuple(v):
    return tuple(int(x) for x in v.split("."))


def has_facts(tc):
    """True when the toolchain entry carries the facts gen-expected.py needs."""
    need = ["libc_version", "default_time_bits", "static", "static_pie", "cxx"]
    if tc["libc"] == "uclibc-ng":
        need.append("uclibc_time64")
    return all(k in tc for k in need)


def flagsets(tc, abis):
    """Flag sets worth building: the default plus the other width where the C library
    lets the program choose (glibc 'dual' mode, glibc >= 2.34)."""
    sets = ["default"]
    if time_mode(tc, abis) == "dual" and version_tuple(tc["libc_version"]) >= (2, 34):
        sets.append("time32" if tc["default_time_bits"] == 64 else "time64")
    return sets


def time_bits(tc, abis, flagset):
    """Width of time_t that a program compiled with this flag set really uses."""
    mode = time_mode(tc, abis)
    if mode in ("always64", "single64"):
        return 64
    if mode == "always32":
        return 32
    if mode == "redirect":
        return 64 if version_tuple(tc["libc_version"]) >= (1, 2, 0) else 32
    if mode == "switch":
        return 64 if tc["uclibc_time64"] else 32
    if mode == "dual":
        if flagset == "time64":
            return 64 if version_tuple(tc["libc_version"]) >= (2, 34) else 32
        if flagset == "time32":
            return 32
        return tc["default_time_bits"]
    raise ValueError(f"{tc['name']}: unsupported time mode {mode!r}")


def linkings(tc):
    out = ["dynamic"]
    if tc.get("static"):
        out.append("static")
    if tc.get("static_pie"):
        out.append("static-pie")
    return out


def probes(tc):
    return [p for p, (_, lang, _) in PROBES_TABLE.items() if lang == "c" or tc.get("cxx")]


def variant(flagset, linking, strip):
    return f"{flagset}-{linking}-{strip}"
