#!/usr/bin/env python3
"""Generate data/syscalls.toml from the Linux kernel's system-call tables.

The syscall-number scan of rollover-heur (docs/ARCHITECTURE.md section 14) needs the
numbers of the time-related system calls per ABI. They are not typed in by hand: this
script reads the kernel's `syscall.tbl` files at a pinned tag and keeps the calls named
in NAMES below. Only the classification (legacy 32-bit time, 64-bit time on a 32-bit
ABI, native 64-bit) and the risk category of each call are curated here.

Standard library only. Usage:
    python3 tools/sysgen.py [--ref v6.12] [-o data/syscalls.toml]

The default base URL is GitHub's read-only mirror of the kernel repository; override
with --base.
"""
import argparse
import sys
import urllib.request

BASE = "https://raw.githubusercontent.com/torvalds/linux/{ref}/"

# (ABI id in data/abi.toml, table, ABIs selected from the table, number offset).
# The selected ABIs follow arch/*/kernel/Makefile.syscalls and scripts/Makefile.asm-headers
# (generic 32-bit: common,32; 64-bit: common,64; plus the architecture's own).
ABIS = [
    ("arm", "arch/arm/tools/syscall.tbl", {"common", "eabi"}, 0),
    ("i386", "arch/x86/entry/syscalls/syscall_32.tbl", {"i386"}, 0),
    ("x86_64", "arch/x86/entry/syscalls/syscall_64.tbl", {"common", "64"}, 0),
    ("mips-o32", "arch/mips/kernel/syscalls/syscall_o32.tbl", {"o32"}, 4000),
    ("mips-n32", "arch/mips/kernel/syscalls/syscall_n32.tbl", {"n32"}, 6000),
    ("mips64-n64", "arch/mips/kernel/syscalls/syscall_n64.tbl", {"n64"}, 5000),
    ("ppc32", "arch/powerpc/kernel/syscalls/syscall.tbl", {"common", "32", "nospu"}, 0),
    ("ppc64", "arch/powerpc/kernel/syscalls/syscall.tbl", {"common", "64", "nospu"}, 0),
    ("riscv32", "scripts/syscall.tbl", {"common", "32", "riscv", "memfd_secret"}, 0),
    ("riscv64", "scripts/syscall.tbl", {"common", "64", "riscv", "rlimit", "memfd_secret"}, 0),
    # arch/arm64/tools/syscall_64.tbl is a symbolic link to scripts/syscall.tbl.
    ("aarch64", "scripts/syscall.tbl",
     {"common", "64", "renameat", "rlimit", "memfd_secret"}, 0),
]

# Time-related calls: name -> category (data/time-symbols.toml categories). On ABIs where
# the legacy name passes 32-bit times its class is "time32"; on 64-bit ABIs it is "native64".
LEGACY = {
    "time": "wallclock-read",
    "gettimeofday": "wallclock-read",
    "clock_gettime": "wallclock-read",
    "stime": "wallclock-set",
    "settimeofday": "wallclock-set",
    "adjtimex": "wallclock-set",
    "clock_settime": "wallclock-set",
    "clock_adjtime": "wallclock-set",
    "futex": "deadline",
    "clock_nanosleep": "deadline",
    "timer_settime": "deadline",
    "timerfd_settime": "deadline",
    "mq_timedsend": "deadline",
    "mq_timedreceive": "deadline",
    "semtimedop": "deadline",
    "rt_sigtimedwait": "deadline",
    "pselect6": "deadline",
    "ppoll": "deadline",
    "io_getevents": "deadline",
    "io_pgetevents": "deadline",
    "recvmmsg": "deadline",
    "utime": "file-time",
    "utimes": "file-time",
    "futimesat": "file-time",
    "utimensat": "file-time",
    "nanosleep": "interval",
    "select": "interval",
    "_newselect": "interval",
    "sched_rr_get_interval": "interval",
    "clock_getres": "interval",
    "timer_gettime": "interval",
    "timerfd_gettime": "interval",
}

# The 64-bit time calls of 32-bit ABIs (Linux 5.1, numbers 403-423 on every ABI).
TIME64 = {
    "clock_gettime64": "wallclock-read",
    "clock_settime64": "wallclock-set",
    "clock_adjtime64": "wallclock-set",
    "clock_getres_time64": "interval",
    "clock_nanosleep_time64": "deadline",
    "timer_gettime64": "interval",
    "timer_settime64": "deadline",
    "timerfd_gettime64": "interval",
    "timerfd_settime64": "deadline",
    "utimensat_time64": "file-time",
    "pselect6_time64": "deadline",
    "ppoll_time64": "deadline",
    "io_pgetevents_time64": "deadline",
    "recvmmsg_time64": "deadline",
    "mq_timedsend_time64": "deadline",
    "mq_timedreceive_time64": "deadline",
    "semtimedop_time64": "deadline",
    "rt_sigtimedwait_time64": "deadline",
    "futex_time64": "deadline",
    "sched_rr_get_interval_time64": "interval",
}

# statx returns 64-bit file times on every ABI (Linux 4.11).
NEUTRAL = {"statx": "file-time"}


def fetch(base, ref, path, cache):
    url = base.format(ref=ref) + path
    if url not in cache:
        with urllib.request.urlopen(url, timeout=60) as r:
            cache[url] = r.read().decode()
    return cache[url]


def parse(text, abis, offset):
    out = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 3 or parts[1] not in abis:
            continue
        nr, name = int(parts[0]) + offset, parts[2]
        if name in out.values() and nr in out:
            continue
        out[nr] = name
    return out


def classify(abi_id, name):
    bits64 = abi_id in ("x86_64", "mips64-n64", "ppc64", "riscv64", "aarch64")
    if name in TIME64:
        return "time64", TIME64[name]
    if name in LEGACY:
        return ("native64" if bits64 else "time32"), LEGACY[name]
    if name in NEUTRAL:
        return "neutral", NEUTRAL[name]
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ref", default="v6.12")
    ap.add_argument("--base", default=BASE)
    ap.add_argument("-o", "--output", default="data/syscalls.toml")
    args = ap.parse_args()
    cache = {}
    lines = [
        "# GENERATED by tools/sysgen.py from the Linux kernel's system-call tables - do not",
        "# edit by hand. Classes: time32 = legacy call with 32-bit times on a 32-bit ABI;",
        "# time64 = its 64-bit replacement (Linux 5.1); native64 = the same call on a 64-bit",
        "# ABI; neutral = 64-bit times on every ABI.",
        "",
        "[meta]",
        'schema = "rollover.syscalls/1"',
        f'source = "{args.base.format(ref=args.ref)}"',
        f'kernel = "{args.ref}"',
        "",
    ]
    for abi_id, path, abis, offset in ABIS:
        table = parse(fetch(args.base, args.ref, path, cache), abis, offset)
        rows = []
        for nr in sorted(table):
            c = classify(abi_id, table[nr])
            if c:
                rows.append((nr, table[nr], *c))
        if not any(r[2] == "time64" for r in rows) and abi_id not in (
            "x86_64", "mips64-n64", "ppc64", "riscv64", "aarch64"
        ):
            sys.exit(f"{abi_id}: no time64 calls found in {path}")
        lines.append("[[abi]]")
        lines.append(f'id = "{abi_id}"')
        lines.append(f'table = "{path}"')
        lines.append("syscalls = [")
        for nr, name, cls, cat in rows:
            lines.append(
                f'  {{ nr = {nr}, name = "{name}", class = "{cls}", category = "{cat}" }},'
            )
        lines.append("]")
        lines.append("")
    out = "\n".join(lines)
    if args.output == "-":
        sys.stdout.write(out)
    else:
        with open(args.output, "w") as f:
            f.write(out)


if __name__ == "__main__":
    main()
