#!/usr/bin/env python3
"""Generate data/time-symbols.toml from upstream glibc and musl sources.

The legacy -> time64 symbol pairs are not typed in by hand: they are read from
glibc's libc.abilist files and public headers (__REDIRECT declarations) and from
musl's public headers (__REDIR declarations) at pinned release tags. Only the
risk category of each function is curated here (CATEGORY below).

Standard library only. Usage:
    python3 tools/kbgen.py [--glibc-ref glibc-2.42] [--musl-ref v1.2.6] [-o data/time-symbols.toml]

Default base URLs point at read-only GitHub mirrors of the official repositories
(sourceware.org glibc, git.musl-libc.org musl); override with --glibc-base / --musl-base.
"""
import argparse
import re
import sys
import urllib.request

GLIBC_BASE = "https://raw.githubusercontent.com/bminor/glibc/{ref}/"
MUSL_BASE = "https://raw.githubusercontent.com/ifduyue/musl/{ref}/"

ABILIST_32 = "sysdeps/unix/sysv/linux/arm/le/libc.abilist"
ABILIST_64 = "sysdeps/unix/sysv/linux/x86_64/64/libc.abilist"
ABILIST_CHECK = [
    "sysdeps/unix/sysv/linux/i386/libc.abilist",
    "sysdeps/unix/sysv/linux/mips/mips64/n32/libc.abilist",
]

GLIBC_HEADERS = """
time/time.h time/sys/time.h io/sys/stat.h io/fcntl.h io/utime.h io/ftw.h io/fts.h
io/sys/poll.h io/bits/poll2.h posix/glob.h posix/sched.h posix/sys/wait.h
resource/sys/resource.h misc/sys/select.h misc/sys/ioctl.h socket/sys/socket.h
signal/signal.h rt/aio.h rt/mqueue.h sysvipc/sys/msg.h sysvipc/sys/sem.h
sysvipc/sys/shm.h sysdeps/nptl/pthread.h sysdeps/pthread/semaphore.h
sysdeps/pthread/threads.h sysdeps/unix/sysv/linux/sys/timex.h
sysdeps/unix/sysv/linux/sys/timerfd.h sysdeps/unix/sysv/linux/sys/epoll.h
sysdeps/unix/sysv/linux/sys/prctl.h sysdeps/unix/sysv/linux/bits/time.h
resolv/netdb.h
""".split()

MUSL_HEADERS = """
time.h sys/time.h sys/stat.h sys/select.h sys/resource.h sys/wait.h sys/timex.h
sys/timerfd.h sys/sem.h sys/msg.h sys/shm.h mqueue.h pthread.h semaphore.h
threads.h sched.h signal.h aio.h utime.h sys/socket.h poll.h dlfcn.h utmpx.h
sys/timeb.h netdb.h sys/epoll.h
""".split()

# Legacy names that no header redirects but old binaries still import.
# (legacy, time64 target): kept only if the legacy name exists in the 32-bit abilist.
GLIBC_EXTRA = [
    ("__ppoll_chk", "__ppoll64_chk"),          # _FORTIFY_SOURCE variant of ppoll
    ("__xstat", "__stat64_time64"),            # binaries built against glibc < 2.33
    ("__xstat64", "__stat64_time64"),
    ("__fxstat", "__fstat64_time64"),
    ("__fxstat64", "__fstat64_time64"),
    ("__lxstat", "__lstat64_time64"),
    ("__lxstat64", "__lstat64_time64"),
    ("__fxstatat", "__fstatat64_time64"),
    ("__fxstatat64", "__fstatat64_time64"),
]

# Curated: what a call does with time, which drives risk. Keyed by legacy name.
#   wallclock-read  reads the real-time clock
#   wallclock-set   sets or slews the real-time clock
#   deadline        takes a time that may be an absolute deadline (often CLOCK_REALTIME)
#   conversion      converts or formats time_t values
#   file-time       reads or writes file timestamps (struct stat, utimes, ...)
#   interval        relative durations: timeouts, intervals, resolution
#   usage           resource-usage durations (struct rusage)
#   ipc-metadata    SysV IPC *_ds time fields
#   abi-only        no time semantics by itself; proves 32-bit time_t compilation
CATEGORY = {}
def _cat(name, *syms):
    for s in syms:
        CATEGORY[s] = name

_cat("wallclock-read", "time", "gettimeofday", "clock_gettime", "timespec_get",
     "ntp_gettime", "ntp_gettimex", "ftime")
_cat("wallclock-set", "settimeofday", "clock_settime", "stime", "adjtime", "adjtimex",
     "ntp_adjtime", "clock_adjtime")
_cat("deadline", "pthread_cond_timedwait", "pthread_cond_clockwait",
     "pthread_mutex_timedlock", "pthread_mutex_clocklock",
     "pthread_rwlock_timedrdlock", "pthread_rwlock_timedwrlock",
     "pthread_rwlock_clockrdlock", "pthread_rwlock_clockwrlock",
     "pthread_timedjoin_np", "pthread_clockjoin_np", "sem_timedwait", "sem_clockwait",
     "mq_timedsend", "mq_timedreceive", "cnd_timedwait", "mtx_timedlock",
     "clock_nanosleep", "timer_settime", "timerfd_settime")
_cat("conversion", "localtime", "localtime_r", "gmtime", "gmtime_r", "mktime",
     "timelocal", "timegm", "ctime", "ctime_r", "difftime")
_cat("file-time", "stat", "stat64", "fstat", "fstat64", "lstat", "lstat64", "fstatat",
     "fstatat64", "__xstat", "__xstat64", "__fxstat", "__fxstat64", "__lxstat",
     "__lxstat64", "__fxstatat", "__fxstatat64", "utime", "utimes", "futimes",
     "lutimes", "futimesat", "utimensat", "futimens", "glob", "glob64", "globfree",
     "globfree64", "ftw", "ftw64", "nftw", "nftw64", "fts_open", "fts_read",
     "fts_children", "fts_set", "fts_close", "fts64_open", "fts64_read",
     "fts64_children", "fts64_set", "fts64_close")
_cat("interval", "nanosleep", "select", "pselect", "ppoll", "__ppoll_chk", "epoll_pwait2",
     "sigtimedwait", "semtimedop", "aio_suspend", "gai_suspend", "thrd_sleep",
     "setitimer", "getitimer", "timer_gettime", "timerfd_gettime", "clock_getres",
     "timespec_getres", "sched_rr_get_interval", "recvmmsg")
_cat("usage", "getrusage", "wait3", "wait4")
_cat("ipc-metadata", "msgctl", "semctl", "shmctl")
_cat("abi-only", "ioctl", "fcntl", "fcntl64", "prctl", "getsockopt", "setsockopt",
     "recvmsg", "sendmsg", "sendmmsg", "dlsym")

REDIRECT = re.compile(
    r"__REDIRECT(?:_NTH|_NTHNL)?\s*\(\s*(\w+)\s*,\s*\((?:[^()]|\([^()]*\))*\)\s*,\s*(\w+)\s*\)",
    re.S)
REDIR = re.compile(r"__REDIR\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*;")


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read().decode("utf-8")


def abilist(text):
    """name -> (major, minor) of its first GLIBC_x.y version."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].startswith("GLIBC_"):
            continue
        ver = tuple(int(x) for x in parts[0][6:].split(".")[:2])
        if parts[1] not in out or ver < out[parts[1]]:
            out[parts[1]] = ver
    return out


def glibc(base):
    a32 = abilist(fetch(base + ABILIST_32))
    a64 = abilist(fetch(base + ABILIST_64))
    t64 = {n: v for n, v in a32.items() if v >= (2, 34) and n not in a64}
    for path in ABILIST_CHECK:
        other = abilist(fetch(base + path))
        s = {n for n, v in other.items() if v >= (2, 34) and n not in a64}
        if s != set(t64):
            sys.exit(f"time64 set differs in {path}: {sorted(s ^ set(t64))}")
    pairs = {}
    for h in GLIBC_HEADERS:
        for legacy, target in REDIRECT.findall(fetch(base + h)):
            if target in t64 and legacy in a32:
                pairs.setdefault(target, set()).add(legacy)
    for legacy, target in GLIBC_EXTRA:
        if legacy in a32 and target in t64:
            pairs.setdefault(target, set()).add(legacy)
    missing = sorted(set(t64) - set(pairs))
    if missing:
        sys.exit(f"glibc time64 symbols without a legacy name: {missing}")
    return [(t, sorted(pairs[t]), "%d.%d" % t64[t]) for t in sorted(t64)]


def musl(base):
    pairs = {}
    for h in MUSL_HEADERS:
        for legacy, target in REDIR.findall(fetch(base + "include/" + h)):
            pairs.setdefault(target, set()).add(legacy)
    return [(t, sorted(pairs[t])) for t in sorted(pairs)]


def category(legacy_names):
    cats = {CATEGORY.get(n) for n in legacy_names}
    if None in cats or len(cats) != 1:
        sys.exit(f"uncategorised or ambiguous: {legacy_names} -> {cats}")
    return cats.pop()


def q(s):
    return '"' + s + '"'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--glibc-ref", default="glibc-2.42")
    ap.add_argument("--musl-ref", default="v1.2.6")
    ap.add_argument("--glibc-base", default=GLIBC_BASE)
    ap.add_argument("--musl-base", default=MUSL_BASE)
    ap.add_argument("-o", "--output", default="data/time-symbols.toml")
    args = ap.parse_args()

    g = glibc(args.glibc_base.format(ref=args.glibc_ref))
    m = musl(args.musl_base.format(ref=args.musl_ref))

    out = [
        "# GENERATED by tools/kbgen.py - do not edit by hand.",
        f"# glibc {args.glibc_ref}: {ABILIST_32} vs {ABILIST_64} + header __REDIRECTs",
        f"# musl {args.musl_ref}: include/*.h __REDIRs",
        "",
        "[meta]",
        f"glibc_ref = {q(args.glibc_ref)}",
        f"musl_ref = {q(args.musl_ref)}",
        f"glibc_count = {len(g)}",
        f"musl_count = {len(m)}",
        "",
    ]
    for t, legacy, since in g:
        out += ["[[glibc]]", f"time64 = {q(t)}",
                "legacy = [" + ", ".join(q(x) for x in legacy) + "]",
                f"since = {q(since)}", f"category = {q(category(legacy))}", ""]
    for t, legacy in m:
        out += ["[[musl]]", f"time64 = {q(t)}",
                "legacy = [" + ", ".join(q(x) for x in legacy) + "]",
                f"category = {q(category(legacy))}", ""]
    with open(args.output, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    print(f"wrote {args.output}: glibc {len(g)}, musl {len(m)}", file=sys.stderr)


if __name__ == "__main__":
    main()
