//! Rule metadata (docs/RULES.md), used by findings and by `rollover explain`.

use rollover_model::{Confidence as C, Risk as R, Rollover as D, RuleInfo};

const REBUILD: &str = "Rebuild with -D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64 (glibc >= 2.34), against musl >= 1.2.0, or with uClibc-ng >= 1.0.46 and UCLIBC_USE_TIME64=y; for Bionic, move to a 64-bit ABI. Rebuilding changes the ABI of libraries that expose time_t: rebuild their users together.";
const DYN_LIMITS: &str = "Tests one tool on one code path under qemu-user with a shifted clock; absolute waits and kernel timestamps are not shifted (docs/SPIKE-QEMU-TIME.md). A hostile program can fake a pass, so a pass never removes a static finding.";
const DEAD_CODE: &str = "False positives: imports that are never called (dead code). False negatives: time kept in custom 32-bit fields; calls through dlopen()ed libraries.";

const fn rule(
    id: &'static str,
    title: &'static str,
    risk: R,
    confidence: Option<C>,
    rollover: Option<D>,
    trigger: &'static str,
    ships_in: &'static str,
) -> RuleInfo {
    RuleInfo {
        id,
        title,
        risk,
        confidence,
        rollover,
        trigger,
        failure_mode: None,
        remediation: None,
        limits: None,
        ships_in,
    }
}

const fn with(
    mut r: RuleInfo,
    failure_mode: Option<&'static str>,
    remediation: Option<&'static str>,
    limits: Option<&'static str>,
) -> RuleInfo {
    r.failure_mode = failure_mode;
    r.remediation = remediation;
    r.limits = limits;
    r
}

/// Every rule of docs/RULES.md, in catalogue order.
pub const RULES: &[RuleInfo] = &[
    with(
        rule(
            "RO-ABI-001",
            "32-bit time_t object reads or sets the wall clock",
            R::High,
            Some(C::High),
            Some(D::Unix2038),
            "Time32 object imports wallclock-read or wallclock-set symbols (time, gettimeofday, clock_gettime, settimeofday, clock_settime, adjtimex).",
            "v0.1",
        ),
        Some(
            "After 2038-01-19 the call fails with EOVERFLOW (glibc >= 2.34, musl >= 1.2) or returns a wrapped 1901 value (older C libraries); setting the time fails, so NTP synchronisation breaks.",
        ),
        Some(REBUILD),
        Some(DEAD_CODE),
    ),
    with(
        rule(
            "RO-ABI-002",
            "32-bit time_t object waits on absolute deadlines",
            R::High,
            Some(C::High),
            Some(D::Unix2038),
            "Time32 object imports deadline symbols (pthread_cond_timedwait, sem_timedwait, mq_timedsend, clock_nanosleep, ...).",
            "v0.1",
        ),
        Some(
            "Absolute timeouts past 2038 cannot be expressed: waits return at once (busy loops) or never.",
        ),
        Some(REBUILD),
        Some(DEAD_CODE),
    ),
    with(
        rule(
            "RO-ABI-003",
            "32-bit time_t object converts calendar time",
            R::Medium,
            Some(C::High),
            Some(D::Unix2038),
            "Time32 object imports conversion symbols (localtime, mktime, gmtime, ...).",
            "v0.1",
        ),
        Some("Dates past 2038 are wrong in logs, user interfaces and schedules."),
        Some(REBUILD),
        Some(DEAD_CODE),
    ),
    with(
        rule(
            "RO-ABI-004",
            "32-bit time_t object uses file times",
            R::Medium,
            Some(C::High),
            Some(D::Unix2038),
            "Time32 object imports file-time symbols (stat, utimensat, glob, fts, ...).",
            "v0.1",
        ),
        Some(
            "File times past 2038 cannot be read or set (EOVERFLOW or wrapped values); make-style logic breaks.",
        ),
        Some(REBUILD),
        Some(DEAD_CODE),
    ),
    with(
        rule(
            "RO-ABI-005",
            "32-bit time_t object uses relative timeouts or usage data only",
            R::Low,
            Some(C::High),
            Some(D::Unix2038),
            "Time32 object imports only interval, usage or ipc-metadata symbols.",
            "v0.1",
        ),
        Some(
            "Relative timeouts are mostly unaffected; usage and IPC timestamps are wrong after 2038.",
        ),
        Some(REBUILD),
        Some(DEAD_CODE),
    ),
    with(
        rule(
            "RO-ABI-006",
            "Object compiled with 32-bit time_t, no time calls seen",
            R::Info,
            Some(C::High),
            None,
            "Object imports only abi-only symbols (ioctl, fcntl, setsockopt, ...) in their 32-bit time_t form.",
            "v0.1",
        ),
        Some(
            "None by itself; marks the object as compiled with 32-bit time_t for ABI-mixing checks.",
        ),
        None,
        None,
    ),
    with(
        rule(
            "RO-ABI-007",
            "Object mixes 32-bit and 64-bit time entry points",
            R::Medium,
            Some(C::High),
            Some(D::Unix2038),
            "Object imports legacy and time64 variants together (Mixed): parts were compiled with different time_t widths.",
            "v0.1",
        ),
        Some(
            "The legacy parts fail after 2038; structures exchanged between the parts can be misread today.",
        ),
        Some(REBUILD),
        None,
    ),
    with(
        rule(
            "RO-ABI-008",
            "32-bit Bionic object uses time",
            R::High,
            Some(C::High),
            Some(D::Unix2038),
            "32-bit Bionic (Android) object with any time import: time_t is 32-bit on 32-bit Android.",
            "v0.1",
        ),
        Some("Wall-clock reads and conversions overflow in 2038."),
        Some("Move to a 64-bit ABI (arm64, x86-64)."),
        None,
    ),
    with(
        rule(
            "RO-ABI-009",
            "Object linked to a 32-bit time_t uClibc-ng",
            R::High,
            Some(C::Medium),
            Some(D::Unix2038),
            "Object linked to a uClibc-ng instance that is time32 (version < 1.0.46, or UCLIBC_USE_TIME64 off) and importing time symbols.",
            "v0.1",
        ),
        Some(
            "The whole C library uses 32-bit time_t: wall-clock reads, deadlines, conversions and file times fail after 2038.",
        ),
        Some(
            "Upgrade to uClibc-ng >= 1.0.46 built with UCLIBC_USE_TIME64=y and rebuild every program.",
        ),
        Some(
            "Symbol names carry no time_t information on uClibc-ng; the verdict rests on the library's version.",
        ),
    ),
    with(
        rule(
            "RO-ABI-010",
            "Time function looked up by name at run time",
            R::Medium,
            Some(C::Low),
            Some(D::Unix2038),
            "dlsym is imported and a legacy time-symbol name is present as a string, on a dual or redirect ABI.",
            "v0.1",
        ),
        Some(
            "dlsym(\"clock_gettime\") returns the legacy 32-bit entry point whatever the caller's time_t; a caller with 64-bit time_t then also misreads the structure.",
        ),
        Some(
            "Look up the time64 name (for example __clock_gettime64) or call the function directly.",
        ),
        Some("The string may be unrelated to a dlsym call."),
    ),
    with(
        rule(
            "RO-ABI-011",
            "Static binary: not analysable",
            R::Info,
            None,
            None,
            "Statically linked binary with no recognised language runtime, and the heuristics (v0.5) found no decisive evidence or did not run (--no-heuristics).",
            "v0.1",
        ),
        None,
        None,
        Some(
            "Stripped static glibc >= 2.31 binaries contain both the 32-bit and the time64 code paths; only a symbol table (or rollover confirm) tells which one the program calls. Static uClibc-ng binaries carry no version, so the UCLIBC_USE_TIME64 state stays unknown unless time64 system calls are present.",
        ),
    ),
    with(
        rule(
            "RO-HEU-001",
            "Static binary likely uses 32-bit time_t (heuristic)",
            R::High,
            Some(C::Medium),
            Some(D::Unix2038),
            "Static binary on a 32-bit ABI where the heuristics decide time32: the program calls legacy glibc time functions (symbol table), or the C library makes 32-bit time system calls and no time64 ones (musl < 1.2.0, glibc < 2.31), or Bionic.",
            "v0.5",
        ),
        Some(
            "The program reads, sets or waits on time through 32-bit time_t; after 2038-01-19 calls fail with EOVERFLOW (newer C libraries) or return wrapped 1901 values.",
        ),
        Some(REBUILD),
        Some(
            "Heuristic: dead code that calls a legacy function counts; system-call numbers loaded far from the call instruction or through tables are not seen. Measured on the corpus (docs/STATUS.md, corpus/evaluate-heuristics.py).",
        ),
    ),
    with(
        rule(
            "RO-HEU-002",
            "Static binary: time ABI from heuristics",
            R::Info,
            Some(C::Low),
            None,
            "Static binary whose time ABI the heuristics decided as time64 or none-observed (time64 system calls or time64 function calls, or an ABI with only 64-bit time_t); lists the evidence.",
            "v0.5",
        ),
        None,
        None,
        Some(
            "A static binary may contain time32 code the scan did not see (numbers loaded through tables, custom system-call wrappers, 32-bit time fields in program data).",
        ),
    ),
    with(
        rule(
            "RO-HEU-003",
            "Static binary: C++ library code uses 32-bit time_t",
            R::Medium,
            Some(C::Medium),
            Some(D::Unix2038),
            "Static glibc binary whose own code uses the time64 functions while C++ standard library code linked into it (for example std::chrono::system_clock::now) calls legacy 32-bit ones.",
            "v0.5",
        ),
        Some(
            "The C++ library part reads the clock through 32-bit time_t: std::chrono clocks fail or wrap after 2038-01-19 although the program was built with 64-bit time_t.",
        ),
        Some(
            "Link against a libstdc++ built with -D_TIME_BITS=64 (or GCC >= 14 configured for time64), or link it dynamically against a fixed library.",
        ),
        Some("Needs a symbol table; mangled names identify the library code."),
    ),
    with(
        rule(
            "RO-HEU-004",
            "64-bit time value truncated to 32 bits (heuristic)",
            R::Medium,
            Some(C::Low),
            Some(D::Unix2038),
            "x86-64 or AArch64 code whose first use of the 64-bit result of time() or mktime() is a 32-bit store, a 32-bit register copy or a sign extension of the low half.",
            "v0.5",
        ),
        Some(
            "The program keeps the time in a 32-bit field: after 2038-01-19 the stored value wraps to 1901 even though the C library and the ABI have 64-bit time_t.",
        ),
        Some("Store time values in time_t or int64_t fields."),
        Some(
            "Low confidence: a narrowing may be harmless (only the low bits used, for example as a seed); results of clock_gettime() and gettimeofday() are read from memory and are not followed.",
        ),
    ),
    with(
        rule(
            "RO-ABI-012",
            "Guarded time64 fallback runs on this C library",
            R::High,
            Some(C::Medium),
            Some(D::Unix2038),
            "Legacy clock_gettime plus a run-time lookup of __clock_gettime64 (Rust std), but the C library the object binds to lacks __clock_gettime64, so the 32-bit fallback runs.",
            "v0.1",
        ),
        Some("The program uses the 32-bit clock_gettime and fails after 2038."),
        Some("Upgrade the C library (glibc >= 2.34, musl >= 1.2.0)."),
        None,
    ),
    with(
        rule(
            "RO-LIB-001",
            "C library has no time64 entry points",
            R::High,
            Some(C::High),
            Some(D::Unix2038),
            "A C library in the root file system that objects bind to (or the default one of its ABI) cannot serve 64-bit time_t: glibc < 2.34 on a dual ABI, musl < 1.2.0 on a redirect ABI, uClibc-ng < 1.0.46.",
            "v0.1",
        ),
        Some("No program on this C library can be fixed without upgrading the C library first."),
        Some("Upgrade the C library, then rebuild the programs with 64-bit time_t."),
        None,
    ),
    with(
        rule(
            "RO-LIB-002",
            "Mixed-ABI library edge",
            R::Medium,
            Some(C::Low),
            Some(D::AlreadyNow),
            "A time64 object binds non-libc symbols from a time32 library, or the reverse (the library each import binds to comes from the loader search inside the root).",
            "v0.2",
        ),
        Some(
            "If the shared interface passes time_t, struct timespec, struct timeval or struct stat, the two sides disagree on its layout: values are misread or memory is corrupted today, not only after 2038.",
        ),
        Some(
            "Rebuild the library and every program that uses it with the same time_t width (64-bit).",
        ),
        Some(
            "Function signatures are invisible without debug information, so an interface that passes no time types is a false positive; confidence stays Low. Libraries loaded with dlopen() are not seen.",
        ),
    ),
    with(
        rule(
            "RO-LIB-003",
            "Inherited exposure from a library",
            R::Low,
            Some(C::Low),
            Some(D::Unix2038),
            "Object depends directly (DT_NEEDED, resolved inside the root) on a library outside the C library that has High findings.",
            "v0.2",
        ),
        Some(
            "Calls into the library may hit its 2038 failure; the symbols bound from the library are listed.",
        ),
        Some("Fix the library first (see its findings)."),
        Some(
            "Whether the object reaches the library's time code is not analysed; only direct dependencies are reported.",
        ),
    ),
    with(
        rule(
            "RO-LIB-004",
            "uClibc-ng with 64-bit time_t calls 32-bit kernel interfaces",
            R::High,
            Some(C::Low),
            Some(D::AlreadyNow),
            "uClibc-ng library whose difftime converts a 64-bit time_t (UCLIBC_USE_TIME64=y) but which makes no time64 system call and calls the legacy clock_gettime (built against kernel headers older than 5.1; heuristic).",
            "v0.5",
        ),
        Some(
            "clock_gettime passes a 16-byte struct timespec to the legacy system call, which fills 8 bytes: tv_sec carries the nanoseconds in its upper half, so times are wrong already now (measured under qemu-user in M4, docs/RESEARCH.md 2.3).",
        ),
        Some(
            "Rebuild uClibc-ng against kernel headers >= 5.1 (Buildroot does this unless the headers are older).",
        ),
        Some(
            "Measured under QEMU only, not on hardware; the scan sees system-call numbers, not the structure sizes the library passes.",
        ),
    ),
    with(
        rule(
            "RO-RT-001",
            "Go on a 32-bit port: file times and time setting break",
            R::Medium,
            Some(C::Medium),
            Some(D::Unix2038),
            "Go binary for linux/386, arm, mips or mipsle: syscall.Timespec is int32.",
            "v0.1",
        ),
        Some("File times past 2038 and time-setting calls break (golang/go#60248)."),
        Some("Move to a 64-bit port, or follow golang/go#60248."),
        Some(
            "Behaviour is tied to the Go version; the knowledge base records the versions checked.",
        ),
    ),
    with(
        rule(
            "RO-RT-002",
            "Go on a 32-bit port: wall clock valid until 2106",
            R::Info,
            Some(C::Medium),
            Some(D::Unix2106),
            "Same ports: runtime.walltime zero-extends 32-bit seconds from the kernel.",
            "v0.1",
        ),
        Some(
            "time.Now() stays correct until 2106-02-07 because the kernel truncates rather than fails.",
        ),
        None,
        None,
    ),
    with(
        rule(
            "RO-KRN-001",
            "32-bit kernel older than 5.1",
            R::High,
            Some(C::High),
            Some(D::Unix2038),
            "A 32-bit kernel older than Linux 5.1 (from kernel module vermagic, or from the version banner of a kernel in a firmware image whose word size is known): no time64 system calls.",
            "v0.1",
        ),
        Some("The whole system fails in 2038; time64 userland cannot run on it."),
        Some("Kernel 5.6 or later (prefer a maintained LTS)."),
        None,
    ),
    with(
        rule(
            "RO-KRN-002",
            "32-bit kernel 5.1-5.5",
            R::Medium,
            Some(C::Medium),
            Some(D::Unix2038),
            "A 32-bit kernel from Linux 5.1 to 5.5 (from kernel module vermagic or a version banner): time64 support incomplete.",
            "v0.1",
        ),
        None,
        Some("Kernel 5.6 or later (prefer a maintained LTS)."),
        None,
    ),
    with(
        rule(
            "RO-KRN-003",
            "CONFIG_COMPAT_32BIT_TIME=n with time32 objects",
            R::High,
            Some(C::High),
            Some(D::AlreadyNow),
            "The embedded configuration of a kernel in the image says `# CONFIG_COMPAT_32BIT_TIME is not set` while the analysed root has time32 or mixed objects.",
            "v0.3",
        ),
        Some(
            "The legacy 32-bit time system calls are not built in: time32 objects get ENOSYS from them today.",
        ),
        Some("Rebuild the time32 objects for time64, or enable CONFIG_COMPAT_32BIT_TIME."),
        Some(
            "Needs CONFIG_IKCONFIG in the kernel; without an embedded configuration the rule cannot fire. Kernels before 5.1 have no such option and always serve the 32-bit calls.",
        ),
    ),
    with(
        rule(
            "RO-FS-001",
            "ext2/3/4 with 128-byte inodes",
            R::Medium,
            Some(C::High),
            Some(D::Unix2038),
            "ext2/3/4 file system in the image whose superblock gives 128-byte inodes.",
            "v0.3",
        ),
        Some("128-byte inodes have no extra timestamp bits: file times cannot go past 2038-01-19."),
        Some(
            "Recreate the file system with 256-byte inodes (mke2fs -I 256), or run tune2fs -I 256 offline after a backup.",
        ),
        Some(
            "Only file systems at chunk offsets the extractor reports, or at the start of the image, are parsed; file-system images stored as files inside a root are not.",
        ),
    ),
    with(
        rule(
            "RO-FS-002",
            "XFS without bigtime",
            R::Medium,
            Some(C::High),
            Some(D::Unix2038),
            "XFS file system in the image without the bigtime feature (version 4, or version 5 with the bit clear).",
            "v0.3",
        ),
        Some("Inode timestamps are 32-bit seconds: file times cannot go past 2038-01-19."),
        Some(
            "xfs_admin -O bigtime=1 on the unmounted file system (xfsprogs >= 5.11); version 4 file systems must be recreated.",
        ),
        Some(
            "unblob has no XFS handler: Rollover probes the start of the image and of every unidentified stretch.",
        ),
    ),
    with(
        rule(
            "RO-FS-003",
            "File system limited to 2106/2107",
            R::Info,
            Some(C::High),
            Some(D::Unix2106),
            "SquashFS (from its superblock), or JFFS2, FAT or exFAT (from the extractor's handler name) in the image.",
            "v0.3",
        ),
        Some("Timestamps are unsigned 32-bit seconds (FAT: years up to 2107); no 2038 problem."),
        None,
        None,
    ),
    with(
        rule(
            "RO-FS-004",
            "Old mke2fs",
            R::Low,
            Some(C::Medium),
            Some(D::Unix2038),
            "mke2fs (or mkfs.ext2/3/4) from e2fsprogs < 1.46.4 in the root, version read from its strings.",
            "v0.3",
        ),
        Some(
            "File systems the device creates at run time (small data partitions, SD cards) get 128-byte inodes and stop at 2038.",
        ),
        Some("e2fsprogs >= 1.46.4, or pass -I 256 wherever the device runs mke2fs."),
        Some(
            "The version is the 1.x.y string closest to mke2fs's version format; a modified build can carry a misleading string (Medium confidence).",
        ),
    ),
    with(
        rule(
            "RO-TZ-001",
            "TZif version 1 only",
            R::Medium,
            Some(C::High),
            Some(D::Unix2038),
            "Every TZif file under usr/share/zoneinfo of the root is version 1.",
            "v0.3",
        ),
        Some(
            "Version 1 files carry only 32-bit transition times and no POSIX TZ footer: there are no rules after 2037, and what a reader does then depends on the reader.",
        ),
        Some("Regenerate the zoneinfo files with a current zic (version 2 or later data)."),
        Some(
            "Only usr/share/zoneinfo is searched (up to 5,000 TZif files); systems that use a TZ string (OpenWrt) have no zoneinfo to check.",
        ),
    ),
    rule(
        "RO-UTMP-001",
        "32-bit utmp/lastlog times",
        R::Low,
        Some(C::Medium),
        Some(D::Unix2038),
        "glibc < 2.40 with 32-bit signed utmp/lastlog times and utmp users.",
        "not built (future work; research item 6 answered in M6)",
    ),
    with(
        rule(
            "RO-NTP-001",
            "BusyBox ntpd before 1.37.0",
            R::High,
            Some(C::High),
            Some(D::Ntp2036),
            "BusyBox < 1.37.0 (version from its banner) whose applet table lists ntpd.",
            "v0.3",
        ),
        Some(
            "ntpd assumes NTP era 0 (1900-2036): server times after 2036-02-07 are read as dates in the past, and the clock is set to them.",
        ),
        Some("BusyBox >= 1.37.0, or backport commit 85acf71d."),
        Some(
            "Distributions may have backported the fix without changing the version; check the build's patches.",
        ),
    ),
    rule(
        "RO-NTP-002",
        "NTP offset constant without era handling",
        R::Low,
        Some(C::Low),
        Some(D::Ntp2036),
        "NTP offset constant present, no known era handling (heuristic).",
        "v0.5",
    ),
    rule(
        "RO-GPS-001",
        "GPS time consumer",
        R::Info,
        Some(C::Medium),
        Some(D::Wnro2038),
        "GPS time consumer present (gpsd, NTP refclock, ts2phc).",
        "v0.5",
    ),
    with(
        rule(
            "RO-GPS-002",
            "gpsd 3.20-3.22",
            R::Medium,
            Some(C::Medium),
            Some(D::AlreadyNow),
            "gpsd 3.20-3.22 in the root (jumped back 1024 weeks in October 2021).",
            "v0.3",
        ),
        Some("Reported times are 1024 weeks (about 19.6 years) in the past since 2021-10-24."),
        Some("gpsd >= 3.23.1."),
        Some("The version is the 3.x string closest to gpsd's -V format (Medium confidence)."),
    ),
    with(
        rule(
            "RO-DYN-001",
            "epoch probe failed",
            R::High,
            Some(C::High),
            Some(D::Unix2038),
            "date -u -d @2147483648 +%Y does not print 2038 (control @2147483647 does).",
            "v0.4",
        ),
        Some(
            "The root's date cannot represent or format times after 2038-01-19T03:14:07Z; programs built the same way fail likewise.",
        ),
        Some(REBUILD),
        Some(DYN_LIMITS),
    ),
    with(
        rule(
            "RO-DYN-002",
            "clock probe failed",
            R::High,
            Some(C::High),
            Some(D::Unix2038),
            "date -u +%s with the wall clock shifted past 2038 does not print the virtual time (control at 2147480000 does).",
            "v0.4",
        ),
        Some(
            "After 2038-01-19 the program reads an error, -1 or a wrapped 1901 time from the clock.",
        ),
        Some(REBUILD),
        Some(DYN_LIMITS),
    ),
    with(
        rule(
            "RO-DYN-003",
            "filetime probe failed",
            R::Medium,
            Some(C::High),
            Some(D::Unix2038),
            "touch -d @2147483700 and stat -c %Y (or date -r) do not give 2147483700 (control 2147480000 does).",
            "v0.4",
        ),
        Some(
            "File times after 2038 are rejected, stored wrapped or displayed wrapped; the detail says whether date -r reads the stored time correctly.",
        ),
        Some(REBUILD),
        Some(DYN_LIMITS),
    ),
    with(
        rule(
            "RO-DYN-004",
            "ntp probe failed",
            R::High,
            Some(C::High),
            Some(D::Ntp2036),
            "ntpd -n -q against a fake server in NTP era 1 sets a time outside era 1 (control in era 0 sets the right time).",
            "v0.4",
        ),
        Some("After 2036-02-07 the NTP client sets the clock to 1900 or another wrong era."),
        Some(
            "Use an NTP client that resolves the era from a time reference (RFC 5905 section 6, RFC 4330 section 3): BusyBox ntpd 1.37.0 or later, a current chrony or ntpsec.",
        ),
        Some(DYN_LIMITS),
    ),
    with(
        rule(
            "RO-DYN-005",
            "bin probe differs",
            R::Low,
            Some(C::Low),
            Some(D::Unix2038),
            "Exit status or output of PATH --version differs between 2037-06-01 and 2039-06-01.",
            "v0.4",
        ),
        None,
        None,
        Some("Low specificity: the output may legitimately contain the date. One code path."),
    ),
    with(
        rule(
            "RO-BASE-001",
            "Distribution baseline implies 32-bit time_t",
            R::Info,
            Some(C::Low),
            Some(D::Unix2038),
            "Distribution or build system implies a 32-bit time_t userland: OpenWrt <= 21.02, Debian <= 12 on 32-bit, Debian i386, Ubuntu armhf <= 23.10, Android 32-bit.",
            "v0.1",
        ),
        None,
        None,
        Some("A baseline sets expectations only; vendor firmware mixes old and new binaries."),
    ),
    rule(
        "RO-META-001",
        "Not Linux ELF userland",
        R::Info,
        None,
        None,
        "The input or part of it is not Linux ELF userland (no ELF files, unknown machine, kernel or relocatable objects).",
        "v0.1",
    ),
    with(
        rule(
            "RO-META-002",
            "Blind spots of static analysis",
            R::Info,
            None,
            None,
            "Always reported: what static analysis of imports cannot see.",
            "v0.1",
        ),
        None,
        None,
        Some(
            "Not visible: functions reached through dlopen() or LD_PRELOAD; time kept in custom 32-bit storage; far-future arithmetic (for example certificate validity or 'now + 20 years'); 32-bit time fields in protocols and file formats.",
        ),
    ),
];

/// Looks up a rule by ID (case-insensitive).
pub fn rule_info(id: &str) -> Option<&'static RuleInfo> {
    RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_documented() {
        let rules_md = include_str!("../../../docs/RULES.md");
        let mut seen = std::collections::HashSet::new();
        for r in RULES {
            assert!(seen.insert(r.id), "duplicate {}", r.id);
            assert!(
                rules_md.contains(&format!("| {} |", r.id)),
                "{} not in RULES.md",
                r.id
            );
        }
        // Every rule in RULES.md is in the catalogue.
        for line in rules_md.lines().filter(|l| l.starts_with("| RO-")) {
            let id = line.split('|').nth(1).unwrap().trim();
            assert!(rule_info(id).is_some(), "{id} missing from the catalogue");
        }
        assert_eq!(rule_info("ro-abi-001").unwrap().id, "RO-ABI-001");
    }
}
