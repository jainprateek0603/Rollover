# Review of the original idea

The starting pitch was: scan firmware binaries for 32-bit time handling, label each binary
"safe / at risk / unknown" from its imported symbols, later unpack images, run binaries
under QEMU with the clock past 2038, and add NTP/GPS checks. Research (see
[RESEARCH.md](RESEARCH.md)) confirms the gap but shows several claims are wrong,
incomplete or unsafe. Each item below lists the problem and the design response.

Status: this review predates the implementation and is kept as written. v1, v2 and v3
are the scope stages of [ARCHITECTURE.md](ARCHITECTURE.md) section 1, delivered over
releases 0.1 to 0.5; all three are part of 1.0.0. The one response not built yet is
the `utmp` check (RO-UTMP-001, future work in [STATUS.md](STATUS.md)).

## A. Classification claims

| # | Original claim | What is actually true | Design response |
|---|---|---|---|
| A1 | Architecture + C library + imported symbols classify most executables. | True only for libraries that rename symbols: glibc (opt-in, >= 2.34) and musl (>= 1.2.0, 32-bit archs). **uClibc-ng** switches `time_t` for the whole library with no renames (1.0.46+, default since 1.0.49); Bionic 32-bit is always 32-bit; static binaries have no imports. | Per-library strategies. uClibc-ng verdicts come from the **library**, not the binary. Static binaries go to runtime or heuristic paths or `unknown`. |
| A2 | "uClibc ... can use a 4-byte `time_t`." | Outdated. uClibc-ng has supported 64-bit `time_t` since 1.0.46 (2024) and Buildroot enables it when kernel headers are >= 5.1. | Timeline encoded in the knowledge base; the libc version decides which question to ask. |
| A3 | 32-bit binaries are the risk; 64-bit are fine. | ELF class is not `time_t` width: x32, riscv32, ARC and OpenRISC (glibc) are 32-bit ELF with 64-bit `time_t`; MIPS n32 runs on 64-bit CPUs with 32-bit `time_t`. 64-bit systems still fail through `utmp` (glibc < 2.40), ext4 128-byte inodes, XFS without `bigtime`, TZif v1 files, NTP era handling, and app code that stores time in 32 bits. | ABI table keyed by ELF class + `e_machine` + `e_flags` + libc. System-level checks independent of ELF class. |
| A4 | Label binaries "safe". | No static tool can prove that. A time64 binary can still truncate time internally. | No "safe" label. Outputs are facts (time ABI) plus findings with evidence and confidence; the clean state is "no issue found", with listed blind spots. |
| A5 | Any legacy time symbol means "at risk". | glibc's 92 time64 entry points include `ioctl`, `fcntl`, `prctl`, socket options, `stat`, `glob`: they prove 32-bit compilation, not wall-clock use. | Every symbol carries a category (`wallclock-read`, `deadline`, `file-time`, `abi-only`, ...). Risk depends on the category. |
| A6 | Each binary can be judged alone. | Data passes between objects: a time64 program calling a time32 library (or the reverse) corrupts `time_t`/`timespec` arguments. Debian renamed every affected library package (`t64` suffix) for this reason. | Dependency graph with symbol binding; findings for mixed-ABI edges and for programs that depend on time32 libraries. |
| A7 | Not mentioned: Go, Rust and other runtimes. | Go on 32-bit Linux: wall clock is right until 2106 (zero-extended), file times and `syscall.Timespec` break in 2038. Rust `std` on 32-bit glibc imports legacy `clock_gettime` only as a fallback after looking up `__clock_gettime64`. | Runtime detection (Go build info, Rust markers) with runtime-specific rules; prevents both false negatives (Go) and false positives (Rust). |
| A8 | Not mentioned: run-time symbol lookup and raw syscalls. | `dlsym(h, "clock_gettime")` and `syscall(SYS_clock_gettime, ...)` never appear as imports. musl even redirects `dlsym` itself to `__dlsym_time64`. | String and constant evidence (v1: names passed to `dlsym`; v3: syscall numbers). |
| A9 | Not mentioned: stripped section headers. | Embedded builds often run `sstrip`, removing section headers. Section-based parsers then find no `.dynsym` and no version tables. | Read the dynamic segment (`PT_DYNAMIC`, hash tables, `DT_VERSYM`, `DT_VERNEED`) when sections are missing. |

## B. System context (v2 in the original)

| # | Original | Correction | Design response |
|---|---|---|---|
| B1 | Check the kernel version. | Correct but incomplete: 32-bit kernels < 5.1 have no time64 syscalls (full support 5.6); 64-bit kernels serve 32-bit userland fine; `CONFIG_COMPAT_32BIT_TIME=n` makes old binaries fail **now**. Legacy syscalls truncate silently after 2038, they do not fail. | Model kernel arch and userland arch separately; read `vermagic` from modules (v1) and the kernel banner / embedded config (v2). |
| B2 | Check file-system timestamp limits. | Agreed. Concrete limits come from each kernel driver's `s_time_max`; small ext4 file systems made by e2fsprogs < 1.46.4 have 128-byte inodes. | Superblock parsers for ext2/3/4 and XFS; informational notes for 2106/2107 file systems. |
| B3 | Not mentioned: time zone data. | TZif version 1 cannot describe transitions after 2037. | TZif header check (v2). |

## C. Dynamic confirmation

| # | Original | Problem | Design response |
|---|---|---|---|
| C1 | Run binaries under QEMU user mode "with the clock set past 2038". | QEMU user mode has no clock: guest time calls are served by the host kernel, and time namespaces do not virtualise `CLOCK_REALTIME`. | Shift time on the **host side** of a dynamically linked `qemu-<arch>` with a preload shim that offsets `CLOCK_REALTIME`; QEMU converts to the guest ABI and truncates for time32 calls like a real kernel. Must be proven in a spike (QEMU may use raw syscalls for some paths; absolute-deadline waits pass unshifted times to the host). Fallback: full-system emulation with `-rtc base=` when the image boots. |
| C2 | Same. | QEMU user mode is **not a sandbox**: guest syscalls run on the host with the analyst's rights. Firmware binaries are untrusted code. | Every execution inside an OS sandbox (namespaces, no network, seccomp, rlimits, timeouts, throwaway copy). No sandbox, no execution. |
| C3 | Run "suspect binaries". | Most firmware daemons will not run headless (NVRAM, devices, config). | Purpose-built probes using the image's own tools: `date -u -d @2147483648` (needs no clock shift), clock read, file times, NTP client against a local fake server with era-1 timestamps. |

## D. NTP and GPS (v3 in the original)

| # | Original | Problem | Design response |
|---|---|---|---|
| D1 | Flag NTP code that mishandles February 2036. | A constant-based signature misfires: unsigned 32-bit arithmetic is accidentally right until 2106; widening to signed 64-bit first is what breaks. | Known-component data (BusyBox `ntpd` fixed in 1.37.0, ...) + dynamic NTP probe as the confirming test; constants only as low-confidence hints. |
| D2 | Flag GPS code that assumes a 10-bit week number. | The rollover lives in the receiver chip's firmware and its pivot date, not in the Linux rootfs. Userland usually gets NMEA. | Report GPS time consumers (gpsd, refclocks, PTP) and known-bad versions; state the external dependency instead of promising a check that cannot be done. |

## E. Scope, safety, delivery

| # | Issue | Design response |
|---|---|---|
| E1 | "Firmware images" implies RTOS and bare-metal devices too (common in hospitals and factories). | v1-v3 cover Linux and 32-bit Android userland. Other blobs are reported as not analysable. RTOS support is a separate research track. |
| E2 | Hostile input not considered: malformed ELF, symlink escapes, FIFOs, huge files, HTML in file names. | Threat model ([THREAT-MODEL.md](THREAT-MODEL.md)); root-confined path resolution; regular files only; limits; escaped HTML with a strict CSP; fuzzing. |
| E3 | unblob assumed safe. | Its Landlock sandbox limits writes only; reads of `/` and network stay open. Run it inside Rollover's own sandbox. |
| E4 | No accuracy plan. | Ground-truth corpus built with cross toolchains (arch x libc x `_TIME_BITS` x link x strip) and distro baselines with known answers; precision/recall gate in CI ([PLAN.md](PLAN.md)). |
| E5 | Prior art understated. | OpenEmbedded-Core already ships a build-time ELF check (`32bit-time`, glibc only). Rollover's value is post-build, multi-libc, linking, runtime and system context. |
| E6 | Failure modes not described. | Reports state the expected failure: `EOVERFLOW`/-1 (glibc >= 2.34, musl >= 1.2 legacy wrappers), wrap to 1901 (old libc + legacy syscalls), wrong file times, stuck or spinning deadline waits. |
| E7 | Urgency framed as "2038". | Far-future computations already overflow (certificates, licences, schedules). Reports say so. |
