# Spike: guest time under qemu-user (M4, decision D8)

Date: 2026-12-10. Question (PLAN M4 step 1, RESEARCH 12 item 3): which guest time system
calls does QEMU user mode serve through host C library calls that an `LD_PRELOAD` library
in the host-side, dynamically linked `qemu-<arch>` can interpose, and which go to the host
kernel as raw system calls? The answer decides between the host-side clock shim (D8) and
full-system emulation.

**Result: go for D8.** Every guest path that reads or sets the wall clock reaches the shim
on arm, i386 and mips (o32, both endiannesses), for glibc, musl and uClibc-ng guests with
32- and 64-bit `time_t`. Not covered: absolute deadlines that QEMU passes to the host
kernel (`clock_nanosleep` with `TIMER_ABSTIME`, futex waits with an absolute
`CLOCK_REALTIME` deadline as glibc uses them) and timestamps the host kernel writes itself
(file times set to "now"). The probes of `rollover confirm` avoid both. Full-system
emulation is not needed for the probes and was not built.

## Setup

| Item | Value |
|---|---|
| QEMU | `qemu-user` 1:8.2.2+ds-0ubuntu1.20 (Ubuntu 24.04), dynamically linked against glibc 2.39 (`ldd /usr/bin/qemu-arm`) |
| Shim | [`shim/rollover-timeshim.c`](../shim/rollover-timeshim.c), built with `cc -shared -fPIC -O2 ... -ldl` |
| Guest probe | [`corpus/spike/timepaths.c`](../corpus/spike/timepaths.c), linked statically with each toolchain |
| Runner | [`corpus/spike/run.py`](../corpus/spike/run.py): `python3 corpus/spike/run.py` |
| Sandbox | bubblewrap, all namespaces, uid 65534, no capabilities (guest attempts to set the clock fail with `EPERM` instead of reaching the host) |
| Toolchains | Ubuntu armhf glibc 2.39 (default t64, `time32` flags), Ubuntu i686 glibc 2.39 (default t32, `time64` flags), Bootlin armv7 glibc 2.39 (t32 / t64), armv7 musl 1.2.5 and 1.1.24, armv7 uClibc-ng 1.0.50 (time64), i686 musl 1.2.5, mips32el uClibc-ng 1.0.50 (time64) and 1.0.43, mips32 (big-endian) glibc 2.39 (t32 / t64): 14 builds |
| Modes | `plain` (no shim), `pre2038` (virtual time 2038-01-01T00:00:00Z = 2145916800), `post2038` (2038-01-19T03:14:30Z = 2147483670) |

QEMU source references are to tag v8.2.2, `linux-user/syscall.c`.

## Covered: guest paths that reach host library calls

| Guest path | QEMU 8.2.2 implementation | pre2038 (14 builds) |
|---|---|---|
| `time` (i386, mips) | `time(&host_time)` (line 9240) | virtual in 7 of 7 builds that have it |
| `gettimeofday` (legacy) | `gettimeofday(&tv, &tz)` (line 10207) | virtual 12/12 |
| `clock_gettime` (legacy) and `clock_gettime64` | `clock_gettime(arg1, &ts)` (lines 12578, 12589) | virtual 12/12 and 7/7 |
| C library `time`, `gettimeofday`, `clock_gettime` (REALTIME, REALTIME_COARSE, TAI) | through the system calls above; on arm and i386 the C library uses QEMU's guest vDSO, whose entries are plain system calls (`linux-user/{arm,i386}/vdso.S`); mips has no QEMU vDSO | virtual 12/14 (the 2 others: uClibc-ng 1.0.50 time64 bug, below) |
| `adjtimex` / `clock_adjtime` read (`modes = 0`) | `adjtimex(&host_buf)` (line 10971), `clock_adjtime(arg1, &htx)` (10988, 11003) | `.time` virtual 12/14 |
| `settimeofday`, `clock_settime`, `stime` | `settimeofday(ptv, ptz)` (10239), `clock_settime(...)` (9416, 12557, 12569) | the shim moves the virtual clock: 14/14; the following read shows the new time in 12/14 |
| `adjtimex` with `ADJ_SETOFFSET`; slews (`ADJ_OFFSET`, `ADJ_FREQUENCY`, ...) | as above | offset moved 14/14; slews logged, not passed to the kernel |
| `timerfd_settime` / `timer_settime` with an absolute deadline | `timerfd_settime(...)` (13488, 13511), `timer_settime(...)` (13322, 13348) | the shim translates the deadline: a deadline 1 s in the guest's past expires at once in 12/14 |

Without the shim (`plain`) every read gives host time, and every attempt to set the clock
reaches the host kernel: in the sandbox it fails with `EPERM`. **Run as root outside a
sandbox, the guest sets the host's clock.** This happened twice during the spike, before
the probe was changed to set the clock only with `--set`, which `run.py` passes inside
the sandbox. `rollover confirm` always loads the shim, and the execution sandbox adds a
seccomp rule that denies `settimeofday` and `clock_settime` (see ARCHITECTURE 12.1).

After the 2038 rollover (`post2038`) the shim gives QEMU's conversion code the right time
and the guest sees what a real kernel would give it: every legacy 32-bit call
(`time`, `gettimeofday`, `clock_gettime`) returns the value truncated to 32 bits (12/12;
`host_to_target_timespec` stores `tv_sec` into an `abi_long`, like the kernel's
`put_old_timespec32`); `clock_gettime64` stays correct (7/7); glibc time32 builds return
`-1`/`EOVERFLOW` from `time`, `gettimeofday` and `clock_gettime`; musl 1.1.24 and
uClibc-ng 1.0.43 return the wrapped 1901 value; all time64 builds show the virtual time.

## Not covered: raw host system calls and kernel timestamps

| Guest path | QEMU 8.2.2 implementation | Measured (pre2038) | Effect |
|---|---|---|---|
| `clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME)` | `safe_clock_nanosleep` (12625, 12649): raw system call | blocked in 14/14 (a deadline 1 s in the guest's past is about 11 years ahead on the host) | waits until the host reaches the deadline |
| futex waits with absolute `CLOCK_REALTIME` deadline (`pthread_cond_timedwait`, `sem_timedwait`) | `safe_futex` (7722-7734): raw system call | glibc: blocked 8/8; musl: expired 3/3 (musl converts the deadline to a relative timeout with `clock_gettime`); uClibc-ng 1.0.43: expired; uClibc-ng 1.0.50 time64: not meaningful (its clock reads are wrong, below; `sem_timedwait` on mips32el blocked in the first run and expired in the second) | glibc programs with timed waits hang or wait for the wrong time |
| `mq_timedsend`, `mq_timedreceive`, `semtimedop`, `ppoll`, `pselect6` | `safe_*` raw system calls (12834-12910, 4098, 1542, 1326) | not measured (`semtimedop`, `ppoll`, `pselect6` take relative timeouts and need no shift) | absolute message-queue deadlines are not shifted |
| file times set to "now" (`utimensat` with `NULL`/`UTIME_NOW`, writes, file creation) | `sys_utimensat` is a raw `_syscall4` (465); other timestamps come from the host kernel | host time in 14/14 | new files carry real host time |
| file times set explicitly | `sys_utimensat` with the guest's value | 2147483700 stored and read back by all 6 time64 builds; all 8 time32 builds read back a wrapped value | no shift needed; this is what the `filetime` probe tests |

QEMU's `-strace` (`-d strace`) prints each guest system call by its guest name
(`clock_gettime` versus `clock_gettime64`), which tells which ABI a program used at run
time; `rollover confirm` records these counts.

## Finding outside the question: uClibc-ng 1.0.50 time64 (Bootlin 2024.05-1)

In the Bootlin `armv7-eabihf--uclibc--stable-2024.05-1` and
`mips32el--uclibc--stable-2024.05-1` toolchains (uClibc-ng 1.0.50,
`__UCLIBC_USE_TIME64__ 1`, kernel headers 4.19.255, which lack `__NR_clock_gettime64`),
the C library's `clock_gettime` calls the legacy 32-bit system call with a 16-byte
64-bit `struct timespec`: `qemu-arm -strace` shows
`clock_gettime(CLOCK_REALTIME,...) = 0 ({tv_sec = 1796916635,tv_nsec = 22830532})` and the
program reads `tv_sec = 98056390087198107`, whose high 32 bits are the nanoseconds
(22830532) and low 32 bits the seconds. `time`, `gettimeofday`, `adjtimex` and the
clock reads after `settimeofday` are affected the same way. This is the C library's
conversion, not QEMU's: QEMU writes the same two 32-bit fields a kernel writes for the
legacy call. Consequence for Rollover: on these builds the `clock` probe fails although the
static analysis reports `time_t` as 64-bit (expected and documented in the M4 results).

## Decision

D8 accepted: host-side shim on dynamically linked qemu-user. Conditions, all enforced by
`rollover confirm`:

1. `qemu-<arch>` must be dynamically linked (a `PT_INTERP` header); a static QEMU ignores
   `LD_PRELOAD`, and the clock-shift probes (`clock`, `ntp`, `bin`) are refused with it.
2. Every probe runs with the shim loaded; probes that need no shift run at offset 0.
3. Probes avoid absolute waits; a probe that runs into its wall-clock limit is reported as
   inconclusive (THREAT-MODEL T11).
4. Each clock-shift probe has a control run before 2038 that must show the virtual time;
   otherwise the result is inconclusive (the shim did not reach the program).
5. `RLIMIT_AS` must allow QEMU's 4 GiB guest reservation for 32-bit guests: with 2 GiB and
   4 GiB QEMU 8.2.2 fails (`Unable to find a guest_base to satisfy all guest address
   mapping requirements`), with 6 GiB it starts; the default is 8 GiB (THREAT-MODEL
   sandbox table). `-R` to shrink the reservation aborts (`page_set_flags: Assertion
   'last <= GUEST_ADDR_MAX' failed`).

Fallback (full-system QEMU with `-rtc base=<date>`) stays documented for images that need
the uncovered paths; it is not part of v0.4.

## Full results

`python3 corpus/spike/run.py` on 2026-12-10 (Ubuntu 24.04 container, x86-64 host), rerun
with the final shim of v0.4 (which answers `adjtimex` reads itself instead of passing
them to the kernel, THREAT-MODEL T15); the verdicts match the first run except the
uClibc-ng 1.0.50 cell noted above and timing-dependent cells after 2038. Cells
are the verdict per guest path: `virtual` (within 30 s of the virtual time), `truncated`
(virtual time minus 2^32), `host (value)`, `stored`/`wrapped (value)` for the explicit file
time, `expired`/`blocked` for absolute deadlines (killed after 3 s), and the return code
for set calls. `-` means the path does not exist for that build. In `post2038`, the
`host (-1)`, `host (0)` and `host (134587200)` cells of the glibc time32 builds are calls
that failed with `EOVERFLOW` and left their output unset; `host (garbage)` marks the
uClibc-ng 1.0.50 values described above.

The build columns are, in order: armhf-glibc default (t64), armhf-glibc time32 (t32),
i686-glibc default (t32), i686-glibc time64 (t64), armv7-glibc default (t32),
armv7-glibc time64 (t64), armv7-musl 1.2.5 (t64), armv7-uClibc-ng 1.0.50 (t64),
i686-musl 1.2.5 (t64), mips32el-uClibc-ng 1.0.50 (t64), mips32-glibc default (t32),
mips32-glibc time64 (t64), armv7-musl 1.1.24 (t32), mips32el-uClibc-ng 1.0.43 (t32).

### `plain`

| path | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sizeof_time_t` | 8 | 4 | 4 | 8 | 4 | 8 | 8 | 8 | 8 | 8 | 4 | 8 | 4 | 4 |
| `libc_time` | host | host | host | host | host | host | host | host | host | host | host | host | host | host |
| `libc_gettimeofday` | host | host | host | host | host | host | host | host | host | host | host | host | host | host |
| `libc_clock_gettime` | host | host | host | host | host | host | host | host | host | host | host | host | host | host |
| `libc_clock_gettime_coarse` | host | host | host | host | host | host | host | host | host | host | host | host | host | host |
| `libc_clock_gettime_tai` | host | host | host | host | host | host | host | host | host | host | host | host | host | host |
| `sys_time` | - | - | host | host | - | - | - | - | host | host | host | host | - | host |
| `sys_gettimeofday32` | host | host | host | host | host | host | - | host | - | host | host | host | host | host |
| `sys_clock_gettime32` | host | host | host | host | host | host | - | host | - | host | host | host | host | host |
| `sys_clock_gettime64` | host | host | host | host | - | - | host | - | host | - | - | - | host | - |
| `libc_adjtimex_read` | host | host | host | host | host | host | host | host | host | host | host | host | host | host |
| `file_explicit` | stored | wrapped (-2147483596) | wrapped (-2147483596) | stored | wrapped (-2147483596) | stored | stored | wrapped (0) | stored | wrapped (0) | wrapped (-2147483596) | stored | wrapped (-2147483596) | wrapped (-2147483596) |
| `file_now` | host | host | host | host | host | host | host | host | host | host | host | host | host | host |
| `abs_clock_nanosleep` | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired |
| `abs_sem_timedwait` | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired |
| `abs_cond_timedwait` | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired | expired |
| `abs_timerfd` | expired | expired | expired | expired | expired | expired | expired | blocked | expired | blocked | expired | expired | expired | expired |
| `set_settimeofday` | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 |
| `after_settimeofday` | host (1796918505) | host (1796918524) | host (1796918534) | host (1796918547) | host (1796918566) | host (1796918579) | host (1796918597) | host (garbage) | host (1796918605) | host (garbage) | host (1796918612) | host (1796918625) | host (1796918644) | host (1796918651) |
| `set_clock_settime` | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 |
| `after_clock_settime` | host (1796918505) | host (1796918524) | host (1796918534) | host (1796918547) | host (1796918566) | host (1796918579) | host (1796918597) | host (garbage) | host (1796918605) | host (garbage) | host (1796918612) | host (1796918625) | host (1796918644) | host (1796918651) |
| `set_adjtimex_setoffset` | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 |
| `after_adjtimex` | host (1796918505) | host (1796918524) | host (1796918534) | host (1796918547) | host (1796918566) | host (1796918579) | host (1796918597) | host (garbage) | host (1796918605) | host (garbage) | host (1796918612) | host (1796918625) | host (1796918644) | host (1796918651) |
| `slew_adjtimex` | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 | r=-1 errno=1 |

### `pre2038`

| path | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sizeof_time_t` | 8 | 4 | 4 | 8 | 4 | 8 | 8 | 8 | 8 | 8 | 4 | 8 | 4 | 4 |
| `libc_time` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `libc_gettimeofday` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `libc_clock_gettime` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `libc_clock_gettime_coarse` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `libc_clock_gettime_tai` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `sys_time` | - | - | virtual | virtual | - | - | - | - | virtual | virtual | virtual | virtual | - | virtual |
| `sys_gettimeofday32` | virtual | virtual | virtual | virtual | virtual | virtual | - | virtual | - | virtual | virtual | virtual | virtual | virtual |
| `sys_clock_gettime32` | virtual | virtual | virtual | virtual | virtual | virtual | - | virtual | - | virtual | virtual | virtual | virtual | virtual |
| `sys_clock_gettime64` | virtual | virtual | virtual | virtual | - | - | virtual | - | virtual | - | - | - | virtual | - |
| `libc_adjtimex_read` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `file_explicit` | stored | wrapped (-2147483596) | wrapped (-2147483596) | stored | wrapped (-2147483596) | stored | stored | wrapped (0) | stored | wrapped (0) | wrapped (-2147483596) | stored | wrapped (-2147483596) | wrapped (-2147483596) |
| `file_now` | host (1796918505) | host (1796918524) | host (1796918534) | host (1796918547) | host (1796918566) | host (1796918579) | host (1796918597) | host (1796918604) | host (1796918605) | host (1796918611) | host (1796918612) | host (1796918625) | host (1796918644) | host (1796918651) |
| `abs_clock_nanosleep` | blocked | blocked | blocked | blocked | blocked | blocked | blocked | blocked | blocked | blocked | blocked | blocked | blocked | blocked |
| `abs_sem_timedwait` | blocked | blocked | blocked | blocked | blocked | blocked | expired | expired | expired | expired | blocked | blocked | expired | expired |
| `abs_cond_timedwait` | blocked | blocked | blocked | blocked | blocked | blocked | expired | expired | expired | expired | blocked | blocked | expired | expired |
| `abs_timerfd` | expired | expired | expired | expired | expired | expired | expired | blocked | expired | blocked | expired | expired | expired | expired |
| `set_settimeofday` | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |
| `after_settimeofday` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `set_clock_settime` | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |
| `after_clock_settime` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `set_adjtimex_setoffset` | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |
| `after_adjtimex` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `slew_adjtimex` | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |

### `post2038`

| path | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sizeof_time_t` | 8 | 4 | 4 | 8 | 4 | 8 | 8 | 8 | 8 | 8 | 4 | 8 | 4 | 4 |
| `libc_time` | virtual | host (-1) | host (-1) | virtual | host (-1) | virtual | virtual | host (garbage) | virtual | host (garbage) | host (-1) | virtual | truncated | truncated |
| `libc_gettimeofday` | virtual | host (0) | host (134587264) | virtual | host (0) | virtual | virtual | host (garbage) | virtual | host (garbage) | host (0) | virtual | truncated | truncated |
| `libc_clock_gettime` | virtual | host (0) | host (134587264) | virtual | host (0) | virtual | virtual | host (garbage) | virtual | host (garbage) | host (0) | virtual | truncated | truncated |
| `libc_clock_gettime_coarse` | virtual | host (0) | host (134587264) | virtual | host (0) | virtual | virtual | host (garbage) | virtual | host (garbage) | host (0) | virtual | truncated | truncated |
| `libc_clock_gettime_tai` | virtual | host (0) | host (134587264) | virtual | host (0) | virtual | virtual | host (garbage) | virtual | host (garbage) | host (0) | virtual | truncated | truncated |
| `sys_time` | - | - | truncated | truncated | - | - | - | - | truncated | truncated | truncated | truncated | - | truncated |
| `sys_gettimeofday32` | truncated | truncated | truncated | truncated | truncated | truncated | - | truncated | - | truncated | truncated | truncated | truncated | truncated |
| `sys_clock_gettime32` | truncated | truncated | truncated | truncated | truncated | truncated | - | truncated | - | truncated | truncated | truncated | truncated | truncated |
| `sys_clock_gettime64` | virtual | virtual | virtual | virtual | - | - | virtual | - | virtual | - | - | - | virtual | - |
| `libc_adjtimex_read` | virtual | truncated | truncated | virtual | truncated | virtual | virtual | host (garbage) | virtual | host (garbage) | truncated | virtual | truncated | truncated |
| `file_explicit` | stored | wrapped (-2147483596) | wrapped (-2147483596) | stored | wrapped (-2147483596) | stored | stored | wrapped (0) | stored | wrapped (0) | wrapped (-2147483596) | stored | wrapped (-2147483596) | wrapped (-2147483596) |
| `file_now` | host (1796918514) | host (1796918533) | host (1796918543) | host (1796918556) | host (1796918575) | host (1796918588) | host (1796918601) | host (1796918604) | host (1796918608) | host (1796918611) | host (1796918621) | host (1796918634) | host (1796918647) | host (1796918654) |
| `abs_clock_nanosleep` | blocked | expired | expired | blocked | expired | blocked | blocked | expired | blocked | expired | expired | blocked | expired | expired |
| `abs_sem_timedwait` | blocked | expired | expired | blocked | expired | blocked | expired | expired | expired | expired | expired | blocked | expired | expired |
| `abs_cond_timedwait` | blocked | expired | expired | blocked | expired | blocked | expired | expired | expired | expired | expired | blocked | expired | expired |
| `abs_timerfd` | expired | expired | blocked | expired | blocked | expired | expired | blocked | expired | blocked | blocked | expired | blocked | blocked |
| `set_settimeofday` | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |
| `after_settimeofday` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `set_clock_settime` | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |
| `after_clock_settime` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `set_adjtimex_setoffset` | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |
| `after_adjtimex` | virtual | virtual | virtual | virtual | virtual | virtual | virtual | host (garbage) | virtual | host (garbage) | virtual | virtual | virtual | virtual |
| `slew_adjtimex` | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |
