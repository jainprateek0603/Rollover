# Research notes

Facts the design depends on, each checked against a primary source (upstream source code,
manuals, release notes). Checked on 2026-12-09 unless stated. Where a fact could not be
verified it is marked **unverified** and must not be encoded as a rule until it is.

## 1. Dates that matter

| Event | Instant (UTC) | Cause |
|---|---|---|
| NTP era 0 ends | 2036-02-07 06:28:16 | 32-bit unsigned seconds since 1900-01-01 wrap |
| Signed 32-bit `time_t` max | 2038-01-19 03:14:07 | 2^31 - 1 seconds since 1970 |
| GPS week-number rollover (WNRO) 3 | 2038-11-21 00:00:00 GPS time (2038-11-20 23:59:42 UTC if GPS-UTC stays 18 s) | 10-bit week number in the legacy navigation message wraps every 1024 weeks |
| Unsigned 32-bit seconds max | 2106-02-07 06:28:15 | 2^32 - 1 seconds since 1970 (squashfs, jffs2, gzip, cpio newc, glibc >= 2.40 utmp) |

After the signed overflow a wrapped value reads as 1901-12-13 20:45:52 UTC.
Failures start **before** these dates: any computation of a far-future instant
(certificate validity, licence expiry, "now + 12 years") already exceeds 2038 today.
On 2026-12-09 the 2038 limit is 4,059 days away.

Constants used later: NTP-to-Unix offset 2,208,988,800 (`0x83AA7E80`); Unix time of NTP
era 1 start 2,085,978,496 (`0x7C558180`); GPS epoch 1980-01-06 = Unix 315,964,800; one week
= 604,800 s.

## 2. C libraries

### 2.1 glibc
- Two classes of configuration, by `__TIMESIZE`
  ([glibc manual, "64-bit time symbol handling"](https://snapshots.sourceware.org/glibc/trunk/latest/manual/html_node/64_002dbit-time-symbol-handling.html)):
  - **dual-time** (`__TIMESIZE == 32`): both 32-bit and 64-bit entry points. The 64-bit
    symbol is usually `__<name>64` (e.g. `clock_gettime` -> `__clock_gettime64`).
  - **single-time** (`__TIMESIZE == 64`): only 64-bit time.
- Opt-in: a dual-time program gets 64-bit `time_t` only when built with
  `-D_TIME_BITS=64`, which glibc (>= 2.34) refuses unless `-D_FILE_OFFSET_BITS=64` is also set.
- **Exact symbol set.** Comparing `libc.abilist` of 32-bit and 64-bit ABIs in glibc 2.42
  (unchanged in master) gives **92 time64 symbols**, identical on arm, i386 and mips n32. 90 are `GLIBC_2.34`;
  `__epoll_pwait2_time64` is `GLIBC_2.35`; `__ppoll64_chk` is `GLIBC_2.37`. The
  legacy-to-time64 pairs come from the `__REDIRECT` declarations in glibc's public headers
  (`time/time.h`, `io/sys/stat.h`, `sysdeps/unix/sysv/linux/sys/timex.h`, ...). Generated
  table: [`data/time-symbols.toml`](../data/time-symbols.toml), generator
  [`tools/kbgen.py`](../tools/kbgen.py).
- The set includes calls that do not read the clock (`ioctl`, `fcntl`, `prctl`,
  `get/setsockopt`, `send/recvmsg`, `stat`, `glob`, `fts`, `ftw`). Importing their legacy
  form proves the object was **compiled** with 32-bit `time_t`; it does not prove it handles
  wall-clock time.
- Binaries built against glibc < 2.33 import `__xstat`, `__xstat64`, `__fxstat64`,
  `__lxstat64`, `__fxstatat64` instead of `stat`/`fstat`/... (still present as compat
  symbols, e.g. `GLIBC_2.4` on arm).
- Before 2.17 `clock_*` lived in `librt`; before 2.34 the `pthread_*timed*` calls lived in
  `libpthread`. Old binaries still name those libraries in `DT_NEEDED`.
- ABIs, from the presence of `__clock_gettime64` in each `libc.abilist`:
  - dual-time: arm, i386, mips o32, mips **n32**, powerpc32, s390 (31-bit), sh, sparc32,
    m68k, microblaze, hppa, csky.
  - single-time although ELF32: **x32, riscv32, arc, or1k**.
  - nios2 support was removed in glibc 2.41; older releases treat it as dual-time.
- Failure mode: since 2.34 the legacy 32-bit wrappers call the 64-bit implementation and
  fail with `EOVERFLOW` when the result does not fit. Callers that ignore the error often
  use `-1` (1969-12-31 23:59:59).
- `utmp`/`utmpx`/`lastlog` keep 32-bit seconds even on some 64-bit ABIs for bi-arch file
  compatibility (`__WORDSIZE_TIME64_COMPAT32 = 1` on x86, sparc64, mips, riscv; `0` on
  aarch64, s390x). glibc **2.40** changed those fields from signed to unsigned on i386,
  powerpc64le, rv32, rv64, x86-64 (NEWS, 2.40), moving the limit from 2038 to 2106.
- Sources: [abilists](https://github.com/bminor/glibc/tree/master/sysdeps/unix/sysv/linux),
  [NEWS](https://github.com/bminor/glibc/blob/master/NEWS) (GitHub mirror of sourceware glibc).

### 2.2 musl
- musl 1.2.0 (2020) made `time_t` 64-bit on every arch
  ([time64 notes](https://musl.libc.org/time64.html)). `include/alltypes.h.in` declares
  `TYPEDEF _Int64 time_t;` for all archs.
- On archs that had a 32-bit ABI before (arm, i386, mips, mipsn32, powerpc, or1k, sh,
  microblaze, m68k) `_REDIR_TIME64` is set and headers use `__REDIR` to point the old names
  at new ones: 63 redirects in musl 1.2.6, e.g. `time` -> `__time64`, `gettimeofday` ->
  `__gettimeofday_time64`, `stat` -> `__stat_time64`, and also `dlsym` -> `__dlsym_time64`.
  The `dlsym` redirect in `<dlfcn.h>` depends on `_REDIR_TIME64`, which `<dlfcn.h>` does
  not define itself: a file that includes `<dlfcn.h>` before any header that pulls in
  `<bits/alltypes.h>` imports the legacy `dlsym` (seen with musl 1.2.5 on armv7 and i686).
  riscv32 and x32 never had a 32-bit `time_t` in musl and have no redirects.
- The old names remain in `libc.so` as 32-bit compat shims, so a binary that imports `time`
  on 32-bit musl was linked against musl < 1.2 headers and is affected.
- Some time64 changes are invisible in symbols: musl changes constants (`SO_RCVTIMEO`,
  `IPC_STAT`, `SIOCGSTAMP` handling) instead of redirecting `setsockopt`, `msgctl`, `ioctl`.
- Source: [musl headers](https://git.musl-libc.org/cgit/musl/tree/include) (read via a GitHub
  mirror at musl 1.2.6).

### 2.3 uClibc-ng (critical for Buildroot-style firmware)
- Time64 support is a **build-time switch of the whole library**, `UCLIBC_USE_TIME64`.
  It changes `__TIME_T_TYPE` from `long` to `int64` in `bits/typesizes.h`; there is **no
  symbol renaming**. A binary's imports cannot tell which `time_t` it was built with.
- Timeline from the release tags of the official repository:

  | Release | Date | `UCLIBC_USE_TIME64` |
  |---|---|---|
  | < 1.0.46 | | not available (32-bit `time_t` on 32-bit archs) |
  | 1.0.46 | 2024-03-04 | introduced, default `n` |
  | 1.0.47 | 2024-03-27 | default `n` |
  | 1.0.48 | 2024-05-01 | default `y` only for riscv32 |
  | 1.0.49 | 2024-06-15 | default `y` (arc, arm, csky, i386, m68k, microblaze, mips non-n64, or1k, powerpc, riscv32, sparc, sh, xtensa) |
  | 1.0.60 | 2026-11-07 | latest, default `y` |

- Buildroot builds uClibc-ng with time64 unless the kernel headers are older than 5.1
  (`package/uclibc/uclibc.mk`).
- Source: [uclibc-ng repository](https://github.com/wbx-github/uclibc-ng)
  (`extra/Configs/Config.in`, `libc/sysdeps/linux/common/bits/typesizes.h`).
- Measured in M4 (docs/SPIKE-QEMU-TIME.md): the Bootlin `stable-2024.05-1` armv7-eabihf
  and mips32el uClibc-ng toolchains (1.0.50) have `__UCLIBC_USE_TIME64__ 1` together
  with kernel headers 4.19.255 (`LINUX_VERSION_CODE 267263`), which lack
  `__NR_clock_gettime64`. Their `clock_gettime` then calls the legacy system call with a
  16-byte `struct timespec`, and `tv_sec` carries the nanoseconds in its upper half
  (`qemu-arm -strace` shows `clock_gettime(CLOCK_REALTIME,...)`; the program reads
  98056390087198107 for 1796916635 s + 22830532 ns). `stat` times and `settimeofday` are
  affected the same way. The conversion is the C library's: a kernel fills the legacy
  structure exactly as QEMU does. This contradicts the Buildroot rule quoted above for
  this toolchain build; it was not checked on hardware.
- Telling the switch from a built library (research item 2, M5, 2026-12-10): the
  syscall names change only through `UCLIBC_USE_TIME64` with new headers (time64 calls)
  or not at all (old headers), but two code shapes follow the switch in the source of
  1.0.50: `difftime(time_t, time_t)` converts its arguments with `(double)` (an
  int-to-double instruction for a 32-bit `time_t`, a long-long conversion for a 64-bit
  one; `libc/misc/time/time.c`), and `time()` uses the `time` system call only when
  `__NR_time` exists and the switch is off (`libc/sysdeps/linux/common/time.c`).
  Measured with `rollover __heur` on the corpus libraries: `libuClibc-1.0.50.so` (Bootlin
  armv7-eabihf and mips32el, switch on) `difftime` 64-bit, no time64 call, legacy
  `clock_gettime`; `libuClibc-1.0.43.so` (mips32el) `difftime` 32-bit and the `time`
  system call. `gettimeofday` goes through `clock_gettime` in 1.0.50 whatever the
  switch, so its absence is not evidence.

### 2.4 Bionic (Android)
- "On 32-bit Android, `time_t` is 32-bit, which will overflow in 2038." Android does not
  plan to support the kernel's 64-bit time calls on 32-bit; `<time64.h>` / `time64_t` is a
  partial workaround ([bionic docs/32-bit-abi.md](https://android.googlesource.com/platform/bionic/+/main/docs/32-bit-abi.md)).

### 2.5 Telling C libraries apart in a binary
- `PT_INTERP`: `ld-linux*.so.*` / `ld.so.1` (glibc), `ld-musl-<arch>.so.1` (musl),
  `ld-uClibc.so.*` (uClibc / uClibc-ng), `/system/bin/linker` (Bionic).
- Entry symbol imported by executables: `__libc_start_main` (glibc, musl), `__uClibc_main`
  (uClibc / uClibc-ng), `__libc_init` (Bionic).
- Version tags: glibc imports carry `GLIBC_2.x`; the largest `GLIBC_2.x` definition in
  `libc.so.6` bounds the library version from below.
- Version strings inside the C library, checked on Bootlin toolchain builds (2026-12-09):
  uClibc-ng 1.0.43 and 1.0.50 name the library `libuClibc-<version>.so` (`libc.so.0`
  links to it) and embed `uClibc-ng release release version <version>.`; musl 1.1.24 and
  1.2.5 `libc.so` contain the version as a separate string (`1.1.24`, `1.2.5`) and
  `musl libc (<arch>)`. Static binaries (M5, measured on the 1,050 static corpus probes,
  every one recognised): glibc keeps `GLIBC_TUNABLES` and `Fatal glibc error`; musl
  keeps its printf flag table `-0X+0X 0X-0x+0x 0x` (no version string); uClibc-ng keeps
  its printf specifier table `npxXoudifFeEgGaACScs` (no version string, so the time64
  switch of a static uClibc-ng binary is known only from its system calls or
  `difftime`).
- Static glibc >= 2.31 on 32-bit ABIs contains both code paths: the legacy wrapper
  (`__clock_gettime`, alias `clock_gettime`) and `__clock_gettime64` live in the same
  object file, and the C library makes time64 system calls internally. Only the call
  sites (symbol table) show which one the program uses. On the Bootlin and Ubuntu
  toolchains, libstdc++.a is built with 32-bit `time_t`: a program built with
  `-D_TIME_BITS=64` still gets `std::chrono::system_clock::now` calling the legacy
  `clock_gettime` (measured on the static `chrono` probes).

## 3. Architectures: ELF class is not `time_t` width

| ABI | ELF class, `e_machine` | glibc | musl | uClibc-ng | Bionic |
|---|---|---|---|---|---|
| x86-64 | 64, `EM_X86_64` (62) | 64 | 64 | 64 | 64 |
| x32 | **32**, `EM_X86_64` | 64 | 64 | - | - |
| i386 | 32, `EM_386` (3) | dual | < 1.2: 32, >= 1.2: 64 | build switch | 32 |
| AArch64 | 64, `EM_AARCH64` (183) | 64 | 64 | 64 | 64 |
| ARM EABI | 32, `EM_ARM` (40) | dual | < 1.2: 32, >= 1.2: 64 | build switch | 32 |
| MIPS o32 | 32, `EM_MIPS` (8) | dual | < 1.2: 32, >= 1.2: 64 | build switch | - |
| MIPS n32 | **32**, `EM_MIPS`, `EF_MIPS_ABI2` (0x20) in `e_flags` | dual | < 1.2: 32, >= 1.2: 64 | build switch | - |
| MIPS n64 | 64, `EM_MIPS` | 64 | 64 | 64 | - |
| PowerPC 32 | 32, `EM_PPC` (20) | dual | < 1.2: 32, >= 1.2: 64 | build switch | - |
| RISC-V 32 | **32**, `EM_RISCV` (243) | 64 | 64 | build switch (default `y` since 1.0.48) | - |
| ARC (ARCv2) | **32**, `EM_ARC_COMPACT2` (195) | 64 | - | build switch | - |
| OpenRISC | **32**, `EM_OPENRISC` (92) | 64 | < 1.2: 32, >= 1.2: 64 | build switch | - |
| C-SKY, m68k, MicroBlaze, SuperH, SPARC32, HPPA, s390 | 32 | dual | m68k, MicroBlaze, SuperH as ARM | varies | - |
| Xtensa | 32, `EM_XTENSA` (94) | no port | no port | build switch | - |

"dual" = 32-bit by default, 64-bit only with `_TIME_BITS=64` (glibc >= 2.34).
The table is encoded in [`data/abi.toml`](../data/abi.toml).

## 4. Kernel
- Linux 5.1 added the time64 syscalls for 32-bit ABIs with the same numbers on every
  32-bit arch: 403 `clock_gettime64` ... 423 `sched_rr_get_interval_time64` (415 unused);
  MIPS o32 adds its 4000 base (4403). Linux 5.6 (March 2020) completed 32-bit support.
- The legacy 32-bit calls do not fail after 2038, they **truncate**:
  `__put_old_timespec32` copies `tv_sec` into a 32-bit field without a check
  (`kernel/time/time.c`); the 32-bit vDSO path does the same (`lib/vdso/gettimeofday.c`).
- `CONFIG_COMPAT_32BIT_TIME=n` removes the legacy calls; old binaries then fail at once
  with `ENOSYS` (OpenWrt discussed this default in 2021-2022).
- Time namespaces virtualise only `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`, **not
  `CLOCK_REALTIME`** ([time_namespaces(7)](https://man7.org/linux/man-pages/man7/time_namespaces.7.html)).
  A container cannot be given a 2039 wall clock this way.
- QEMU user mode reproduces the truncation: with the wall clock shifted past 2038, every
  legacy 32-bit `time`, `gettimeofday` and `clock_gettime` of a guest returned the value
  minus 2^32 (12 of 12 builds), `clock_gettime64` the right value (M4 spike,
  docs/SPIKE-QEMU-TIME.md).

## 5. File systems (kernel `s_time_max`)

| File system | Limit | Note |
|---|---|---|
| ext2/3/4, 128-byte inodes | 2038 | no extra timestamp bits |
| ext4, >= 256-byte inodes | 2446 | |
| XFS without `bigtime` | 2038 | `bigtime` default since xfsprogs 5.15, up to 2486 |
| squashfs, jffs2 | 2106 | unsigned 32-bit |
| FAT/vfat, exFAT | 2107 | |
| ISO 9660 | 2155 | |
| cramfs, romfs | no timestamps | |
| ubifs, f2fs, btrfs, erofs | no explicit limit | |

- e2fsprogs before **1.46.4** (Aug 2021) made "small" (< 512 MB) and "floppy" file systems
  with 128-byte inodes; 1.46.4 uses 256 bytes everywhere and warns on 128
  ([release notes](https://github.com/tytso/e2fsprogs/blob/master/doc/RelNotes/v1.46.4.txt)).
  Small eMMC/SD data partitions in firmware are exactly this case.

## 6. Time zone data
- TZif version 1 files "do not support transition times after the year 2038"
  ([tzfile(5)](https://data.iana.org/time-zones/tzdb/tzfile.5.txt)); version 2+ add 64-bit
  data and a POSIX-TZ footer for future rules.
- `zic` defaults to `-b slim` since tzcode 2020b (2020-10-06): minimal version 1 data.
  How 32-bit readers behave with slim files (research item 5, read from source on
  2026-12-11):
  - glibc 2.28-2.33 (and later, where the code is unchanged) read the 64-bit
    version 2+ block whenever the file has one, on every ABI (`time/tzfile.c`:
    `if (trans_width == 4 && tzhead.tzh_version[0] != '\0')` switches to 8-byte
    transitions; the times are kept as `__time64_t`). Slim files work.
  - uClibc-ng 1.0.50 never reads TZif transitions: `tzset` takes a POSIX TZ string from
    `TZ` or `/etc/TZ`, and with `__UCLIBC_FALLBACK_TO_ETC_LOCALTIME__` from the footer
    line of a version 2+ `/etc/localtime` (`libc/misc/time/time.c`, `read_TZ_file`).
    Slim files work for current rules (the footer is kept); historical transitions are
    ignored with any file; version 1 files are refused.
  - musl: not checked (its source host was not reachable). Open.
  RO-TZ-001 (TZif version 1 only) stays the only rule; slim files are not flagged.

## 7. Language runtimes (static binaries without libc symbols)

### 7.1 Go (checked in Go master)
- `runtime.walltime` on linux/arm, 386 and mips(le) uses the 32-bit `clock_gettime`
  (vDSO `__vdso_clock_gettime` or syscall 263/265/4263) and **zero-extends** the 32-bit
  seconds (`MOVW $0, sec_hi`). Because the kernel truncates rather than fails, `time.Now()`
  stays correct until **2106**.
- `syscall.Timespec` on those ports is `{Sec int32; Nsec int32}`; `os.Stat` converts with
  `time.Unix(int64(Sec))` (sign extension). File times and time-setting calls break in
  **2038**. Open upstream issue: [golang/go#60248](https://github.com/golang/go/issues/60248).
- The runtime picks 64-bit futex/timer calls on kernels >= 5.1 (`os_linux32.go`).

### 7.2 Rust
- `std` on 32-bit `linux-gnu` resolves `__clock_gettime64` weakly at run time and falls back
  to `clock_gettime` ([std source](https://doc.rust-lang.org/src/std/sys/pal/unix/time.rs.html)).
  A Rust binary can therefore import legacy `clock_gettime` yet be time64-correct on
  glibc >= 2.34. The `libc` crate's `time_t` is 32-bit on those targets by default.

## 8. NTP and GPS
- NTP v4 carries no era number; clients must infer it. SNTP v4 (RFC 4330 section 3) gives
  the usual rule: top bit set -> 1968-2036 (era 0), clear -> 2036-2104 (era 1).
- Unsigned 32-bit arithmetic (`ntp - 2208988800` in `uint32_t`) happens to stay correct
  until 2106 if the result is kept unsigned. Code that widens to signed 64-bit **before**
  subtracting breaks in 2036. So "offset constant present, era constant absent" is not a
  reliable bug signature; only a run against era-1 timestamps is.
- BusyBox `ntpd`: fixed by commit `85acf71d2579ebe4eec05c6f31901adffa700adc` ("ntpd: make NTP
  client and server Y2036/2038-ready", committed 2023-01-17). Not in 1.36.x; first release
  containing it is 1.37.0.
- GPS: the 10-bit week number wraps in receivers' navigation decoding. Receivers resolve
  the ambiguity with a firmware pivot date, so a given receiver can fail at
  "pivot + 1024 weeks", not only at 2038-11-21. Receiver firmware is a separate chip and
  is not visible in a Linux root filesystem.
- gpsd 3.20-3.22 jumped back 1024 weeks in October 2021; fixed in 3.23
  ([CISA alert](https://us-cert.cisa.gov/ncas/current-activity/2021/10/21/gps-daemon-gpsd-rollover-bug)).
- Era handling of NTP clients, read from their source on 2026-12-10 (research item 4,
  partly):
  - chrony 4.5: `UTI_Ntp64ToTimespec` maps NTP seconds around `NTP_ERA_SPLIT` (a pivot
    near the build date) when `time_t` is 64-bit
    ([util.c](https://github.com/mlichvar/chrony/blob/4.5/util.c)).
  - OpenNTPD: `lfp_to_d` puts seconds <= `INT32_MAX` into era `NTP_ERA + 1` (the
    RFC 4330 rule) ([util.c, ntp.h](https://github.com/openntpd-portable/openntpd-openbsd)).
    The Ubuntu 24.04 armhf package (6.2p3-4.2) was not rebuilt for 64-bit `time_t`: its
    `ntpctl`/`ntpd` imports the legacy time functions (RO-ABI-001 in the M5 evaluation).
  - systemd-timesyncd v255 (unchanged on `main`): `manager_receive_response` rejects a
    reply whose 32-bit receive or transmit seconds are below
    `TIME_EPOCH + OFFSET_1900_1970`; after 2036-02-07 the 32-bit field wraps to small
    values, so every reply is rejected and synchronisation stops
    ([timesyncd-manager.c](https://github.com/systemd/systemd/blob/v255/src/timesync/timesyncd-manager.c)).
    It converts timestamps in floating point, so the offset appears in the binary as the
    double 2208988800.0 (`0x41E07554FD000000`), not as a 32-bit word. Not run.
  - NTPsec 1.2.2 includes a build-date pivot (`PIVOT.h`, `libntp/ntp_calendar.c`); not
    examined further.
  - lwIP SNTP (read 2026-12-11): 2.0.3 decides the era by the top bit (RFC 4330:
    `is_1900_based ? rx_secs - DIFF_SEC_1900_1970 : rx_secs + DIFF_SEC_1970_2036`);
    2.1.0 and 2.2.1 treat NTP seconds as signed offsets from 2036-02-07 ("Representable
    dates range from 1968 to 2104") and hand the integrator's `SNTP_SET_SYSTEM_TIME`
    macro an unsigned 32-bit Unix time
    ([sntp.c 2.2.1](https://github.com/lwip-tcpip/lwip/blob/STABLE-2_2_1_RELEASE/src/apps/sntp/sntp.c)).
    The era is handled; whether 2038 is survived depends on the macro the firmware
    provides (a signed 32-bit `time_t` there still fails in 2038).
  - ntpdate and sntp (NTP reference implementation, `ntp-project/ntp` master, read
    2026-12-11): offsets are differences of 64-bit `l_fp` timestamps (modulo 2^32
    seconds, so correct across the era change while the clock is within 68 years), and
    the clock is stepped through libntp's `step_systime`, which unfolds the era around a
    pivot (`basedate_get_eracenter()` with 64-bit `time_t`, `0x7FFFFFFF` with 32-bit
    `time_t`) ([ntpdate.c](https://github.com/ntp-project/ntp/blob/master/ntpdate/ntpdate.c),
    [systime.c](https://github.com/ntp-project/ntp/blob/master/libntp/systime.c)).
    Era handled; with 32-bit `time_t` the 2038 limit remains.
  - ntpclient (Larry Doolittle): not examined - its only source host
    (`doolittle.icarus.com`) and the Buildroot/OpenWrt source mirrors were not reachable
    from the build environment. Open.
- Constants as evidence (measured in M5): the NTP offset `0x83AA7E80` was found in none
  of the real clients above as a 32-bit word (systemd-timesyncd has the double; chrony,
  NTPsec and linuxptp `ts2phc` contain `0x7C558180`, which unsigned 32-bit code adds to
  subtract the offset); 1024 weeks in seconds (`0x24EA0000`) occurs in the data of every
  static glibc binary of the corpus, so GPS-epoch constants are not used as evidence.

## 9. Distributions and build systems (baselines for "what to expect")

| System | 32-bit userland `time_t` | Source |
|---|---|---|
| OpenWrt <= 21.02 | 32 (musl 1.1.x) | release notes |
| OpenWrt >= 22.03 | 64 (musl 1.2.x) | [22.03 notes](https://openwrt.org/releases/22.03/notes-22.03.0) |
| Debian <= 12 (armel, armhf, ...) | 32 | [Debian 64-bit time](https://wiki.debian.org/ReleaseGoals/64bit-time) |
| Debian 13 "trixie" | 64, **except i386** (kept 32-bit for old binaries) | same |
| Ubuntu armhf 24.04 | 64 | [announcement](https://lists.ubuntu.com/archives/ubuntu-devel-announce/2024-March/001344.html) |
| OpenEmbedded / Yocto | 64 on arm, armeb, mips o32 and 32-bit powerpc/x86 tunes via `conf/distro/include/time64.inc`, included by `defaultsetup.conf` (default since 5.0 "Scarthgap", 2024, per vendor docs) | openembedded-core |
| Buildroot + glibc | 32 unless `BR2_TIME_BITS_64=y` (adds `-D_TIME_BITS=64`) | `Config.in`, `package/Makefile.in` |
| Buildroot + uClibc-ng | 64 when uClibc-ng >= 1.0.46 and headers >= 5.1 | `package/uclibc/uclibc.mk` |
| Android 32-bit | 32 | bionic docs |

Vendor firmware often mixes a modern base with old prebuilt binaries (SDK blobs), so
baselines set expectations; they never replace per-binary evidence.

## 10. Prior art and gap

| Tool | Level | Y2038 coverage |
|---|---|---|
| OpenEmbedded-Core `insane.bbclass`, QA test `32bit-time` | build time, ELF | Warns when a package's binaries use legacy glibc time APIs (`objdump -t` on debug files). glibc only, Yocto builds only. |
| cppcheck `y2038` addon | source | `_TIME_BITS` / `time_t` usage |
| [y2k38-checker](https://github.com/cysec-lab/y2k38-checker) | source (Clang SA plugin) | 64-bit code storing `time_t` in narrower types |
| [time_assurance_code_scanner](https://github.com/y2038-com/time_assurance_code_scanner) | source | Y2038/Y2106 risk patterns, v0.1.0 |
| LLVM discussion "RFC: Y2038 check for lossy time_t conversions" | source | proposal |
| EMBA, FACT, cwe_checker, unblob | firmware / binary | **No Y2038 check** in feature lists or module names (checked 2026-12-09) |

The gap is real for **shipped** firmware: nothing analyses a vendor image across C
libraries, linking, kernel, file systems and runtimes. Session at FOSDEM 2026:
"Pulling 32-bit time_t Asbestos out of the Open Source Ecosystem" (BoF,
[schedule](https://fosdem.org/2026/schedule/event/KTFEWJ-2038-rollover-open-source/)).

## 11. unblob (v2 dependency)
- `--report PATH` writes a JSON report; chunk entries carry `handler_name`,
  `start_offset`, `end_offset`, `size` (`python/unblob/report.py`).
- Its Landlock sandbox limits **writes** to the extraction directory; it grants read access
  to `/` and does not restrict network (`python/unblob/sandbox.py`). `--no-sandbox` turns
  it off.
- Absolute symlinks are rewritten relative to the extraction directory; links that would
  escape, empty links and loops are removed and reported as `MaliciousSymlinkRemoved`
  (`python/unblob/extractor.py`).
- Checked with unblob 26.11.26 (PyPI) for M3: the report is a list of task results
  (`task.path`, `reports`); typed by `__typename__`. `ChunkReport` (with `handler_name`,
  `start_offset`, `end_offset`) nests its extractor's reports in `extraction_reports`;
  `UnknownChunkReport` marks unidentified stretches; problems are the subclasses of
  `ErrorReport` (with `severity`: `ExtractCommandFailedReport`, `ExtractorTimedOut`,
  `MaliciousSymlinkRemoved`, ...), `ExtractionProblem` subclasses and
  `ExtractionSkippedReport` (`python/unblob/report.py`). Files below the extraction
  directory get a `StatReport` and a `HashReport` each, so the report grows with the
  extracted tree.
- Filesystem handler names include `extfs`, `fat`, `jffs2_old`, `jffs2_new`,
  `squashfs_v1` ... `squashfs_v4_le`, `squashfs_v4_be`, `ubi`, `ubifs`, `yaffs`; there is
  no XFS and no exFAT handler. SquashFS is extracted with `sasquatch` (a patched
  unsquashfs; `unblob --show-external-dependencies` lists every external tool).
- Python ignores `SIGXFSZ` (`signal.getsignal(signal.SIGXFSZ)` is `SIG_IGN`), so a
  handler that decompresses in Python gets `EFBIG` at `RLIMIT_FSIZE`; external
  extractors are killed by the signal, and unblob reports the command as failed with
  exit code -25 and carries on (observed with the gzip handler, which calls `7z`).
- unblob carves ELF files that carry appended data and extracts the parts into
  `<file>_extract` next to the file, also inside an extracted root file system.

## 12. Open research items
1. musl and uClibc-ng version strings in static binaries (in `libc.so`: answered in
   section 2.5). **Answered in M5**: static musl and uClibc-ng binaries carry no version
   string; their C library is recognised by printf tables (section 2.5).
2. Reliable detection of `UCLIBC_USE_TIME64` from a built `libc.so` (syscall numbers used by
   `clock_gettime`, structure sizes) - needed for uClibc-ng rootfs verdicts. **Answered
   in M5** for the corpus libraries (section 2.3): time64 system calls, else the code of
   `difftime`, else the `time` system call; checked on 1.0.43 (off; MIPS) and 1.0.50 (on;
   ARM and MIPS), not on other architectures or vendor builds.
3. QEMU user mode: confirm that guest `clock_gettime`/`gettimeofday`/`time` are served
   through host libc calls (interposable) and list the calls that use raw host syscalls.
   **Answered in M4** for QEMU 8.2.2 on arm, i386 and mips (docs/SPIKE-QEMU-TIME.md):
   every wall-clock read and set reaches the host C library; absolute `clock_nanosleep`
   and futex deadlines, message-queue deadlines and kernel timestamps do not.
4. Era handling in systemd-timesyncd, ntpclient, OpenNTPD, lwIP SNTP, ntpdate/sntp.
   **Answered except ntpclient** (section 8): chrony, OpenNTPD, lwIP SNTP >= 2.0 and
   ntpdate/sntp handle the era (read from source); systemd-timesyncd stops synchronising
   in era 1. ntpclient remains open (source not reachable); nothing was run against an
   era-1 server except BusyBox `ntpd` (`confirm --probe ntp`, M4). The knowledge base's
   `[[ntp_client]]` list is unchanged: lwIP and ntpdate/sntp are not recognised in
   binaries yet (future work).
5. Behaviour of 32-bit TZif readers (old glibc, uClibc, musl < 1.2) with slim files.
   **Answered for glibc and uClibc-ng** (section 6): both work with slim files; musl
   remains open (source not reachable).
6. Exact `utmp` field widths per glibc ABI before and after 2.40. **Answered**
   (glibc `bits/utmp.h` at 2.39 and 2.40, NEWS of 2.40): on ABIs where
   `__WORDSIZE_TIME64_COMPAT32` is set (NEWS names i386, powerpc64le, rv32, rv64 and
   x86-64), `ll_time` and `ut_tv.tv_sec` are `int32_t` up to 2.39 (2038) and
   `__uint32_t` from 2.40 (2106). On other ABIs `ll_time` is `__time_t` (the legacy
   `long`, 32-bit on 32-bit ABIs in every version) and `ut_tv` is `struct timeval`.
   RO-UTMP-001 (glibc < 2.40 on the ABIs named above, with objects using the utmp/wtmp
   functions) can now be built; it is not built in v1.0 (future work).
