/*
 * rollover-timeshim: LD_PRELOAD library for the host-side, dynamically linked
 * qemu-user that `rollover confirm` runs (docs/ARCHITECTURE.md 12, decision D8).
 *
 * QEMU's user-mode emulator serves the guest's wall-clock system calls by calling
 * the host C library (linux-user/syscall.c in QEMU 8.2: clock_gettime, gettimeofday,
 * time, clock_settime, settimeofday, adjtimex, clock_adjtime, timer_settime,
 * timerfd_settime). This library interposes those functions and presents a virtual
 * wall clock:
 *
 *   virtual CLOCK_REALTIME = host CLOCK_REALTIME + offset
 *
 * Reads of CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_REALTIME_ALARM and CLOCK_TAI
 * are shifted by the offset. Setting the clock (clock_settime, settimeofday,
 * adjtimex/clock_adjtime with ADJ_SETOFFSET) changes the offset instead of the host
 * clock and is logged; frequency and offset slews (other adjtimex modes) are logged
 * and not passed to the kernel. Absolute timer deadlines on the shifted clocks
 * (timer_settime and timerfd_settime with TIMER_ABSTIME / TFD_TIMER_ABSTIME) are
 * translated back to host time.
 *
 * Not covered (QEMU issues these as raw host system calls through safe_syscall, so
 * no library call can be interposed): absolute clock_nanosleep, futex waits with an
 * absolute CLOCK_REALTIME deadline, mq_timedsend/mq_timedreceive deadlines, and the
 * kernel's own timestamps (file times set with UTIME_NOW, socket timestamps).
 * See docs/SPIKE-QEMU-TIME.md.
 *
 * Environment (read once, at load time):
 *   ROLLOVER_TIME_AT     virtual time at load, in seconds since the epoch (decimal,
 *                        may be negative). Unset: offset 0 (calls are only logged).
 *   ROLLOVER_SHIM_STATE  optional file holding the shared offset (8 bytes, created
 *                        if missing). Every process using the same file sees one
 *                        virtual clock, so a clock set by one process is seen by the
 *                        next. The first process initialises it from
 *                        ROLLOVER_TIME_AT when the file is empty.
 *   ROLLOVER_SHIM_LOG    optional file that receives one line per event
 *                        (append mode).
 *
 * Log lines: "rollover-shim <event> key=value ...", events: start, read, set, slew,
 * timer, error. Reads are logged up to READ_LOG_CAP lines per process.
 *
 * Licence: MIT OR Apache-2.0 (as the rest of Rollover).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>

#ifndef CLOCK_TAI
#define CLOCK_TAI 11
#endif
#ifndef CLOCK_REALTIME_ALARM
#define CLOCK_REALTIME_ALARM 8
#endif
#ifndef ADJ_SETOFFSET
#define ADJ_SETOFFSET 0x0100
#endif
#ifndef ADJ_NANO
#define ADJ_NANO 0x2000
#endif

#define NSEC 1000000000LL
#define READ_LOG_CAP 256
#define MAX_TRACKED 256

static int64_t local_offset;            /* ns; used without a state file */
static int64_t *shared_offset;          /* ns; mapped state file */
static int log_fd = -1;
static char log_path[4096];
static int read_logged;

static int (*real_clock_gettime)(clockid_t, struct timespec *);
static int (*real_gettimeofday)(struct timeval *, void *);
static int (*real_clock_settime)(clockid_t, const struct timespec *);
static int (*real_settimeofday)(const struct timeval *, const struct timezone *);
static int (*real_adjtimex)(struct timex *);
static int (*real_clock_adjtime)(clockid_t, struct timex *);
static int (*real_timer_create)(clockid_t, struct sigevent *, timer_t *);
static int (*real_timer_settime)(timer_t, int, const struct itimerspec *,
                                 struct itimerspec *);
static int (*real_timerfd_create)(int, int);
static int (*real_timerfd_settime)(int, int, const struct itimerspec *,
                                   struct itimerspec *);

/* Clocks of timers and timer fds created through this library. */
static struct { int used; timer_t id; clockid_t clock; } timers[MAX_TRACKED];
static struct { int used; int fd; clockid_t clock; } tfds[MAX_TRACKED];

static void *next(const char *name)
{
    return dlsym(RTLD_NEXT, name);
}

static void resolve(void)
{
    real_clock_gettime = next("clock_gettime");
    real_gettimeofday = next("gettimeofday");
    real_clock_settime = next("clock_settime");
    real_settimeofday = next("settimeofday");
    real_adjtimex = next("adjtimex");
    real_clock_adjtime = next("clock_adjtime");
    real_timer_create = next("timer_create");
    real_timer_settime = next("timer_settime");
    real_timerfd_create = next("timerfd_create");
    real_timerfd_settime = next("timerfd_settime");
}

static int shifted(clockid_t c)
{
    return c == CLOCK_REALTIME || c == CLOCK_REALTIME_COARSE ||
           c == CLOCK_REALTIME_ALARM || c == CLOCK_TAI;
}

static int64_t get_offset(void)
{
    if (shared_offset)
        return __atomic_load_n(shared_offset, __ATOMIC_SEQ_CST);
    return __atomic_load_n(&local_offset, __ATOMIC_SEQ_CST);
}

static void set_offset(int64_t v)
{
    if (shared_offset)
        __atomic_store_n(shared_offset, v, __ATOMIC_SEQ_CST);
    else
        __atomic_store_n(&local_offset, v, __ATOMIC_SEQ_CST);
}

static void log_line(const char *fmt, ...)
{
    char buf[512];
    int n, saved = errno;
    va_list ap;

    if (log_path[0] == 0)
        return;
    n = snprintf(buf, sizeof buf, "rollover-shim pid=%d ", (int)getpid());
    va_start(ap, fmt);
    n += vsnprintf(buf + n, sizeof buf - (size_t)n, fmt, ap);
    va_end(ap);
    if (n >= (int)sizeof buf - 1)
        n = (int)sizeof buf - 2;
    buf[n++] = '\n';
    /* The guest shares the host's descriptor table and may close our descriptor;
     * reopen by path when the write fails. */
    if (log_fd < 0 || write(log_fd, buf, (size_t)n) < 0) {
        int fd = open(log_path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0) {
            int high = fcntl(fd, F_DUPFD_CLOEXEC, 900);
            if (high >= 0) {
                close(fd);
                fd = high;
            }
            log_fd = fd;
            if (write(log_fd, buf, (size_t)n) < 0) {
                /* nothing more can be done */
            }
        }
    }
    errno = saved;
}

static int64_t host_now_ns(void)
{
    struct timespec ts;
    if (!real_clock_gettime || real_clock_gettime(CLOCK_REALTIME, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * NSEC + ts.tv_nsec;
}

static int64_t parse_i64(const char *s, int *ok)
{
    char *end;
    long long v;
    errno = 0;
    v = strtoll(s, &end, 10);
    *ok = errno == 0 && end != s && *end == 0;
    return (int64_t)v;
}

static void map_state(const char *path, int have_at, int64_t at_offset)
{
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    struct stat st;
    void *p;

    if (fd < 0) {
        log_line("error what=state-open errno=%d", errno);
        return;
    }
    if (fstat(fd, &st) != 0) {
        close(fd);
        return;
    }
    if (st.st_size < (off_t)sizeof(int64_t)) {
        int64_t init = have_at ? at_offset : 0;
        if (pwrite(fd, &init, sizeof init, 0) != (ssize_t)sizeof init) {
            close(fd);
            return;
        }
    }
    p = mmap(NULL, sizeof(int64_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
        log_line("error what=state-map errno=%d", errno);
        return;
    }
    shared_offset = p;
}

__attribute__((constructor)) static void shim_init(void)
{
    const char *at = getenv("ROLLOVER_TIME_AT");
    const char *state = getenv("ROLLOVER_SHIM_STATE");
    const char *log = getenv("ROLLOVER_SHIM_LOG");
    int have_at = 0;
    int64_t offset = 0;

    resolve();
    if (log && strlen(log) < sizeof log_path)
        strcpy(log_path, log);
    if (at) {
        int ok;
        int64_t secs = parse_i64(at, &ok);
        if (ok && secs > INT64_MIN / NSEC && secs < INT64_MAX / NSEC) {
            offset = secs * NSEC - host_now_ns();
            have_at = 1;
        } else {
            log_line("error what=bad-ROLLOVER_TIME_AT");
        }
    }
    set_offset(offset);
    if (state)
        map_state(state, have_at, offset);
    log_line("start offset_ns=%" PRId64 " shared=%d", get_offset(),
             shared_offset != NULL);
}

static void log_read(const char *fn, clockid_t c, int64_t sec)
{
    if (read_logged >= READ_LOG_CAP)
        return;
    read_logged++;
    log_line("read fn=%s clock=%d sec=%" PRId64, fn, (int)c, sec);
}

static void shift_ts(struct timespec *ts, int64_t off)
{
    int64_t ns = (int64_t)ts->tv_sec * NSEC + ts->tv_nsec + off;
    int64_t s = ns / NSEC, r = ns % NSEC;
    if (r < 0) {
        r += NSEC;
        s -= 1;
    }
    ts->tv_sec = (time_t)s;
    ts->tv_nsec = (long)r;
}

int clock_gettime(clockid_t c, struct timespec *ts)
{
    int r;
    if (!real_clock_gettime)
        resolve();
    r = real_clock_gettime(c, ts);
    /* r == 0 implies a valid ts (the kernel fails with EFAULT otherwise) */
    if (r == 0 && shifted(c)) {
        shift_ts(ts, get_offset());
        log_read("clock_gettime", c, (int64_t)ts->tv_sec);
    }
    return r;
}

int gettimeofday(struct timeval *tv, void *tz)
{
    int r;
    if (!real_gettimeofday)
        resolve();
    struct timeval *volatile out = tv; /* may be NULL; glibc marks it nonnull */
    r = real_gettimeofday(tv, tz);
    if (r == 0 && out) {
        struct timespec ts = { tv->tv_sec, tv->tv_usec * 1000 };
        shift_ts(&ts, get_offset());
        tv->tv_sec = ts.tv_sec;
        tv->tv_usec = ts.tv_nsec / 1000;
        log_read("gettimeofday", CLOCK_REALTIME, (int64_t)tv->tv_sec);
    }
    return r;
}

time_t time(time_t *t)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
        return (time_t)-1;
    if (t)
        *t = ts.tv_sec;
    return ts.tv_sec;
}

/* Sets the virtual clock to `ns` (nanoseconds since the epoch). */
static void set_virtual(const char *fn, int64_t ns)
{
    int64_t old = get_offset();
    int64_t now = host_now_ns();
    set_offset(ns - now);
    log_line("set fn=%s sec=%" PRId64 " nsec=%" PRId64 " old_sec=%" PRId64, fn,
             ns / NSEC, ns % NSEC, (now + old) / NSEC);
}

int clock_settime(clockid_t c, const struct timespec *ts)
{
    if (!real_clock_settime)
        resolve();
    if (c == CLOCK_REALTIME) {
        const struct timespec *volatile in = ts; /* may be NULL despite nonnull */
        if (!in || in->tv_nsec < 0 || in->tv_nsec >= NSEC) {
            errno = EINVAL;
            return -1;
        }
        set_virtual("clock_settime", (int64_t)ts->tv_sec * NSEC + ts->tv_nsec);
        return 0;
    }
    return real_clock_settime(c, ts);
}

int settimeofday(const struct timeval *tv, const struct timezone *tz)
{
    if (!real_settimeofday)
        resolve();
    if (tv) {
        if (tv->tv_usec < 0 || tv->tv_usec >= 1000000) {
            errno = EINVAL;
            return -1;
        }
        set_virtual("settimeofday",
                    (int64_t)tv->tv_sec * NSEC + (int64_t)tv->tv_usec * 1000);
    }
    if (tz)
        log_line("set fn=settimeofday tz_minuteswest=%d", tz->tz_minuteswest);
    return 0;
}

/* adjtimex and clock_adjtime on CLOCK_REALTIME: ADJ_SETOFFSET moves the virtual
 * clock, other modes are logged as slews; the kernel is only asked to read. */
static int adjust(const char *fn, clockid_t c, struct timex *tx)
{
    unsigned int modes;
    int r;

    if (!tx) {
        errno = EFAULT;
        return -1;
    }
    modes = tx->modes;
    if (modes & ADJ_SETOFFSET) {
        int64_t frac = (modes & ADJ_NANO) ? (int64_t)tx->time.tv_usec
                                          : (int64_t)tx->time.tv_usec * 1000;
        int64_t delta = (int64_t)tx->time.tv_sec * NSEC + frac;
        int64_t old = get_offset();
        set_offset(old + delta);
        log_line("set fn=%s mode=setoffset delta_ns=%" PRId64 " sec=%" PRId64, fn,
                 delta, (host_now_ns() + old + delta) / NSEC);
    }
    if (modes & ~(unsigned int)(ADJ_SETOFFSET | ADJ_NANO)) {
        log_line("slew fn=%s modes=0x%x offset=%ld freq=%ld status=%d", fn, modes,
                 (long)tx->offset, (long)tx->freq, tx->status);
    }
    tx->modes = 0;
    r = c == CLOCK_REALTIME ? real_adjtimex(tx) : real_clock_adjtime(c, tx);
    if (r >= 0) {
        int64_t frac = (tx->status & STA_NANO) ? (int64_t)tx->time.tv_usec
                                              : (int64_t)tx->time.tv_usec * 1000;
        struct timespec ts = { tx->time.tv_sec, (long)frac };
        shift_ts(&ts, get_offset());
        tx->time.tv_sec = ts.tv_sec;
        tx->time.tv_usec =
            (tx->status & STA_NANO) ? ts.tv_nsec : ts.tv_nsec / 1000;
        log_read(fn, c, (int64_t)ts.tv_sec);
    }
    return r;
}

int adjtimex(struct timex *tx)
{
    if (!real_adjtimex)
        resolve();
    return adjust("adjtimex", CLOCK_REALTIME, tx);
}

int ntp_adjtime(struct timex *tx)
{
    return adjtimex(tx);
}

int clock_adjtime(clockid_t c, struct timex *tx)
{
    if (!real_clock_adjtime)
        resolve();
    if (c != CLOCK_REALTIME)
        return real_clock_adjtime(c, tx);
    return adjust("clock_adjtime", c, tx);
}

int timer_create(clockid_t c, struct sigevent *sev, timer_t *id)
{
    int r;
    if (!real_timer_create)
        resolve();
    r = real_timer_create(c, sev, id);
    if (r == 0 && id && shifted(c)) {
        for (int i = 0; i < MAX_TRACKED; i++) {
            if (!timers[i].used) {
                timers[i].used = 1;
                timers[i].id = *id;
                timers[i].clock = c;
                break;
            }
        }
    }
    return r;
}

static int timer_is_shifted(timer_t id)
{
    for (int i = 0; i < MAX_TRACKED; i++)
        if (timers[i].used && timers[i].id == id)
            return 1;
    return 0;
}

int timer_settime(timer_t id, int flags, const struct itimerspec *v,
                  struct itimerspec *old)
{
    if (!real_timer_settime)
        resolve();
    if ((flags & TIMER_ABSTIME) && v && timer_is_shifted(id)) {
        struct itimerspec h = *v;
        if (h.it_value.tv_sec || h.it_value.tv_nsec)
            shift_ts(&h.it_value, -get_offset());
        log_line("timer fn=timer_settime abs_sec=%" PRId64,
                 (int64_t)v->it_value.tv_sec);
        return real_timer_settime(id, flags, &h, old);
    }
    return real_timer_settime(id, flags, v, old);
}

int timerfd_create(int c, int flags)
{
    int fd;
    if (!real_timerfd_create)
        resolve();
    fd = real_timerfd_create(c, flags);
    if (fd >= 0) {
        int slot = -1;
        for (int i = 0; i < MAX_TRACKED; i++) {
            if (tfds[i].used && tfds[i].fd == fd) {
                slot = i; /* descriptor number reused after a close */
                break;
            }
            if (!tfds[i].used && slot < 0)
                slot = i;
        }
        if (slot >= 0) {
            tfds[slot].used = shifted(c);
            tfds[slot].fd = fd;
            tfds[slot].clock = c;
        }
    }
    return fd;
}

int timerfd_settime(int fd, int flags, const struct itimerspec *v,
                    struct itimerspec *old)
{
    if (!real_timerfd_settime)
        resolve();
    if ((flags & TFD_TIMER_ABSTIME) && v) {
        for (int i = 0; i < MAX_TRACKED; i++) {
            if (tfds[i].used && tfds[i].fd == fd) {
                struct itimerspec h = *v;
                if (h.it_value.tv_sec || h.it_value.tv_nsec)
                    shift_ts(&h.it_value, -get_offset());
                log_line("timer fn=timerfd_settime abs_sec=%" PRId64,
                         (int64_t)v->it_value.tv_sec);
                return real_timerfd_settime(fd, flags, &h, old);
            }
        }
    }
    return real_timerfd_settime(fd, flags, v, old);
}
