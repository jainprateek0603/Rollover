/*
 * Spike probe for docs/SPIKE-QEMU-TIME.md: exercises each guest time path that QEMU
 * user mode emulates and prints what the guest observes, one "name value" line each.
 * Run under qemu-<arch> with the host-side shim (shim/rollover-timeshim.c) and a
 * virtual time; corpus/spike/run.py compares the values with the virtual clock.
 *
 * Raw system calls go through syscall(2) so that the QEMU path does not depend on
 * which entry point the C library prefers.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/timerfd.h>
#endif
#ifndef ADJ_SETOFFSET
#define ADJ_SETOFFSET 0x0100 /* missing from uClibc-ng's <sys/timex.h> */
#endif

struct ts32 { int32_t s, ns; };
struct ts64 { int64_t s; int64_t ns; };
struct tv32 { int32_t s, us; };

static volatile sig_atomic_t alarmed;
static sigjmp_buf escape;
/* Some waits restart after a signal (pthread_cond_timedwait treats EINTR as a
 * spurious wake-up), so the guard leaves the blocked call with siglongjmp. */
static void on_alarm(int sig) { (void)sig; alarmed = 1; siglongjmp(escape, 1); }

static void guard(int secs)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm; /* no SA_RESTART: blocked calls return EINTR */
    sigaction(SIGALRM, &sa, NULL);
    alarmed = 0;
    alarm(secs);
}

int main(void)
{
    printf("sizeof_time_t %d\n", (int)sizeof(time_t));

    /* libc entry points (vDSO or system call, as the C library chooses) */
    printf("libc_time %lld\n", (long long)time(NULL));
    {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        printf("libc_gettimeofday %lld\n", (long long)tv.tv_sec);
    }
    {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        printf("libc_clock_gettime %lld\n", (long long)ts.tv_sec);
        clock_gettime(CLOCK_REALTIME_COARSE, &ts);
        printf("libc_clock_gettime_coarse %lld\n", (long long)ts.tv_sec);
        clock_gettime(CLOCK_TAI, &ts);
        printf("libc_clock_gettime_tai %lld\n", (long long)ts.tv_sec);
    }

    /* raw legacy (32-bit) and time64 system calls */
#ifdef SYS_time
    {
        long r = syscall(SYS_time, 0);
        printf("sys_time %ld\n", r);
    }
#endif
#if defined(SYS_gettimeofday)
    if (sizeof(long) == 4) {
        struct tv32 tv = {0, 0};
        long r = syscall(SYS_gettimeofday, &tv, 0);
        printf("sys_gettimeofday32 %ld r=%ld\n", (long)tv.s, r);
    }
#endif
#if defined(SYS_clock_gettime) && !defined(__x86_64__)
    {
        struct ts32 t = {0, 0};
        long r = syscall(SYS_clock_gettime, CLOCK_REALTIME, &t);
        printf("sys_clock_gettime32 %ld r=%ld\n", (long)t.s, r);
    }
#endif
#ifdef SYS_clock_gettime64
    {
        struct ts64 t = {0, 0};
        long r = syscall(SYS_clock_gettime64, CLOCK_REALTIME, &t);
        printf("sys_clock_gettime64 %lld r=%ld\n", (long long)t.s, r);
    }
#endif
    {
        struct timex tx;
        memset(&tx, 0, sizeof tx);
        int r = adjtimex(&tx);
        printf("libc_adjtimex_read %lld r=%d\n", (long long)tx.time.tv_sec, r);
    }

    /* file timestamps: explicit (stored value) and "now" (kernel's clock) */
    {
        const char *f = "/tmp/rollover-spike-file";
        int fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        struct timespec times[2] = {{2147483700, 0}, {2147483700, 0}};
        struct stat st;
        if (fd >= 0)
            close(fd);
        int r = utimensat(AT_FDCWD, f, times, 0);
        stat(f, &st);
        printf("file_explicit %lld r=%d\n", (long long)st.st_mtime, r);
        r = utimensat(AT_FDCWD, f, NULL, 0);
        stat(f, &st);
        printf("file_now %lld r=%d\n", (long long)st.st_mtime, r);
        unlink(f);
    }

    /* absolute deadlines one second in the guest's past: they must expire at once
     * when the deadline is read on the guest's clock */
    {
        struct timespec now, dl;
        clock_gettime(CLOCK_REALTIME, &now);
        dl = now;
        dl.tv_sec -= 1;
        volatile int r = -1;
        guard(3);
        if (!sigsetjmp(escape, 1))
            r = clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &dl, NULL);
        alarm(0);
        printf("abs_clock_nanosleep %s r=%d\n", alarmed ? "blocked" : "expired", r);

        sem_t sem;
        sem_init(&sem, 0, 0);
        int e = 0;
        r = -1;
        guard(3);
        if (!sigsetjmp(escape, 1)) {
            r = sem_timedwait(&sem, &dl);
            e = errno;
        }
        alarm(0);
        printf("abs_sem_timedwait %s r=%d errno=%d\n",
               alarmed ? "blocked" : "expired", r, r ? e : 0);

        pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t c = PTHREAD_COND_INITIALIZER;
        pthread_mutex_lock(&m);
        r = -1;
        guard(3);
        if (!sigsetjmp(escape, 1))
            r = pthread_cond_timedwait(&c, &m, &dl);
        alarm(0);
        if (!alarmed)
            pthread_mutex_unlock(&m);
        printf("abs_cond_timedwait %s r=%d\n", alarmed ? "blocked" : "expired", r);

        int tfd = timerfd_create(CLOCK_REALTIME, 0);
        struct itimerspec its;
        memset(&its, 0, sizeof its);
        its.it_value = dl;
        r = timerfd_settime(tfd, TFD_TIMER_ABSTIME, &its, NULL);
        uint64_t n = 0;
        volatile ssize_t got = -1;
        guard(3);
        if (!sigsetjmp(escape, 1))
            got = read(tfd, &n, sizeof n);
        alarm(0);
        printf("abs_timerfd %s r=%d got=%d\n", alarmed ? "blocked" : "expired", r,
               (int)got);
        close(tfd);
    }

    /* setting the clock: the shim turns this into a change of the offset */
    {
        struct timeval tv = {(time_t)2000000000, 0};
        int r = settimeofday(&tv, NULL);
        printf("set_settimeofday r=%d errno=%d\n", r, r ? errno : 0);
        printf("after_settimeofday %lld\n", (long long)time(NULL));
        struct timespec ts = {(time_t)2100000000, 0};
        r = clock_settime(CLOCK_REALTIME, &ts);
        printf("set_clock_settime r=%d errno=%d\n", r, r ? errno : 0);
        printf("after_clock_settime %lld\n", (long long)time(NULL));
        struct timex tx;
        memset(&tx, 0, sizeof tx);
        tx.modes = ADJ_SETOFFSET;
        tx.time.tv_sec = 1000;
        r = adjtimex(&tx);
        printf("set_adjtimex_setoffset r=%d errno=%d\n", r, r < 0 ? errno : 0);
        printf("after_adjtimex %lld\n", (long long)time(NULL));
        memset(&tx, 0, sizeof tx);
        tx.modes = ADJ_OFFSET | ADJ_STATUS;
        tx.offset = 500;
        tx.status = STA_PLL;
        r = adjtimex(&tx);
        printf("slew_adjtimex r=%d errno=%d\n", r, r < 0 ? errno : 0);
    }
    return 0;
}
