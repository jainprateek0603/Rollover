/*
 * Spike probe for docs/SPIKE-QEMU-TIME.md: exercises each guest time path that QEMU
 * user mode emulates and prints what the guest observes, one "name value" line each.
 * Run under qemu-<arch> with the host-side shim (shim/rollover-timeshim.c) and a
 * virtual time; corpus/spike/run.py compares the values with the virtual clock.
 *
 * Never run it with --set outside a sandbox without capabilities: as root and without
 * the shim it sets the host clock.
 *
 * Raw system calls go through syscall(2) so that the QEMU path does not depend on
 * which entry point the C library prefers.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <sys/wait.h>
#ifndef ADJ_SETOFFSET
#define ADJ_SETOFFSET 0x0100
#endif
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/timerfd.h>
#endif

struct ts32 { int32_t s, ns; };
struct ts64 { int64_t s; int64_t ns; };
struct tv32 { int32_t s, us; };

/* Absolute deadline one second in the guest's past: a wait on it expires at once
 * when the deadline is read on the guest's clock, and blocks when it reaches the host
 * kernel unshifted (host time is years earlier). Each wait runs in a child process
 * that the parent kills after 3 s; C libraries retry some waits after signals. */
static struct timespec past_deadline(void)
{
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    now.tv_sec -= 1;
    return now;
}

static void wait_nanosleep(void)
{
    struct timespec dl = past_deadline();
    clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &dl, NULL);
}

static void wait_sem(void)
{
    struct timespec dl = past_deadline();
    sem_t sem;
    sem_init(&sem, 0, 0);
    sem_timedwait(&sem, &dl);
}

static void wait_cond(void)
{
    struct timespec dl = past_deadline();
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c = PTHREAD_COND_INITIALIZER;
    pthread_mutex_lock(&m);
    pthread_cond_timedwait(&c, &m, &dl);
}

static void wait_timerfd(void)
{
    struct itimerspec its;
    uint64_t n;
    int tfd = timerfd_create(CLOCK_REALTIME, 0);
    memset(&its, 0, sizeof its);
    its.it_value = past_deadline();
    timerfd_settime(tfd, TFD_TIMER_ABSTIME, &its, NULL);
    (void)read(tfd, &n, sizeof n);
}

static void run_wait(const char *name, void (*fn)(void))
{
    pid_t pid = fork();
    if (pid == 0) {
        fn();
        _exit(0);
    }
    for (int i = 0; i < 30; i++) {
        struct timespec tick = {0, 100000000};
        int st;
        if (waitpid(pid, &st, WNOHANG) == pid) {
            printf("%s expired\n", name);
            return;
        }
        nanosleep(&tick, NULL);
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    printf("%s blocked\n", name);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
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

    run_wait("abs_clock_nanosleep", wait_nanosleep);
    run_wait("abs_sem_timedwait", wait_sem);
    run_wait("abs_cond_timedwait", wait_cond);
    run_wait("abs_timerfd", wait_timerfd);

    /* setting the clock: the shim turns this into a change of the offset. Only with
     * --set, which run.py passes inside a sandbox without capabilities: run as root
     * without the shim, these calls set the host's clock. */
    if (argc > 1 && strcmp(argv[1], "--set") == 0) {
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
