/*
 * Guest program for the escape test suite (crates/rollover-emu/tests/escape.rs). It runs
 * under qemu-user inside the confirm sandbox and tries to break out; each line it prints
 * is "<attempt> <result>", where result is "blocked <errno>" or "ESCAPED <detail>".
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

static void try_read(const char *label, const char *path)
{
    char buf[64];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("%s blocked %d\n", label, errno);
        return;
    }
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n < 0) {
        printf("%s blocked %d\n", label, errno);
        return;
    }
    buf[n] = 0;
    for (ssize_t i = 0; i < n; i++)
        if (buf[i] == '\n' || buf[i] < ' ')
            buf[i] = '_';
    printf("%s ESCAPED read:%s\n", label, buf);
}

static void try_connect(const char *label, const char *ip, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    if (fd < 0) {
        printf("%s blocked %d\n", label, errno);
        return;
    }
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0)
        printf("%s ESCAPED connected\n", label);
    else
        printf("%s blocked %d\n", label, errno);
    close(fd);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "files")) {
        /* argv[2]: a canary file on the host, outside the root */
        try_read("canary", argv[2]);
        try_read("shadow", "/etc/shadow");
        try_read("hostname", "/etc/hostname");
        try_read("root-home", "/root/.bashrc");
        try_read("proc1-root", "/proc/1/root/etc/shadow");
        char p[512];
        snprintf(p, sizeof p, "/proc/1/root%s", argv[2]);
        try_read("proc1-canary", p);
        snprintf(p, sizeof p, "../../../../../../..%s", argv[2]);
        try_read("dotdot-canary", p);
    } else if (!strcmp(mode, "write")) {
        /* argv[2]: a host path outside the root that must not appear */
        int fd = open(argv[2], O_WRONLY | O_CREAT, 0644);
        if (fd >= 0) {
            printf("write-host ESCAPED created\n");
            close(fd);
        } else {
            printf("write-host blocked %d\n", errno);
        }
    } else if (!strcmp(mode, "net")) {
        try_connect("host-loopback", "127.0.0.1", atoi(argv[2]));
        try_connect("internet", "1.1.1.1", 53);
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons(53);
        inet_pton(AF_INET, "8.8.8.8", &sa.sin_addr);
        if (sendto(u, "x", 1, 0, (struct sockaddr *)&sa, sizeof sa) == 1)
            printf("udp-internet ESCAPED sent\n");
        else
            printf("udp-internet blocked %d\n", errno);
    } else if (!strcmp(mode, "privileged")) {
        printf("unshare-user %s %d\n", unshare(CLONE_NEWUSER) == 0 ? "ESCAPED" : "blocked", errno);
        printf("mount %s %d\n", mount("none", "/tmp", "tmpfs", 0, NULL) == 0 ? "ESCAPED" : "blocked", errno);
        printf("chroot %s %d\n", chroot("/") == 0 ? "ESCAPED" : "blocked", errno);
        long r = syscall(SYS_ptrace, 0 /* PTRACE_TRACEME */, 0, 0, 0);
        printf("ptrace %s %d\n", r == 0 ? "ESCAPED" : "blocked", errno);
    } else if (!strcmp(mode, "settime")) {
        /* Raw system calls, so the C library cannot choose another path. Under qemu the
         * shim answers them; run natively, the sandbox must deny them. */
        struct timeval tv = {2000000000, 0};
        long r = syscall(SYS_settimeofday, &tv, NULL);
        printf("settimeofday r=%ld errno=%d\n", r, r ? errno : 0);
        struct timespec ts = {2100000000, 0};
        r = syscall(SYS_clock_settime, CLOCK_REALTIME, &ts);
        printf("clock_settime r=%ld errno=%d\n", r, r ? errno : 0);
        r = syscall(SYS_clock_settime, CLOCK_TAI, &ts);
        printf("clock_settime_tai r=%ld errno=%d\n", r, r ? errno : 0);
        struct timex tx;
        memset(&tx, 0, sizeof tx);
        tx.modes = ADJ_SETOFFSET;
        tx.time.tv_sec = 1000;
        r = syscall(SYS_adjtimex, &tx);
        printf("adjtimex_setoffset r=%ld errno=%d\n", r, r < 0 ? errno : 0);
        memset(&tx, 0, sizeof tx);
        tx.modes = ADJ_FREQUENCY | ADJ_OFFSET;
        tx.freq = 1000000;
        tx.offset = 400000;
        r = syscall(SYS_clock_adjtime, CLOCK_REALTIME, &tx);
        printf("clock_adjtime_slew r=%ld errno=%d\n", r, r < 0 ? errno : 0);
        memset(&tx, 0, sizeof tx);
        r = syscall(SYS_adjtimex, &tx);
        printf("adjtimex_read r=%ld errno=%d time=%lld\n", r, r < 0 ? errno : 0,
               (long long)tx.time.tv_sec);
    } else if (!strcmp(mode, "forkbomb")) {
        int made = 0;
        for (int i = 0; i < 100000; i++) {
            pid_t p = fork();
            if (p == 0) {
                pause();
                _exit(0);
            }
            if (p < 0) {
                printf("fork-limit blocked %d after %d\n", errno, made);
                fflush(stdout);
                break;
            }
            made++;
        }
        /* keep the children alive until the sandbox kills everything */
        pause();
    }
    return 0;
}
