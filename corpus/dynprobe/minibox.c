/*
 * minibox: a tiny multi-call program for the M4 corpus evaluation of `rollover confirm`
 * (corpus/evaluate-dynamic.py). It implements just the BusyBox-compatible command lines
 * the probes use, with the C library's own time types and calls, so that the probe
 * outcome depends on the C library and its time_t width:
 *
 *   date [-u] [-d @SECONDS] [-r FILE] [+FORMAT]   (FORMAT: %Y or %s)
 *   touch -d @SECONDS FILE
 *   stat -c %Y FILE
 *   ntpd -n -q -p HOST:PORT                       (one SNTP exchange, then settimeofday)
 *
 * SECONDS that do not fit time_t are rejected ("invalid date"), as BusyBox and GNU
 * date do. The NTP client converts the server's transmit time with the RFC 4330 era
 * rule (seconds with the top bit clear belong to era 1, 2036-2104); built with
 * -DNTP_NAIVE it subtracts the 1900-1970 offset from the 32-bit seconds without era
 * handling, as many embedded clients do.
 *
 * Licence: MIT OR Apache-2.0 (as the rest of Rollover).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static const char *base(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

/* "@N" into a time_t; 0 when N is not a number or does not fit. */
static int parse_at(const char *s, time_t *out)
{
    char *end;
    long long v;
    if (s[0] != '@')
        return 0;
    errno = 0;
    v = strtoll(s + 1, &end, 10);
    if (errno || end == s + 1 || *end)
        return 0;
    *out = (time_t)v;
    return (long long)*out == v;
}

static int do_date(int argc, char **argv)
{
    time_t t;
    int have = 0;
    const char *fmt = "+%s";
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-u")) {
            continue;
        } else if (!strcmp(argv[i], "-d") && i + 1 < argc) {
            if (!parse_at(argv[++i], &t)) {
                fprintf(stderr, "date: invalid date '%s'\n", argv[i]);
                return 1;
            }
            have = 1;
        } else if (!strcmp(argv[i], "-r") && i + 1 < argc) {
            struct stat st;
            if (stat(argv[++i], &st) != 0) {
                fprintf(stderr, "date: %s: %s\n", argv[i], strerror(errno));
                return 1;
            }
            t = st.st_mtime;
            have = 1;
        } else if (argv[i][0] == '+') {
            fmt = argv[i];
        } else {
            fprintf(stderr, "date: unsupported argument %s\n", argv[i]);
            return 1;
        }
    }
    if (!have) {
        t = time(NULL);
        if (t == (time_t)-1) {
            fprintf(stderr, "date: cannot read the clock: %s\n", strerror(errno));
            return 1;
        }
    }
    if (!strcmp(fmt, "+%s")) {
        printf("%lld\n", (long long)t);
        return 0;
    }
    if (!strcmp(fmt, "+%Y")) {
        struct tm tm;
        if (!gmtime_r(&t, &tm)) {
            fprintf(stderr, "date: invalid date\n");
            return 1;
        }
        printf("%d\n", tm.tm_year + 1900);
        return 0;
    }
    fprintf(stderr, "date: unsupported format %s\n", fmt);
    return 1;
}

static int do_touch(int argc, char **argv)
{
    struct timespec ts[2];
    time_t t;
    if (argc != 4 || strcmp(argv[1], "-d") || !parse_at(argv[2], &t)) {
        fprintf(stderr, "touch: invalid date '%s'\n", argc > 2 ? argv[2] : "");
        return 1;
    }
    ts[0].tv_sec = ts[1].tv_sec = t;
    ts[0].tv_nsec = ts[1].tv_nsec = 0;
    if (utimensat(AT_FDCWD, argv[3], ts, 0) != 0) {
        int fd = open(argv[3], O_WRONLY | O_CREAT, 0644);
        if (fd < 0 || futimens(fd, ts) != 0) {
            fprintf(stderr, "touch: %s: %s\n", argv[3], strerror(errno));
            return 1;
        }
        close(fd);
    }
    return 0;
}

static int do_stat(int argc, char **argv)
{
    struct stat st;
    if (argc != 4 || strcmp(argv[1], "-c") || strcmp(argv[2], "%Y")) {
        fprintf(stderr, "stat: only -c %%Y FILE\n");
        return 1;
    }
    if (stat(argv[3], &st) != 0) {
        fprintf(stderr, "stat: can't stat '%s': %s\n", argv[3], strerror(errno));
        return 1;
    }
    printf("%lld\n", (long long)st.st_mtime);
    return 0;
}

static int do_ntpd(int argc, char **argv)
{
    const char *peer = NULL;
    char host[64];
    int port = 123;
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "-p") && i + 1 < argc)
            peer = argv[++i];
    if (!peer || strlen(peer) >= sizeof host) {
        fprintf(stderr, "ntpd: need -p HOST[:PORT]\n");
        return 1;
    }
    strcpy(host, peer);
    char *colon = strchr(host, ':');
    if (colon) {
        *colon = 0;
        port = atoi(colon + 1);
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        fprintf(stderr, "ntpd: bad address %s\n", host);
        return 1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct timeval to = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to);
    for (int attempt = 0; attempt < 5; attempt++) {
        unsigned char pkt[48];
        memset(pkt, 0, sizeof pkt);
        pkt[0] = (4 << 3) | 3;
        if (sendto(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&sa, sizeof sa) < 0)
            continue;
        ssize_t n = recv(fd, pkt, sizeof pkt, 0);
        if (n < 48 || (pkt[0] & 7) != 4)
            continue;
        uint32_t secs = ((uint32_t)pkt[40] << 24) | ((uint32_t)pkt[41] << 16) |
                        ((uint32_t)pkt[42] << 8) | pkt[43];
        long long unix_secs;
#ifdef NTP_NAIVE
        unix_secs = (long long)secs - 2208988800LL;
#else
        unix_secs = (long long)secs - 2208988800LL;
        if (!(secs & 0x80000000u))
            unix_secs += 4294967296LL; /* era 1 */
#endif
        struct timeval tv;
        tv.tv_sec = (time_t)unix_secs;
        tv.tv_usec = 0;
        if (settimeofday(&tv, NULL) != 0) {
            fprintf(stderr, "ntpd: settimeofday: %s\n", strerror(errno));
            return 1;
        }
        printf("ntpd: set time to %lld\n", (long long)tv.tv_sec);
        return 0;
    }
    fprintf(stderr, "ntpd: no reply\n");
    return 1;
}

int main(int argc, char **argv)
{
    const char *name = base(argv[0]);
    if (!strcmp(name, "date"))
        return do_date(argc, argv);
    if (!strcmp(name, "touch"))
        return do_touch(argc, argv);
    if (!strcmp(name, "stat"))
        return do_stat(argc, argv);
    if (!strcmp(name, "ntpd"))
        return do_ntpd(argc, argv);
    fprintf(stderr, "%s: applet not found\n", name);
    return 127;
}
