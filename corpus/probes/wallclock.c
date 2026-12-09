/* Reads the wall clock through the three common entry points. */
#include <stdio.h>
#include <sys/time.h>
#include <time.h>

int main(void)
{
    struct timespec ts;
    struct timeval tv;
    time_t t = time(NULL);

    clock_gettime(CLOCK_REALTIME, &ts);
    gettimeofday(&tv, NULL);
    printf("%lld %lld %lld\n", (long long)t, (long long)ts.tv_sec, (long long)tv.tv_sec);
    return 0;
}
