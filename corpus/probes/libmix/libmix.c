#include "libmix.h"

int mix_now(struct timespec *ts)
{
    return clock_gettime(CLOCK_REALTIME, ts);
}

long long mix_seconds(const struct timespec *ts)
{
    return (long long)ts->tv_sec;
}
