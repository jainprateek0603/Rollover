/* Truncation negative: 64-bit time values kept as time_t and long long. */
#include <stdio.h>
#include <string.h>
#include <time.h>

volatile time_t started;
volatile long long expiry;

int main(void)
{
    struct tm tm;
    started = time(NULL);
    memset(&tm, 0, sizeof tm);
    tm.tm_year = 140;
    tm.tm_mday = 1;
    expiry = mktime(&tm);
    printf("%lld %lld\n", (long long)started, expiry);
    return 0;
}
