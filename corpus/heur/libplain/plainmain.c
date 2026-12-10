/* Program side of libplain: its own time ABI shows in its time() import. */
#include <stdio.h>
#include <time.h>
#include "libplain.h"

int main(void)
{
    time_t t = time(NULL);
    printf("%lld %d %d\n", (long long)t, plain_add(1, 2), plain_clock_ok());
    return 0;
}
