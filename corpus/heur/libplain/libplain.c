/* A library compiled with one width of time_t whose interface carries no time type:
 * it reads the clock only internally. */
#include <time.h>
#include "libplain.h"

int plain_add(int a, int b)
{
    return a + b;
}

int plain_clock_ok(void)
{
    return time(NULL) > 0;
}
