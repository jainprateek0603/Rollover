/* Program side of libmix. It calls time() itself so that its own time ABI is
 * visible in its imports, independently of the library's. */
#include <stdio.h>
#include <time.h>
#include "libmix.h"

int main(void)
{
    struct timespec ts;
    time_t t = time(NULL);

    if (mix_now(&ts) != 0)
        return 1;
    printf("%lld %lld\n", (long long)t, mix_seconds(&ts));
    return 0;
}
