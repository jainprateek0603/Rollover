/* Truncation negative: the 64-bit result is compared and printed, never narrowed. */
#include <stdio.h>
#include <time.h>

int main(void)
{
    time_t t = time(NULL);
    if (t < 0)
        return 1;
    printf("%lld\n", (long long)t);
    return 0;
}
