/* Truncation positive: the time is kept in a 32-bit field. */
#include <stdint.h>
#include <stdio.h>
#include <time.h>

struct record {
    int32_t stamp; /* 32-bit time field: wraps in 2038 even with 64-bit time_t */
    int32_t value;
};

volatile struct record last;

int main(void)
{
    last.stamp = (int32_t)time(NULL);
    last.value = 1;
    printf("%d\n", (int)last.stamp);
    return 0;
}
