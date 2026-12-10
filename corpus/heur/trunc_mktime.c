/* Truncation positive: mktime() result kept as unsigned 32 bits. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

volatile uint32_t expiry;

int main(void)
{
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_year = 140; /* 2040 */
    tm.tm_mday = 1;
    expiry = (uint32_t)mktime(&tm);
    printf("%u\n", (unsigned)expiry);
    return 0;
}
