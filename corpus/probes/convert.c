/* Converts between time_t and broken-down time. */
#include <stdio.h>
#include <time.h>

int main(int argc, char **argv)
{
    time_t t = (time_t)argc * 2147483000;
    struct tm *tm = localtime(&t);
    time_t back;

    (void)argv;
    if (tm == NULL)
        return 1;
    back = mktime(tm);
    printf("%d %lld\n", tm->tm_year + 1900, (long long)back);
    return 0;
}
