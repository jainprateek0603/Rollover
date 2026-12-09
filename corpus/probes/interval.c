/* Relative timeouts only. */
#include <stdio.h>
#include <sys/select.h>
#include <time.h>

int main(void)
{
    struct timespec d = {0, 1000000};
    struct timeval tv = {0, 1000};
    int r;

    nanosleep(&d, NULL);
    r = select(0, NULL, NULL, NULL, &tv);
    printf("%d\n", r);
    return 0;
}
