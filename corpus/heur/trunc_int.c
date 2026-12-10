/* Truncation positive: time() assigned to an int and passed on. */
#include <stdio.h>
#include <time.h>

volatile int seconds;

int main(void)
{
    int now = time(NULL);
    seconds = now;
    printf("%d\n", seconds);
    return 0;
}
