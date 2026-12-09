/* Calls whose argument structures do not involve time but whose symbols are
 * redirected when time_t is 64-bit (ioctl, fcntl). */
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>

int main(void)
{
    int avail = 0;
    int flags = fcntl(0, F_GETFL);

    ioctl(0, FIONREAD, &avail);
    printf("%d %d\n", flags, avail);
    return 0;
}
