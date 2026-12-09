/* Reads the wall clock through a raw system call, bypassing the C library's
 * time64 redirection. On 32-bit ABIs SYS_clock_gettime is the time32 call. */
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int main(void)
{
    long ts[2] = {0, 0}; /* the kernel's time32 layout on 32-bit ABIs */

    syscall(SYS_clock_gettime, CLOCK_REALTIME, ts);
    printf("%ld\n", ts[0]);
    return 0;
}
