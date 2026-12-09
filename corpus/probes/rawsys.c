/* Reads the wall clock through a raw system call, bypassing the C library's
 * time64 redirection. On 32-bit ABIs with a time32 call this is that call:
 * glibc and old musl name it SYS_clock_gettime, musl >= 1.2 SYS_clock_gettime32.
 * ABIs without a time32 call (riscv32) only have SYS_clock_gettime64. */
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if defined(SYS_clock_gettime)
#define CLOCK_NR SYS_clock_gettime
typedef long sec_t; /* the kernel's time32 layout on 32-bit ABIs */
#elif defined(SYS_clock_gettime32)
#define CLOCK_NR SYS_clock_gettime32
typedef long sec_t;
#else
#define CLOCK_NR SYS_clock_gettime64
typedef long long sec_t;
#endif

int main(void)
{
    sec_t ts[2] = {0, 0};

    syscall(CLOCK_NR, CLOCK_REALTIME, ts);
    printf("%lld\n", (long long)ts[0]);
    return 0;
}
