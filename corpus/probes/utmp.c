/* Login accounting: struct utmp carries 32-bit time fields on many ABIs. */
#include <stdio.h>
#include <string.h>
#include <utmp.h>

int main(void)
{
    struct utmp *u;
    struct utmp rec;
    int n = 0;

    setutent();
    while ((u = getutent()) != NULL)
        n++;
    endutent();

    memset(&rec, 0, sizeof rec);
    rec.ut_type = DEAD_PROCESS;
    updwtmp("/dev/null", &rec);
    printf("%d\n", n);
    return 0;
}
