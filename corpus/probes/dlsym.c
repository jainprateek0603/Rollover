/* Looks up clock_gettime at run time; no direct time import. */
#include <dlfcn.h>
#include <stdio.h>
#include <time.h>

typedef int (*clock_gettime_fn)(clockid_t, struct timespec *);

int main(void)
{
    struct timespec ts = {0, 0};
    void *h = dlopen(NULL, RTLD_NOW);
    clock_gettime_fn f;

    if (h == NULL)
        return 1;
    f = (clock_gettime_fn)dlsym(h, "clock_gettime");
    if (f == NULL)
        return 2;
    f(CLOCK_REALTIME, &ts);
    printf("%lld\n", (long long)ts.tv_sec);
    return 0;
}
