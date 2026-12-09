/* Reads and writes file timestamps. */
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>

int main(int argc, char **argv)
{
    struct stat st;
    struct timespec times[2] = {{2147483700, 0}, {2147483700, 0}};
    const char *path = argc > 1 ? argv[1] : ".";

    if (stat(path, &st) != 0)
        return 1;
    if (argc > 2 && utimensat(AT_FDCWD, path, times, 0) != 0)
        return 2;
    printf("%lld\n", (long long)st.st_mtime);
    return 0;
}
