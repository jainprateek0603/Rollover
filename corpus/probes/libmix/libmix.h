/* Interface of the libmix test library: struct timespec crosses the library
 * boundary, so library and program must agree on the width of time_t. */
#ifndef LIBMIX_H
#define LIBMIX_H
#include <time.h>

int mix_now(struct timespec *ts);
long long mix_seconds(const struct timespec *ts);
#endif
