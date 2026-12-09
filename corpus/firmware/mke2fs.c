/* Stand-in for mke2fs in the synthetic firmware images (corpus/firmware.py): prints
 * "mke2fs <version> (<date>)" with separate version and date strings, as e2fsprogs
 * does. It is not mke2fs. */
#include <stdio.h>
#include <time.h>

#ifndef E2FSPROGS_VERSION
#error "define E2FSPROGS_VERSION"
#endif

int main(void)
{
	time_t t = time(NULL);
	fprintf(stderr, "mke2fs %s (%s)\n", E2FSPROGS_VERSION, "20-Mar-2020");
	return t == 0;
}
