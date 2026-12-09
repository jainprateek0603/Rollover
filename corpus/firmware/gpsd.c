/* Stand-in for gpsd in the synthetic firmware images (corpus/firmware.py): prints its
 * version with gpsd's `-V` format, the string Rollover reads. It is not gpsd. */
#include <stdio.h>
#include <time.h>

#ifndef GPSD_VERSION
#error "define GPSD_VERSION"
#endif

int main(int argc, char **argv)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	(void)argc;
	printf("%s: %s (revision %s)\n", argv[0], GPSD_VERSION, GPSD_VERSION);
	return ts.tv_sec == 0;
}
