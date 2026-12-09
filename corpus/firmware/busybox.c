/* Stand-in for a BusyBox binary in the synthetic firmware images (corpus/firmware.py).
 * It reproduces the two things Rollover reads from a real BusyBox: the banner of
 * libbb/messages.c ("BusyBox v<version> (<build>)") and the NUL-separated applet name
 * table of applets/applet_tables.c, which here lists ntpd. It is not BusyBox. */
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#ifndef BB_VER
#error "define BB_VER"
#endif

const char bb_banner[] = "BusyBox v" BB_VER " (2023-04-17 13:03:33 UTC)";
const char applet_names[] = "[\0[[\0ash\0cat\0date\0hwclock\0ls\0nslookup\0ntpd\0sh\0uptime\0";

int main(int argc, char **argv)
{
	struct timeval tv;
	time_t now = time(NULL);
	gettimeofday(&tv, NULL);
	if (argc > 1 && strcmp(argv[1], "--list") == 0) {
		for (const char *p = applet_names; *p; p += strlen(p) + 1)
			puts(p);
		return 0;
	}
	printf("%s multi-call binary. %lld %lld\n", bb_banner, (long long)now, (long long)tv.tv_sec);
	return 0;
}
