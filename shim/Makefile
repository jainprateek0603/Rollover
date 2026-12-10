# Builds the host-side time shim for `rollover confirm` (docs/ARCHITECTURE.md 12).
#   make -C shim            -> shim/rollover-timeshim.so
#   make -C shim install PREFIX=/usr/local
#                           -> $(PREFIX)/lib/rollover/rollover-timeshim.so
# The shim must be built for the host (the machine that runs qemu-user), not for the
# guest.
CC ?= cc
CFLAGS ?= -O2
CFLAGS += -Wall -Wextra -Werror -fPIC
PREFIX ?= /usr/local

rollover-timeshim.so: rollover-timeshim.c
	$(CC) $(CFLAGS) -shared -o $@ $< -ldl

install: rollover-timeshim.so
	install -D -m 0644 rollover-timeshim.so $(DESTDIR)$(PREFIX)/lib/rollover/rollover-timeshim.so

clean:
	rm -f rollover-timeshim.so

.PHONY: install clean
