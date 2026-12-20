CC      ?= gcc
CFLAGS  ?= -std=gnu11 -O2 -Wall -Wextra -Werror -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now
SRCS     = confined_d.c confine.c probes.c tests/extra_probes.c

.PHONY: all test setup load-profile clean

all: confined_d

confined_d: $(SRCS) common.h confine.h probes.h tests/extra_probes.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS) -lseccomp

run_tests: harness/run_tests.c probes.c probes.h
	$(CC) -Wall -Wextra -o $@ harness/run_tests.c probes.c

# one-time: dedicated unprivileged account
setup:
	id confd >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin confd

load-profile:
	apparmor_parser -r policy/usr.local.bin.confined_d

test: all run_tests
	@id confd >/dev/null 2>&1 || $(MAKE) setup
	@if command -v apparmor_parser >/dev/null; then $(MAKE) load-profile; fi
	./run_tests
	./tests/run_extra.sh

clean:
	rm -f confined_d run_tests
