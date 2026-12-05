# autosort - Linux build (GCC or Clang, x86-64 and ARM64)
#
#   make                build ./autosort (optimised and hardened)
#   make check          build, then run the self-test and the test suite
#   sudo make powerfail power-failure simulation on a loop-mounted disk image
#   make static         build ./autosort as a static executable
#   make debug          build ./autosort-debug with ASan + UBSan
#   make windows        cross-compile autosort.exe (32-bit) with MinGW-w64
#   make install        install to $(PREFIX)/bin   (default /usr/local)
#   make clean

CC      ?= gcc
PREFIX  ?= /usr/local
CFLAGS  ?= -O2

STD     := -std=c17
WARN    := -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wformat=2 \
           -Wstrict-prototypes -Wcast-qual -Wwrite-strings -Wvla

# Compiler and linker hardening: fortified libc calls, stack canaries,
# stack-clash protection, position-independent executable, read-only
# relocations, non-executable stack.
HARDEN  := -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
           -fstack-clash-protection -fPIE
LDHARD  := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

# Control-flow protection exists on x86 only.
ifneq ($(filter x86_64 i686,$(shell uname -m)),)
HARDEN  += -fcf-protection
endif

all: autosort

autosort: autosort.c
	$(CC) $(STD) $(CFLAGS) $(WARN) $(HARDEN) -o $@ autosort.c $(LDHARD) $(LDFLAGS)

# A fully static executable: runs on any Linux of the same architecture,
# whatever its C library version.
static: autosort.c
	$(CC) $(STD) $(CFLAGS) $(WARN) $(HARDEN) -static-pie -o autosort autosort.c \
	    -Wl,-z,relro,-z,now -Wl,-z,noexecstack $(LDFLAGS)

debug: autosort.c
	$(CC) $(STD) -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
	    $(WARN) -o autosort-debug autosort.c

check: autosort
	./autosort --self-test
	$(CC) -shared -fPIC -O2 -o tests/faultshim.so tests/faultshim.c -ldl
	SHIM="$(CURDIR)/tests/faultshim.so" bash tests/run_tests.sh ./autosort

# Needs root (it mounts a small ext4 image); touches nothing else.
powerfail: autosort
	bash tests/powerfail_test.sh ./autosort

windows:
	$(MAKE) -f Makefile.mingw32 CC=i686-w64-mingw32-gcc

install: autosort
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 755 autosort "$(DESTDIR)$(PREFIX)/bin/autosort"

uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/autosort"

clean:
	rm -f autosort autosort-debug autosort.exe tests/faultshim.so

.PHONY: all static debug check powerfail windows install uninstall clean
