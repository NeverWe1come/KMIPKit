# Builds the C library of KMIPKit and installs it where C programs look.
#
#   make                 builds the library for release, in ../../target/release
#   make install         installs it under PREFIX (default /usr/local):
#                          include/kmipkit.h, kmipkit_operations.h, kmipkit_constants.h
#                          lib/libkmipkit_c.so.<version> (and .so.<major>, .so), libkmipkit_c.a
#                          lib/pkgconfig/kmipkit.pc
#   make uninstall       removes what install put there
#
# PREFIX, LIBDIR and INCLUDEDIR say where; DESTDIR is put before them, for
# who makes a package. FEATURES="" builds without the asynchronous pool (a
# program that includes the header then defines KMIP_NO_ASYNC).
#
# A program is then built with what pkg-config says:
#
#   cc program.c $(pkg-config --cflags --libs kmipkit)
#
# On Linux and macOS. On Windows, `cargo build --release -p kmipkit-ffi`
# gives kmipkit_c.dll and kmipkit_c.dll.lib, and the headers are in include/.

PREFIX     ?= /usr/local
LIBDIR     ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
FEATURES   ?= async
CARGO      ?= cargo
INSTALL    ?= install

ROOT    := $(abspath ../..)
TARGET  ?= $(ROOT)/target
BUILT   := $(TARGET)/release
VERSION := $(shell sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' $(ROOT)/Cargo.toml)
MAJOR   := $(firstword $(subst ., ,$(VERSION)))
HEADERS := include/kmipkit.h include/kmipkit_operations.h include/kmipkit_constants.h

ifeq ($(shell uname -s),Darwin)
SHARED       := libkmipkit_c.dylib
REAL         := libkmipkit_c.$(VERSION).dylib
COMPAT       := libkmipkit_c.$(MAJOR).dylib
INSTALL_NAME := $(LIBDIR)/$(COMPAT)
PRIVATE_LIBS := -lssl -lcrypto -framework Security -framework CoreFoundation
else
SHARED       := libkmipkit_c.so
REAL         := libkmipkit_c.so.$(VERSION)
COMPAT       := libkmipkit_c.so.$(MAJOR)
INSTALL_NAME := $(COMPAT)
PRIVATE_LIBS := -lssl -lcrypto -lpthread -ldl -lm
endif

all: build

build:
	KMIPKIT_INSTALL_NAME=$(INSTALL_NAME) $(CARGO) build --release --locked -p kmipkit-ffi \
	    --no-default-features --features "$(FEATURES)" --target-dir $(TARGET)

install: build
	$(INSTALL) -d $(DESTDIR)$(INCLUDEDIR) $(DESTDIR)$(LIBDIR)/pkgconfig
	$(INSTALL) -m 644 $(HEADERS) $(DESTDIR)$(INCLUDEDIR)
	$(INSTALL) -m 755 $(BUILT)/$(SHARED) $(DESTDIR)$(LIBDIR)/$(REAL)
	ln -sf $(REAL) $(DESTDIR)$(LIBDIR)/$(COMPAT)
	ln -sf $(COMPAT) $(DESTDIR)$(LIBDIR)/$(SHARED)
	$(INSTALL) -m 644 $(BUILT)/libkmipkit_c.a $(DESTDIR)$(LIBDIR)
	sed -e 's|@PREFIX@|$(PREFIX)|' -e 's|@LIBDIR@|$(LIBDIR)|' \
	    -e 's|@INCLUDEDIR@|$(INCLUDEDIR)|' -e 's|@VERSION@|$(VERSION)|' \
	    -e 's|@PRIVATE_LIBS@|$(PRIVATE_LIBS)|' kmipkit.pc.in \
	    > $(DESTDIR)$(LIBDIR)/pkgconfig/kmipkit.pc

uninstall:
	rm -f $(addprefix $(DESTDIR)$(INCLUDEDIR)/,$(notdir $(HEADERS)))
	rm -f $(DESTDIR)$(LIBDIR)/$(REAL) $(DESTDIR)$(LIBDIR)/$(COMPAT) \
	    $(DESTDIR)$(LIBDIR)/$(SHARED) $(DESTDIR)$(LIBDIR)/libkmipkit_c.a \
	    $(DESTDIR)$(LIBDIR)/pkgconfig/kmipkit.pc

.PHONY: all build install uninstall
