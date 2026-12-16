# Builds the C library of crypto-agility as a release archive holds it
# (docs/releases.md):
#
#   make dist DISTDIR=d  in the directory d, a tree that can be moved
#                        anywhere:
#                          include/kmipkit_agility.h
#                          lib/libkmipkit_agility_c.so.<abi> (macOS:
#                          .<abi>.dylib, named @rpath/...), the link to it
#                          libkmipkit_agility_c.so, libkmipkit_agility_c.a
#                          lib/pkgconfig/kmipkit_agility.pc
#
# <abi> is KMIP_AGILITY_ABI_VERSION in src/lib.rs, as the core's
# (../kmipkit-ffi/Makefile).
#
# FEATURES="vendored-openssl" builds OpenSSL from source into the library
# instead of linking the system's. RUST_TARGET=<triple> builds for another
# target (x86_64-apple-darwin on an arm64 Mac).
#
# A program links the core's library too, which kmipkit_agility.pc asks
# pkg-config for (kmipkit.pc, at least of the version next to this one):
#
#   cc program.c $(pkg-config --cflags --libs kmipkit_agility)
#
# On Linux and macOS. On Windows, `cargo build --release -p
# kmipkit-agility-ffi` gives the DLL, and the header is in include/.

FEATURES    ?=
CARGO       ?= cargo
INSTALL     ?= install
RUST_TARGET ?=

TARGET      ?= $(abspath ../..)/target
BUILT       := $(TARGET)/$(if $(RUST_TARGET),$(RUST_TARGET)/)release
version_of   = $(shell sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"/\1/p' $(1))
VERSION     := $(call version_of,Cargo.toml)
CORE        := $(call version_of,../kmipkit-ffi/Cargo.toml)
ABI         := $(shell sed -n 's/^pub const KMIP_AGILITY_ABI_VERSION: u32 = \([0-9]*\);/\1/p' src/lib.rs)
D            = $(abspath $(DISTDIR))

# With OpenSSL inside the library, a program that links the static one needs
# only the system's own libraries.
OPENSSL_LIBS := $(if $(filter vendored-openssl,$(FEATURES)),,-lssl -lcrypto)
ifeq ($(shell uname -s),Darwin)
SHARED       := libkmipkit_agility_c.dylib
COMPAT       := libkmipkit_agility_c.$(ABI).dylib
INSTALL_NAME := @rpath/$(COMPAT)
PRIVATE_LIBS := $(OPENSSL_LIBS) -framework Security -framework CoreFoundation
else
SHARED       := libkmipkit_agility_c.so
COMPAT       := $(SHARED).$(ABI)
INSTALL_NAME := $(COMPAT)
PRIVATE_LIBS := $(OPENSSL_LIBS) -lpthread -ldl -lm
endif

# Cargo runs without this make's variables, which would reach the make that
# builds a vendored OpenSSL (as in ../kmipkit-ffi/Makefile).
dist:
	@test -n "$(DISTDIR)" || { echo "make dist needs DISTDIR=<directory>" >&2; exit 1; }
	env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL \
	    KMIPKIT_INSTALL_NAME=$(INSTALL_NAME) $(CARGO) build --release --locked -p kmipkit-agility-ffi \
	    --features "$(FEATURES)" --target-dir $(TARGET) $(if $(RUST_TARGET),--target $(RUST_TARGET))
	$(INSTALL) -d "$(D)/include" "$(D)/lib/pkgconfig"
	$(INSTALL) -m 644 include/kmipkit_agility.h "$(D)/include"
	$(INSTALL) -m 755 $(BUILT)/$(SHARED) "$(D)/lib/$(COMPAT)"
	ln -sf $(COMPAT) "$(D)/lib/$(SHARED)"
	$(INSTALL) -m 644 $(BUILT)/libkmipkit_agility_c.a "$(D)/lib"
	printf '%s\n' \
	    'prefix=$${pcfiledir}/../..' \
	    'libdir=$${prefix}/lib' \
	    'includedir=$${prefix}/include' \
	    '' \
	    'Name: KMIPKit agility' \
	    'Description: Crypto-agility for KMIPKit: policies kept outside the program' \
	    'URL: https://github.com/garaguv/KMIPKit' \
	    'Version: $(VERSION)' \
	    'Requires: kmipkit >= $(CORE)' \
	    'Libs: -L$${libdir} -lkmipkit_agility_c' \
	    'Libs.private: $(PRIVATE_LIBS)' \
	    'Cflags: -I$${includedir}' > "$(D)/lib/pkgconfig/kmipkit_agility.pc"

.PHONY: dist
