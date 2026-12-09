# Changelog: the C library `kmipkit_c`

All notable changes to the C library `kmipkit_c`: the crate `kmipkit-ffi`, its headers and the prebuilt libraries of a release are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the library or its headers adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `crates/kmipkit-ffi/Cargo.toml`; the tag `c-vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

The binary interface has a number of its own, `KMIP_ABI_VERSION`
(`kmip_abi_version()`), which changes only when a program built against an
older header can no longer use the library. Every entry that changes it
says so, and the heading of the release gives the new number.

## [Unreleased]

The first release, not yet made. ABI 1. What it has:

### Added

- The whole Rust library behind a C header: one function per operation,
  a structure in and a structure out; handles for a connection, a pool, a
  list of attributes, a batch and an item of a message.
- `kmipkit.h`, `kmipkit_operations.h` and `kmipkit_constants.h`, generated
  from the Rust source and the tables of the specification; valid C99 and
  C++11.
- An asynchronous pool (`kmip_async_*`, feature `async`, the default).
- Answering the requests a server sends (listener, `kmip_respond`).
- `KMIP_ABI_VERSION` and `kmip_abi_version()`: the number of the binary
  interface, which the bindings check when they load the library.
- `make install` (headers, `libkmipkit_c.so.<abi>`, the static library,
  `kmipkit.pc`) and `make dist` (the same, relocatable).
- The feature `vendored-openssl`, which builds OpenSSL into the library.
