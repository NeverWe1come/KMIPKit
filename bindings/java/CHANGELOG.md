# Changelog: the Java binding

All notable changes to the jar `io.github.kmipkit:kmipkit` (`bindings/java`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the binding adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `pom.xml`; the tag `java-vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

The jar does not carry the native library: it loads a `kmipkit_c` of the
binary interface it was generated for (`Abi.ABI_VERSION`). A fix of the
native library alone is a release of the C library, not of the jar.

## [Unreleased]

The first release, not yet made. Needs a `kmipkit_c` of ABI 1. What it has:

### Added

- Every operation, setting and feature of the C library, on the Foreign
  Function & Memory API of Java 22 (no JNI): typed requests and responses,
  clients, pools, the asynchronous pool, batches, items, listeners.
- Loading the native library from `-Dkmipkit.library.path`,
  `KMIPKIT_LIBRARY`, or where the system looks; a library of another ABI is
  refused with the file and both numbers (`-Dkmipkit.library.checkAbi=false`
  lets it in).
- `Kmip.abiVersion()` and `Kmip.libraryVersion()`.
