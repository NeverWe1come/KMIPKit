# Changelog: the Python package `kmipkit`

All notable changes to the Python package `kmipkit` (`bindings/python`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `pyproject.toml` and `__version__`; the tag `python-vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

A wheel for one platform carries the native library inside it: a fix of
the native library that should reach those wheels is also a PATCH release
of the package (docs/releases.md).

## [Unreleased]

The first release, not yet made. Needs a `kmipkit_c` of ABI 1. What it has:

### Added

- Every operation, setting and feature of the C library through `ctypes`,
  with no dependency: typed requests and responses as data classes,
  clients, pools, the asynchronous pool (asyncio), batches, items,
  listeners.
- Loading the native library from `load_library(path)`, `KMIPKIT_LIBRARY`,
  a copy inside the package, or where the system looks; a library of
  another ABI is refused with the file and both numbers
  (`load_library(check_abi=False)` lets it in).
- `abi_version()`, `library_version()` and `__version__`.
