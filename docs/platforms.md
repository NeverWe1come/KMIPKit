# Platforms and requirements

What KMIPKit needs to be built and used, and where it is tested. "Tested"
here means that a job of the continuous integration builds and runs it on
every change ([testing.md](testing.md#continuous-integration)); the
workflow files in [`.github/workflows/`](../.github/workflows) are the
evidence.

## What every language needs

Nothing is published in a package registry yet, so the library is built
from this repository, whatever the language:

| | Needed | Why |
|---|---|---|
| Rust toolchain | 1.94 or later (the stable channel) | The library is Rust. The oldest version is checked on every change (`msrv` in `ci.yml`). |
| OpenSSL | 3.0 or later, with its headers and, on Linux and macOS, `pkg-config` | TLS. The library links to the system's OpenSSL; it does not carry one. |
| A C compiler | `cc`, `clang` or MSVC | The build of the `openssl-sys` crate needs one. |

On Debian and Ubuntu those are the packages `build-essential`, `pkg-config`
and `libssl-dev`, plus Rust from <https://rustup.rs>. On macOS, OpenSSL is
Homebrew's. On Windows the build is told where OpenSSL is with
`OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR`, as the workflows do.

## What each language adds

| Language | Version | Also needed | Guide |
|---|---|---|---|
| Rust | 1.94 or later | Nothing. The asynchronous client is the feature `tokio`. | [rust.md](rust.md) |
| C, C++ | C11; the header is also checked as C++11 and C++17 | `make` or CMake for the examples | [c-abi.md](c-abi.md) |
| Java | 22 or later | Maven to build. No JNI: the Foreign Function & Memory API. | [java.md](java.md) |
| Python | 3.10 or later | Nothing: `ctypes`. | [python.md](python.md) |
| Go | 1.24 or later | cgo, so a C compiler; on Windows, a MinGW-w64 GCC. | [go.md](go.md) |

C, Java, Python and Go load the native library `kmipkit_c`
(`libkmipkit_c.so`, `libkmipkit_c.dylib`, `kmipkit_c.dll`), built with
`cargo build -p kmipkit-ffi`. No binding has a dependency outside its
language's standard library
([supply chain](evaluating/supply-chain.md#what-each-binding-adds)).

## Where it is tested

The systems are GitHub's hosted runners `ubuntu-latest`, `macos-latest` and
`windows-latest`: at the time of writing, Linux on x86-64, macOS on arm64
and Windows on x86-64.

| What | Linux | macOS | Windows | Workflow |
|---|:---:|:---:|:---:|---|
| The Rust library: tests, with and without every feature | yes | yes | yes | `ci.yml` |
| Build with the oldest Rust supported (1.94) | yes | | | `ci.yml` |
| The C library and its examples built as a C program would | make, CMake | make, CMake | CMake | `ci.yml` |
| The C test program, with the address and undefined-behaviour sanitizers | yes | yes | | `ci.yml` (part of the Rust tests; Unix only) |
| The C library installed with `make install` and found with pkg-config | yes | yes | | `ci.yml` |
| Java 22 and Java 25 | yes | yes | yes | `java.yml` |
| Python 3.10 and Python 3.15 | yes | yes | yes | `python.yml` |
| Go 1.24 and the current stable Go | yes, also with the race detector | yes | yes, with MinGW-w64 | `go.yml` |
| The fuzzers | yes | | | `fuzz.yml` |

Each runner brings its own OpenSSL, so three versions are covered without
choosing them: 3.0 on Linux, a 3.x on Windows and, on macOS, the newest
Homebrew has. The workflows run every week too, so that a new Rust, OpenSSL,
JDK, Python or Go that breaks something is seen without a commit.

## What is not tested

Said so that nobody has to find out:

- **Other processors and systems.** No job runs on Linux arm64, on 32-bit
  systems, on musl (Alpine), on the BSDs, on Android or on iOS. Nothing in
  the code is known to prevent them; nothing proves them either.
- **Other TLS libraries.** LibreSSL, BoringSSL and AWS-LC are not tested.
  Neither is OpenSSL 1.1.1 or older, nor OpenSSL's FIPS provider.
- **A statically linked OpenSSL.** The library links to the system's. The
  `openssl` crate can build its own (`vendored`); KMIPKit does not turn
  that on or test it.
- **Real KMIP servers in CI.** The jobs run against the server of the
  tests. One real server has been tested, by hand:
  [Cosmian KMS 5.30.0](interop/README.md).
- **Prebuilt packages.** There are none: no crate on crates.io, no jar on
  Maven Central, no wheel on PyPI, no tagged Go module
  ([governance](evaluating/governance.md#releases-and-versions)).
