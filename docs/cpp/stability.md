# Stability

Part of the [C++ guide](../cpp.md). See also [versions and releases](../releases.md).

## Version line

`kmipkit-cpp` has its own version line (`cpp-vX.Y.Z`), independent of the Rust
crate and other bindings. The version is declared in `bindings/cpp/CMakeLists.txt`
and exposed at compile time as `kmipkit::kBindingVersion`.

While the version is `0.x`:

- **PATCH (`0.x.Z`)** releases contain bug fixes and internal improvements only.
- **MINOR (`0.Y.0`)** releases may add operations, fields, or adjust C++ APIs.

## C ABI compatibility

`kmipkit::cpp` checks compatibility against `kmipkit_c` via
`kmipkit::kExpectedAbiVersion` (`1`) and `kmipkit::check_abi()`. It runs with
the `kmipkit_c` whose headers it was built with, or a newer one of the same ABI.
An older one may lack functions it calls, or ignore an option it does not know
([the rules](../releases.md#the-abi-of-the-c-library)). This version needs more
than `c-v0.4.0` has: build both from the same commit.

## Supported compilers and platforms

- **C++ standard**: C++20 (`cxx_std_20`).
- **Compilers**: GCC 11+, Clang 15+, Apple Clang 15+, MSVC 19.30+ (Visual Studio 2022).
- **CMake**: 3.21+.
- **Operating systems**: Linux (x86-64, aarch64), macOS (arm64, x86-64), Windows (x86-64).
