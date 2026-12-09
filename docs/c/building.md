# Building, installing and linking

Part of the [C guide](../c-abi.md). Nothing is published: there is no
package and no prebuilt binary. The library is built from a clone of the
repository, with cargo, and a C program links to what that leaves.

## What you need

| | Needed | For |
|---|---|---|
| Rust | 1.94 or later, with cargo | Building the library. Not needed afterwards: a program that uses the library needs no Rust. |
| OpenSSL | 3.0 or later, with its headers | TLS. The library links to the system's OpenSSL. |
| A C compiler | `cc`, `gcc`, `clang` or MSVC | Your program, and the build of the `openssl-sys` crate. |
| pkg-config | On Linux and macOS | The build finds OpenSSL with it; your program can find KMIPKit with it. |
| make, or CMake 3.21 or later | Optional | `make install`, and building the examples. |

On Debian and Ubuntu:

```bash
sudo apt install build-essential pkg-config libssl-dev
```

plus Rust from <https://rustup.rs>. What each system needs, and which
systems the continuous integration builds on, is in
[platforms.md](../platforms.md).

The header is plain C99. The repository's own C is compiled as C11 with
`-Wall -Wextra -Wpedantic -Werror`, and a test includes the header from
C++11 and C++17 with the same warnings ([C++](#from-c)).

## The files

```bash
git clone https://github.com/NeverWe1come/KMIPKit-Final
cd KMIPKit-Final
cargo build --release -p kmipkit-ffi
```

| | Linux | macOS | Windows |
|---|---|---|---|
| Shared library | `target/release/libkmipkit_c.so` | `target/release/libkmipkit_c.dylib` | `target\release\kmipkit_c.dll`, with its import library `kmipkit_c.dll.lib` |
| Static library | `target/release/libkmipkit_c.a` | `target/release/libkmipkit_c.a` | `target\release\kmipkit_c.lib` |
| Headers | `crates/kmipkit-ffi/include/kmipkit.h`, which includes `kmipkit_operations.h` and `kmipkit_constants.h` from the same directory | | |

A program includes only `kmipkit.h`. Without `--release` the same files
are in `target/debug`, larger and slower; the examples and the tests use
those.

Cloning needs Git 2.29 or later: the repository uses Git's SHA-256 object
format.

## Installed, with pkg-config

The `Makefile` of [`crates/kmipkit-ffi`](../../crates/kmipkit-ffi/Makefile)
builds the library for release and installs it where C programs look. On
Linux and macOS:

```bash
make -C crates/kmipkit-ffi install PREFIX=$HOME/.local
```

It installs:

| File | What |
|---|---|
| `include/kmipkit.h`, `kmipkit_operations.h`, `kmipkit_constants.h` | The headers. |
| `lib/libkmipkit_c.so.0.1.0` | The shared library, with the version in its name. On macOS, `libkmipkit_c.0.1.0.dylib`. |
| `lib/libkmipkit_c.so.0`, `lib/libkmipkit_c.so` | Links to it. Programs look for the first when they run (it is the library's soname; on macOS, its install name is `lib/libkmipkit_c.0.dylib`); the linker looks for the second. |
| `lib/libkmipkit_c.a` | The static library. |
| `lib/pkgconfig/kmipkit.pc` | What pkg-config reads. |

| Variable of `make` | Default | Meaning |
|---|---|---|
| `PREFIX` | `/usr/local` | Where to install. |
| `LIBDIR`, `INCLUDEDIR` | `$(PREFIX)/lib`, `$(PREFIX)/include` | The two directories, when they are not those. |
| `DESTDIR` | empty | Put before the others, for who builds a package. |
| `FEATURES` | `async` | `FEATURES=""` builds [without the asynchronous pool](#without-the-asynchronous-pool). |
| `CARGO`, `INSTALL` | `cargo`, `install` | The two programs. |
| `TARGET` | `target` of the repository | Where cargo builds. |

`make -C crates/kmipkit-ffi uninstall` with the same variables removes
what was installed.

`make install` runs the build first. To install into a directory that
needs `sudo`, build as yourself and install without building again:

```bash
make -C crates/kmipkit-ffi
sudo make -C crates/kmipkit-ffi install CARGO=true
```

(`CARGO=true` makes the build step do nothing, so cargo does not run as
root.)

A program is then built with what pkg-config says:

```bash
export PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig     # if the prefix is not a system one
cc -std=c11 program.c $(pkg-config --cflags --libs kmipkit) -o program
```

`pkg-config --cflags --libs kmipkit` gives `-I<prefix>/include
-L<prefix>/lib -lkmipkit_c`.

### Finding the shared library when the program runs

Linking is not enough: when it starts, the program looks for
`libkmipkit_c.so.0`. If the prefix is not where the system's loader looks,
the program stops with

```text
./program: error while loading shared libraries: libkmipkit_c.so.0: cannot open shared object file: No such file or directory
```

Any of these fixes it:

| | |
|---|---|
| The prefix is a system one (`/usr/local`) | `sudo ldconfig` once after installing (Linux). |
| Write the directory into the program | Add `-Wl,-rpath,$HOME/.local/lib` to the command that links it. |
| Say it when running | `LD_LIBRARY_PATH=$HOME/.local/lib ./program` (on macOS, `DYLD_LIBRARY_PATH`). |

## Static

The static library puts KMIPKit inside your program. OpenSSL and the
system's libraries are still linked the usual way. `pkg-config --static`
lists them, but it does not choose the static library for you: with both
`libkmipkit_c.so` and `libkmipkit_c.a` in the directory, `-lkmipkit_c`
takes the shared one. Name the archive:

```bash
cc -std=c11 program.c $(pkg-config --cflags kmipkit) \
    $HOME/.local/lib/libkmipkit_c.a -lssl -lcrypto -lpthread -ldl -lm -o program
```

Those are the libraries of Linux (`Libs.private` in `kmipkit.pc`). On
macOS the file says `-lssl -lcrypto -framework Security -framework
CoreFoundation`.

| | Shared | Static |
|---|---|---|
| The program needs the library at run time | Yes | No |
| A fix in KMIPKit reaches the program by | Installing the new library | Linking the program again |
| Size (Linux x86-64, release, not stripped) | A library of about 10 MB | About 17 MB added to the program |
| Built by the continuous integration | Yes | No: the command above was run by hand on Linux |

Either way OpenSSL is the system's shared library.

## From the repository, without installing

```bash
cargo build --release -p kmipkit-ffi
cc -std=c11 program.c -I crates/kmipkit-ffi/include \
    -L target/release -lkmipkit_c -Wl,-rpath,$PWD/target/release -o program
```

This is how the examples and the tests are built. Use `cargo build` for
this, not the `Makefile`: the library `make` builds is named to be
installed (`libkmipkit_c.so.0`), and a program linked to it in `target/`
does not find it there.

## macOS

The same commands as Linux. OpenSSL is Homebrew's (`brew install
openssl@3 pkg-config`); the build finds it by itself. The continuous
integration builds the library, the examples with `make` and with CMake,
and a program against the installed library with pkg-config, on macOS on
arm64.

## Windows

The build is told where OpenSSL is with two environment variables. These
are the ones the continuous integration sets, for the OpenSSL its runner
has:

```text
set OPENSSL_LIB_DIR=C:\Program Files\OpenSSL\lib\VC\x64\MD
set OPENSSL_INCLUDE_DIR=C:\Program Files\OpenSSL\include
cargo build --release -p kmipkit-ffi
```

A program links `kmipkit_c.dll.lib` and needs `kmipkit_c.dll` next to it,
or on `PATH`, when it runs. The `Makefile` and pkg-config are for Linux
and macOS; on Windows the
[`CMakeLists.txt` of the examples](../../crates/kmipkit-ffi/examples/CMakeLists.txt)
is the model to copy. From the root of the repository:

```text
cargo build -p kmipkit-ffi
cmake -S crates/kmipkit-ffi/examples -B build/examples
cmake --build build/examples
```

What that file does for each program is four lines:

```cmake
add_executable(program program.c)
target_include_directories(program PRIVATE "${KMIPKIT_INCLUDE_DIR}")
target_link_libraries(program PRIVATE "${KMIPKIT_LIB_DIR}/kmipkit_c.dll.lib")
add_custom_command(TARGET program POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${KMIPKIT_LIB_DIR}/kmipkit_c.dll" "$<TARGET_FILE_DIR:program>")
```

On Windows the continuous integration builds the library and the examples
(MSVC, through CMake). It does not run them, and the C tests of the
repository run only on Linux and macOS
([what is tested where](../platforms.md#where-it-is-tested)).

There is no CMake package (`find_package(kmipkit)`) and no `vcpkg` or
Conan recipe.

## Without the asynchronous pool

The `kmip_async_*` functions bring the tokio runtime into the library. A
build without them:

```bash
cargo build --release -p kmipkit-ffi --no-default-features    # or: make FEATURES=""
```

A program that uses such a library defines `KMIP_NO_ASYNC` before
including the header, which then declares none of those functions:

```bash
cc -std=c11 -DKMIP_NO_ASYNC program.c $(pkg-config --cflags --libs kmipkit)
```

Without the definition the program still compiles, and fails to link if
it calls one of them. Everything else is the same: the pool for threads
(`kmip_pool`) does not need it.

## From C++

The header is included as it is; it declares its functions `extern "C"`
itself.

```cpp
#include "kmipkit.h"

kmip_options options = KMIP_OPTIONS_INIT;
kmip_get_request request = KMIP_GET_REQUEST_INIT;
kmip_get_response response = {};
```

The `_INIT` macros are written for both languages (in C++ they need
C++11). There is no C++ wrapper: no classes, no RAII. A program that wants
`std::unique_ptr` gives it the `_free` function of each object as its
deleter.

## Checking what you built

```c
printf("KMIPKit %s\n", kmip_library_version());
```

prints `KMIPKit 0.1.0`. The version is the one of the workspace
(`Cargo.toml`); until there are releases, the commit of the clone is what
identifies a build ([stability](stability.md)).

If something on this page does not work, see
[troubleshooting](troubleshooting.md#building-and-linking).
