# Installing and running

The package `kmipkit` is pure Python; what it calls is a native library,
`kmipkit_c`, which is the Rust library of this project behind its C ABI.
Both come from a clone of the repository: nothing is on PyPI, and no wheel
or prebuilt library is published anywhere.

| To | Read |
|---|---|
| Know what is needed | [What you need](#what-you-need) |
| Build the native library | [Building the library](#building-the-library) |
| Put the package in a project | [Installing the package](#installing-the-package) |
| Know where the library is looked for, and point at it | [How the library is found](#how-the-library-is-found) |
| Ship the library inside the package | [Wheels](#wheels) |
| Know what is tested | [Where it is tested](#where-it-is-tested) |

## What you need

| | Needed | For |
|---|---|---|
| Python | 3.10 or later | The package. It has no dependency outside the standard library. |
| Rust | 1.94 or later | Building the native library, once. Not at run time. |
| OpenSSL | 3.0 or later, with its headers (and `pkg-config` on Linux and macOS) | Building the library, which links to the system's OpenSSL; at run time, its shared libraries (`libssl`, `libcrypto`). |
| A C compiler | `cc`, `clang` or MSVC | The build of the `openssl-sys` crate. |

On Debian and Ubuntu that is
`sudo apt install build-essential pkg-config libssl-dev python3-venv` and
Rust from <https://rustup.rs>. On macOS, OpenSSL is Homebrew's. What each
system needs in detail is in [platforms.md](../platforms.md); if the build
does not find OpenSSL, see
[the Rust troubleshooting](../rust/troubleshooting.md#the-build-does-not-find-openssl).

## Building the library

In the clone:

```bash
cargo build -p kmipkit-ffi --release
```

| System | File | Where |
|---|---|---|
| Linux | `libkmipkit_c.so` | `target/release/` |
| macOS | `libkmipkit_c.dylib` | `target/release/` |
| Windows | `kmipkit_c.dll` | `target\release\` |

Without `--release` it goes to `target/debug/`: what the tests use, larger
and slower. On Windows the build is told where OpenSSL is, as the
continuous integration does with the runner's OpenSSL:

```bash
export OPENSSL_LIB_DIR='C:\Program Files\OpenSSL\lib\VC\x64\MD'
export OPENSSL_INCLUDE_DIR='C:\Program Files\OpenSSL\include'
cargo build -p kmipkit-ffi --release
```

and, because Python does not look for the DLLs a library needs in `PATH`,
`libcrypto-3-x64.dll` and `libssl-3-x64.dll` are copied next to
`kmipkit_c.dll` (the package adds that directory to the DLL search when it
loads the library).

`cargo build -p kmipkit-ffi --release --no-default-features` builds a
library without its asynchronous pool. The package loads it as well; only
`AsyncPool` then raises `RuntimeError`
(`the KMIPKit library was built without its asynchronous pool`).

## Installing the package

Into the virtual environment of a project, from the clone:

```bash
python -m pip install ./bindings/python          # or: uv pip install ./bindings/python
```

What else works, as tested on 2026-12-09:

| How | Works | Notes |
|---|---|---|
| `pip install path/to/KMIPKit-Final/bindings/python` | yes | A copy of the package; install again after pulling. |
| `pip install -e path/to/KMIPKit-Final/bindings/python` | yes | Editable: the clone is what is imported. What the tests and the examples use. |
| A line `./KMIPKit-Final/bindings/python` in `requirements.txt` | yes | pip takes a directory as a requirement. |
| `pip install "kmipkit @ git+https://github.com/NeverWe1come/KMIPKit-Final#subdirectory=bindings/python"` | with Git 2.29 or later | Tried with pip 26.3 and Git 2.53. pip clones with the system's `git`, which must know Git's SHA-256 object format, the repository's. The native library is still built with cargo. |
| The same with `uv pip install` or as a `uv add` source | no | uv 0.13.13 stops with `fatal: mismatched algorithms: client sha1; server sha256`. |
| `pip install kmipkit` | no | Nothing is on PyPI. A package of that name there is not this one. |

A version is a commit: note which one your clone is at (`git rev-parse
HEAD`) and move it on purpose ([stability](stability.md)). The package
and the library must come from the same commit: the package checks, when it
loads the library, that every function it declares is there, and refuses a
library that lacks one (`... has no function kmip_...: it is not the
KMIPKit library this package was generated for`), or whose version
(`library_version()`) is not the package's (`... it is version 0.2.0 of the
KMIPKit library, and this package is version 0.1.0 ...`;
`load_library(check_version=False)` loads it anyway). Before a first
release every commit is `0.1.0`, so it cannot tell a library whose
functions are all there but changed: build both from one clone.

## How the library is found

The library is loaded the first time something needs it (the first
`Client`, `Item`, `Attributes`...), once per process. It is looked for in
this order, and the first that loads is used:

1. The path given to `kmipkit.load_library(path)`, called before anything
   else of the package.
2. The path in the environment variable `KMIPKIT_LIBRARY`.
3. A copy inside the package, `kmipkit/_lib/` (what a [wheel](#wheels) for
   one platform would carry).
4. The system's loader: `ctypes.util.find_library("kmipkit_c")`, then the
   bare file name (`libkmipkit_c.so` and `libkmipkit_c.so.0`,
   `libkmipkit_c.dylib`, `kmipkit_c.dll`), which the loader looks for where
   it always does (`LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, the directories
   of the system).

When none loads, the error says what was tried and why each failed
([what that looks like](troubleshooting.md#the-library-is-not-found)).

`load_library()` with no argument loads it now from where it is looked for,
so that a program finds out at start rather than at its first request; with
a path, it uses that file and nothing else. Once loaded, the library stays
for the life of the process: `load_library(path)` again raises
`RuntimeError` (`the KMIPKit library is already loaded`), and
`load_library()` again does nothing.

<!-- python-example: bindings/python/tests/guide.py#library-version -->
```python
import kmipkit

kmipkit.load_library()  # finds and loads the C library now, or raises OSError
print("package", kmipkit.__version__, "library", kmipkit.library_version())
```

<!-- python-output: guide#library-version -->
```text
package 0.1.0 library 0.1.0
```

`kmipkit.__version__` is the version of the package, `library_version()`
that of the library.

On Windows, the directory of the library is added to the DLL search path
(`os.add_dll_directory`) before it is loaded, so that DLLs next to it
(OpenSSL's) are found. On Linux and macOS the library finds OpenSSL as any
program does.

## Wheels

None is built or published. The package is laid out for one: a wheel that
carries the library has it in `src/kmipkit/_lib/` (listed in `.gitignore`)
when it is built, `hatchling` includes that directory, and step 3 above
finds it. Tried on 2026-12-09 with `uv build --wheel`, that works, with one
thing left to whoever builds it: the wheel comes out tagged
`py3-none-any`, which says it fits every system, while the library inside
fits one. It has to be given its platform's tag (for example with
`wheel tags --platform-tag`) before it is shared. No such step exists in
the repository ([what does not exist](../evaluating/README.md#what-does-not-exist)).

## Where it is tested

The workflow [`python.yml`](../../.github/workflows/python.yml) runs on
every change and every week:

| Job | Systems | Python | What |
|---|---|---|---|
| `checks` | Linux | 3.10 | `cargo xtask python --check` (the generated modules are up to date); `ruff check`, `ruff format --check` and `mypy --strict` over the package, its tests and examples, and over the battery. |
| `test` | Linux, macOS, Windows | 3.10 and 3.15 | The library built with cargo (on Windows, against the runner's OpenSSL, with its DLLs copied next to it); the package installed editable with `uv`; `pytest`: every test of the package, against the test servers. |
| `verifier` | Linux | 3.10 | The battery of [`verifications/python`](../../verifications/python/README.md) installed, its command line read, and its failure without a server checked. |

The runners are GitHub's `ubuntu-latest` (x86-64), `macos-latest` (arm64)
and `windows-latest` (x86-64). What is not tested (other processors, musl,
other TLS libraries, PyPy) is listed in
[platforms.md](../platforms.md#what-is-not-tested); PyPy is not run either.
The tests are described in [How the package is made and tested](internals.md).
