# Language bindings

KMIPKit in other languages, built on the C ABI in
[`crates/kmipkit-ffi`](../crates/kmipkit-ffi) ([docs/c-abi.md](../docs/c-abi.md)).

| | Built with | Guide |
|---|---|---|
| [`java/`](java/README.md) | The Foreign Function & Memory API (Java 22 or later): no JNI, no dependency. | [docs/java.md](../docs/java.md) |
| [`python/`](python/README.md) | `ctypes` (Python 3.10 or later): pure Python, no dependency. | [docs/python.md](../docs/python.md) |
| [`go/`](go/README.md) | cgo (Go 1.24 or later): the standard library only. | [docs/go.md](../docs/go.md) |

Each one is the whole library: every operation, setting and feature of the
Rust one, with its documentation, its examples and its verification project
in [`verifications/<language>`](../verifications/README.md). The requests,
the responses and the constants are generated (`cargo xtask java`,
`cargo xtask python`, `cargo xtask go`) from the same source as the C
headers; what is written by hand is a small runtime
([decision 0020](../docs/decisions/0020-the-bindings.md)).

None is published in a package registry yet: each is used from this
repository, with the library built by `cargo build -p kmipkit-ffi`.
