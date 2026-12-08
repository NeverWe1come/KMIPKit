# Language bindings

Bindings for other languages will live here, built on the C ABI in
[`crates/kmipkit-ffi`](../crates/kmipkit-ffi) ([docs/c-abi.md](../docs/c-abi.md)):

- `java/`
- `python/`

**Status:** planned. The C ABI they need is complete: every operation,
setting and feature of the Rust library, with one generic entry point per
kind of call (`kmip_send`, `kmip_batch_add`, `kmip_batch_get`,
`kmip_async_send`) so that a binding does not need the C compiler's inline
functions.

A binding is complete or it is not done: everything Rust can do, with its
documentation, its examples and its verification project in
`verifications/<language>`
([decision 0019](../docs/decisions/0019-the-c-abi.md)).
