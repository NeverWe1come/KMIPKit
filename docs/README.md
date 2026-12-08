# KMIPKit developer documentation

This folder is written for people who work **on** KMIPKit. User-facing
documentation lives in the crate's rustdoc and in the runnable examples of
[`crates/kmipkit/examples/`](../crates/kmipkit/examples/README.md), one per
task (in C, [`crates/kmipkit-ffi/examples/`](../crates/kmipkit-ffi/examples/README.md)).

| Document | Read it when |
|---|---|
| [architecture.md](architecture.md) | You want to know where something lives and how a request flows. |
| [versioning.md](versioning.md) | You touch anything that differs between KMIP 2.0, 2.1 and 3.0 (almost everything). |
| [codegen.md](codegen.md) | You need a tag, enumeration or mask, or the spec tables change. |
| [adding-an-operation.md](adding-an-operation.md) | You implement a KMIP operation. |
| [vendors.md](vendors.md) | You use or add what a vendor's product adds to KMIP (tags and enumeration values of its own). |
| [configuration.md](configuration.md) | You want to know what you can set on a client and what it does if you do not: timeouts, retries, pool, versions, limits. |
| [connections.md](connections.md) | You want to know what happens when a connection drops, what is retried, or how to use the client from several threads or from async code. |
| [diagnostics.md](diagnostics.md) | Something does not work against a server: hints, `validate`, `preview`, traces. |
| [secrets.md](secrets.md) | You add a field that can hold a key, a password or plaintext, or want to know what is erased from memory. |
| [c-abi.md](c-abi.md) | You use the library from C or another language, or change what it exports. |
| [java.md](java.md), [python.md](python.md), [go.md](go.md) | You use the library from Java, Python or Go, or change one of those bindings. |
| [testing.md](testing.md) | You write or run tests. |
| [interop.md](interop.md) | You test against a real KMIP server. |
| [decisions/](decisions/) | You wonder *why* something is done a certain way. |

## Reference material

The OASIS documents this project implements:

| Version | Specification | Profiles | Test cases |
|---|---|---|---|
| 2.0 | KMIP Specification v2.0 (OASIS Standard) | KMIP Profiles v2.0 | KMIP Test Cases v2.0 |
| 2.1 | KMIP Specification v2.1 (OASIS Standard) | KMIP Profiles v2.1 | KMIP Test Cases v2.1 |
| 3.0 | KMIP Specification v3.0 (draft) | KMIP Profiles v3.0 (csd02) | KMIP Test Cases v3.0 (cnd01) |

They are published at <https://docs.oasis-open.org/kmip/>.

## Glossary

| Term | Meaning |
|---|---|
| **C2S** | Client-to-server operation: the client sends the request. |
| **S2C** | Server-to-client operation: the server sends the request and the client answers (Discover Versions, Notify, Put, Query, Set Endpoint Role). |
| **TTLV** | Tag-Type-Length-Value, KMIP's binary encoding. |
| **Tag** | A 3-byte number identifying a field, such as *Unique Identifier*. |
| **Batch item** | One operation inside a request or response message. |
| **Managed object** | A key, certificate, secret or other object stored by the server. |
