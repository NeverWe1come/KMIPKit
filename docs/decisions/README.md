# Architecture decision records

Each record explains one decision: the context, what was decided, and its
consequences. Records are never rewritten to change a decision; a new record
supersedes the old one and both stay.

| # | Decision | Status |
|---|---|---|
| [0001](0001-rewrite-from-the-specification.md) | Rewrite from the specification | Accepted |
| [0002](0002-scope.md) | Scope: a complete KMIP 2.0/2.1/3.0 client | Accepted |
| [0003](0003-repository-layout.md) | Repository layout | Accepted |
| [0004](0004-generic-enums-with-version-metadata.md) | One type per concept, with version metadata | Accepted |
| [0005](0005-no-hardcoded-protocol-constants.md) | No hand-written protocol constants | Accepted |
| [0006](0006-request-response-per-operation.md) | One Request and Response type per operation | Accepted |
| [0007](0007-synchronous-first-io-free-core.md) | Synchronous first, I/O-free core | Accepted |
| [0008](0008-tls-with-openssl.md) | TLS with OpenSSL | Accepted |
| [0009](0009-commit-directly-to-master.md) | Commit directly to `master` | Accepted |
| [0010](0010-https-and-text-encodings-in-the-transport.md) | HTTPS and the text encodings live in the transport | Accepted |
| [0011](0011-erase-secrets-with-zeroize.md) | Secrets are erased from memory with `zeroize` | Accepted |
| [0012](0012-vendor-extensions.md) | Vendor extensions are tables per vendor, named by type | Accepted |
| [0013](0013-standard-first-flexible-on-request.md) | The standard is the default; flexibility is an option | Accepted |
| [0014](0014-connections-reconnect-retry-pool.md) | The client reconnects; it repeats only what only reads | Accepted |
| [0015](0015-async-is-a-second-client.md) | Async is a second client over the same core | Accepted, implemented |
| [0016](0016-verification-is-its-own-project.md) | Verifying a server is a project of its own, for any server | Accepted |
| [0017](0017-client-decisions-are-settings.md) | What the client decides has a default and a setting | Accepted |
| [0018](0018-errors-have-a-kind-with-a-number.md) | An error has a kind, and the kind has a number | Accepted |
| [0019](0019-the-c-abi.md) | The C ABI: a function per operation, generated from the Rust source | Accepted |
| [0020](0020-the-bindings.md) | The bindings: a generated layer and a small runtime over the C ABI | Accepted |

To add a record, copy the structure of an existing one, take the next number,
and add it to this table.
