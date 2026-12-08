# Examples in Go

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. They are the examples of the Rust library
([`crates/kmipkit/examples`](../../../crates/kmipkit/examples)) written with
the Go package: the same steps, the same output. The guide of the package is
[`docs/go.md`](../../../docs/go.md).

| Example | What it shows |
|---|---|
| [`connect`](connect/main.go) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers. **Run this first.** |
| [`key_lifecycle`](key_lifecycle/main.go) | Create a key, find it by name, activate it, rotate it, revoke and destroy it. |
| [`encrypt`](encrypt/main.go) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`sign`](sign/main.go) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`wrap_export`](wrap_export/main.go) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`certificate`](certificate/main.go) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`pool`](pool/main.go) | Share a pool of connections between goroutines; retries. |
| [`async_pool`](async_pool/main.go) | The asynchronous pool: many requests in flight, collected from a channel. |
| [`diagnostics`](diagnostics/main.go) | Trace the messages, preview and validate a request before sending it, read the hint of an error. |

## Building them

The library first, then the examples, from `bindings/go`
([`docs/go.md`](../../../docs/go.md#building-and-linking)):

```bash
cd bindings/go
make examples                     # the library (cargo), the .pc, and ./bin/<example>
```

or one at a time, once `PKG_CONFIG_PATH` names the `.pc`:

```bash
export PKG_CONFIG_PATH=$PWD/.pkgconfig
go run ./examples/connect
```

`async_pool` needs a library built with the asynchronous pool (the
default); with the tag `kmipkit_no_async` it is left out.

## Running them

The server is named with environment variables, the same ones as for the
Rust and C examples:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Host name of the server. | `localhost` |
| `KMIP_PORT` | Port. | 5696 |
| `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `KMIP_TRACE` | Set to anything to print every message exchanged, without its secrets. | off |
| `KMIP_VENDOR` | `cosmian`, for `certificate` only. | none |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
./bin/connect
./bin/key_lifecycle
```

Every example removes what it creates. When one fails it prints the kind of
error and what happened, the reason the server gave if it was the server
that refused, and, when the library can tell, a hint of what to check.

[`internal/common`](internal/common/common.go) holds what they share
(reading those variables, reporting an error, creating a key, removing an
object); it is not an example.

## Tested against

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Cosmian KMS 5.30.0, TTLV over TLS, KMIP 2.1 | All pass; `certificate` needs `KMIP_VENDOR=cosmian` (the server reads the subject only from a structure of its own: discrepancy D13 of `docs/interop/`). |
