# Examples

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol.

| Example | What it shows |
|---|---|
| [`connect.rs`](connect.rs) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers. **Run this first.** |
| [`key_lifecycle.rs`](key_lifecycle.rs) | Create a key, find it by name, activate it, rotate it, revoke and destroy it. |
| [`encrypt.rs`](encrypt.rs) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`sign.rs`](sign.rs) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`wrap_export.rs`](wrap_export.rs) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`certificate.rs`](certificate.rs) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`pool.rs`](pool.rs) | Share a pool of connections between threads; retries. |
| [`async_pool.rs`](async_pool.rs) | The asynchronous client (tokio): tasks that share a pool of connections. Run it with `--features tokio`. |
| [`diagnostics.rs`](diagnostics.rs) | Trace the messages, preview and validate a request before sending it, read the hint of an error. |

## Running them

The server is named with environment variables:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Host name of the server. | `localhost` |
| `KMIP_PORT` | Port. | 5696 |
| `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `KMIP_TRACE` | Set to anything to print every message exchanged, without its secrets. | off |
| `KMIP_VENDOR` | `cosmian`, for `certificate.rs` only. | none |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
cargo run --example connect
```

```bash
cargo run --example key_lifecycle
```

Every example removes what it creates. When one fails it prints the error
and, when the library can tell, a hint of what to check.

[`common/mod.rs`](common/mod.rs) holds what they share (reading those
variables, reporting an error, removing an object); it is not an example.

## Tested against

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Cosmian KMS 5.30.0, TTLV over TLS, KMIP 2.1 | All pass, `async_pool` included; `certificate` needs `KMIP_VENDOR=cosmian` (the server reads the subject only from a structure of its own: discrepancy D13 of `docs/interop/`). |
