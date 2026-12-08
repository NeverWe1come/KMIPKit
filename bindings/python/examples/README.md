# Examples in Python

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. They are the examples of the C library
([`crates/kmipkit-ffi/examples`](../../../crates/kmipkit-ffi/examples)) and of
the Rust library ([`crates/kmipkit/examples`](../../../crates/kmipkit/examples))
written in Python: the same steps, the same output. The guide of the Python
package is [`docs/python.md`](../../../docs/python.md).

| Example | What it shows |
|---|---|
| [`connect.py`](connect.py) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers. **Run this first.** |
| [`key_lifecycle.py`](key_lifecycle.py) | Create a key, find it by name, activate it, rotate it, revoke and destroy it. |
| [`encrypt.py`](encrypt.py) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`sign.py`](sign.py) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`wrap_export.py`](wrap_export.py) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`certificate.py`](certificate.py) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`pool.py`](pool.py) | Share a pool of connections between threads; retries. |
| [`async_pool.py`](async_pool.py) | The asynchronous pool from `asyncio`: requests in flight without blocking the event loop. |
| [`diagnostics.py`](diagnostics.py) | Trace the messages, preview and validate a request before sending it, read the hint of an error. |

## Running them

The package and the C library it calls, from the root of the repository:

```bash
cargo build -p kmipkit-ffi                      # leaves target/debug/libkmipkit_c.so
cd bindings/python
uv venv && uv pip install -e .                  # or: python -m venv .venv; .venv/bin/pip install -e .
export KMIPKIT_LIBRARY=$PWD/../../target/debug/libkmipkit_c.so
```

`KMIPKIT_LIBRARY` names the library file (`kmipkit_c.dll` on Windows,
`libkmipkit_c.dylib` on macOS); without it the package looks for a copy of
its own and then asks the system loader
([`docs/python.md`](../../../docs/python.md#finding-the-library)).

The server is named with environment variables, the same ones as for the
Rust and C examples:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Host name of the server. | `localhost` |
| `KMIP_PORT` | Port. | 5696 |
| `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `KMIP_TRACE` | Set to anything to print every message exchanged, without its secrets. | off |
| `KMIP_VENDOR` | `cosmian`, for `certificate.py` only. | none |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
.venv/bin/python examples/connect.py
.venv/bin/python examples/key_lifecycle.py
```

Every example removes what it creates. When one fails it prints the kind of
error and what happened, the reason the server gave if it was the server
that refused, and, when the library can tell, a hint of what to check.

[`_common.py`](_common.py) holds what they share (reading those variables,
reporting an error, creating a key, removing an object); it is not an
example.

## How they read

- A connection is a `Client`, used in a `with` block: it is closed when the
  block ends (and, failing that, when it is garbage collected).
- Every operation is a method with keyword arguments named as the fields of
  the specification (`client.encrypt(unique_identifier=..., data=...)`); its
  answer is a frozen dataclass (`EncryptResponse`). The request classes
  (`operations.EncryptRequest`) are there to build a request first and send,
  preview or validate it later.
- A failure raises a `KmipError`: its subclass and `kind` say what kind,
  `result_reason` what the server said, `hint` what may fix it.
- The attributes of an object are an `Attributes` list. A structure of KMIP
  that is not a field of a request (*Cryptographic Parameters*, a *Key
  Wrapping Specification*, a *Revocation Reason*) is built as an `Item`, and
  what a response holds as an item (a key, a certificate) is read with it.
- Tags, enumeration values and mask bits are always the enumerations of
  `kmipkit.constants`, and a vendor's of `kmipkit.vendors`.

## Tested against

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Cosmian KMS 5.30.0, TTLV over TLS, KMIP 2.1 | All pass; `certificate.py` needs `KMIP_VENDOR=cosmian` (the server reads the subject only from a structure of its own: discrepancy D13 of `docs/interop/`). |
