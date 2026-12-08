# Examples in Java

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. They are the examples of the C library
([`crates/kmipkit-ffi/examples`](../../../crates/kmipkit-ffi/examples)) and of
the Rust library ([`crates/kmipkit/examples`](../../../crates/kmipkit/examples))
written in Java: the same steps, the same output. The guide of the Java
binding is [`docs/java.md`](../../../docs/java.md).

| Example | What it shows |
|---|---|
| [`Connect.java`](Connect.java) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers. **Run this first.** |
| [`KeyLifecycle.java`](KeyLifecycle.java) | Create a key, find it by name, activate it, rotate it, revoke and destroy it. |
| [`Encrypt.java`](Encrypt.java) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`Sign.java`](Sign.java) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`WrapExport.java`](WrapExport.java) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`Certificate.java`](Certificate.java) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`PoolExample.java`](PoolExample.java) | Share a pool of connections between threads; retries. |
| [`AsyncPoolExample.java`](AsyncPoolExample.java) | The asynchronous pool: requests in flight as `CompletableFuture`s, without a thread waiting for each. |
| [`Diagnostics.java`](Diagnostics.java) | Trace the messages, preview and validate a request before sending it, read the hint of an error. |

(The pool examples are not called `Pool.java` and `AsyncPool.java` so that
their names do not hide the classes of the binding.)

## Running them

The C library and the binding, from the root of the repository (Java 22 or
later, Maven 3.9 or later):

```bash
cargo build -p kmipkit-ffi                      # leaves target/debug/libkmipkit_c.so
mvn -f bindings/java/pom.xml package            # leaves bindings/java/target/kmipkit-0.1.0.jar
cd bindings/java
```

Each example is run as a source file (the launcher compiles it, and
`Common.java` next to it, in memory):

```bash
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=../../target/debug/libkmipkit_c.so \
     -cp target/kmipkit-0.1.0.jar examples/Connect.java
```

`-Dkmipkit.library.path` names the library file (`kmipkit_c.dll` on Windows,
`libkmipkit_c.dylib` on macOS); the environment variable `KMIPKIT_LIBRARY`
does the same, and without either the binding asks the system loader
([`docs/java.md`](../../../docs/java.md)). `--enable-native-access` lets the
binding call the library without a warning.

The server is named with environment variables, the same ones as for the
Rust and C examples:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Host name of the server. | `localhost` |
| `KMIP_PORT` | Port. | 5696 |
| `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `KMIP_TRACE` | Set to anything to print every message exchanged, without its secrets. | off |
| `KMIP_VENDOR` | `cosmian`, for `Certificate.java` only (see below). | none |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
java --enable-native-access=ALL-UNNAMED -cp target/kmipkit-0.1.0.jar examples/KeyLifecycle.java
```

Every example removes what it creates. When one fails it prints the kind of
error and what happened, the reason the server gave if it was the server
that refused, and, when the library can tell, a hint of what to check.

[`Common.java`](Common.java) holds what they share (reading those variables,
reporting an error, creating a key, removing an object); it is not an
example. The tests of the binding compile all of them
(`ExamplesTest`), so they always match the binding.

## How they read

- A connection is a `Client`, opened in a try-with-resources block: it is
  closed when the block ends (and, failing that, when it is garbage
  collected, which may be never).
- Every operation is a method of the client named as in the specification
  (`client.encrypt(...)`), taking a request built with fluent setters named
  as its fields (`new EncryptRequest().uniqueIdentifier(key).data(bytes)`);
  its answer is a record (`EncryptResponse`). A request can also be built
  first and sent, previewed or validated later (`client.send(request)`,
  `client.previewRequest(request)`).
- A failure throws a `KmipException`: `kind()` says what kind,
  `resultReason()` what the server said, `hint()` what may fix it.
- The attributes of an object are an `Attributes` list. A structure of KMIP
  that is not a field of a request (*Cryptographic Parameters*, a *Key
  Wrapping Specification*, a *Revocation Reason*) is built as an `Item`, and
  what a response holds as an item (a key, a certificate) is read with it.
- Tags, enumeration values and mask bits are always the constants of
  `io.github.kmipkit.spec`, and a vendor's of `io.github.kmipkit.vendors`.
- The asynchronous pool's methods return a `CompletableFuture` at once;
  `thenCompose` chains a request to the answer of another, `join()` waits.

## Why `Certificate.java` needs `KMIP_VENDOR` on Cosmian KMS

Without a vendor the example sends the standard request: Certify with the
subject in the Certificate Subject attribute of KMIP. Cosmian KMS 5.30.0
ignores that attribute and reads the subject only from a structure of its own
(`CertificateAttributes`, tag 0x540001), so it refuses the request. Run on
2026-12-08 without `KMIP_VENDOR`, it answered:

```text
Operation Failed (Invalid Field): Invalid Request: Certify from Subject: the subject name is not found in the attributes
```

With `KMIP_VENDOR=cosmian` the example also sends that structure, by name, in
the same request. A server that follows the standard needs no vendor. The fake
server of the tests (`crates/kmipkit-test-server`) cannot stand in: it answers
only Create, Get, Destroy and Discover Versions, not Create Key Pair or
Certify.

## Tested against

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Cosmian KMS 5.30.0, TTLV over TLS, KMIP 2.1 | All pass; `Certificate.java` run with `KMIP_VENDOR=cosmian` (the server reads the subject only from a structure of its own: discrepancy D13 of `docs/interop/`). |
