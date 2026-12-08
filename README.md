# KMIPKit

A client library for the OASIS **Key Management Interoperability Protocol (KMIP)**,
versions **2.0**, **2.1** and **3.0** (draft).

> **Status: early development.** Every operation of the specification works,
> client-to-server and server-to-client, over TLS and HTTPS, in TTLV, JSON and
> XML, tested against the OASIS test cases; testing against real servers is
> still to come. Nothing here is ready for production use.

## Goals

- **Complete client.** Every client-to-server (C2S) and server-to-client (S2C)
  operation of KMIP 2.0, 2.1 and 3.0.
- **Easy to use.** A typed, fluent, high-level API: you should be able to create
  a key or encrypt data without knowing what a KMIP tag, TTLV or a batch item is.
- **Easy to audit.** Small, readable modules that map one-to-one to sections of
  the specification. Protocol constants are generated from the specification,
  never typed by hand.
- **All encodings and transports.** TTLV, JSON and XML, over TLS (port 5696) and
  HTTPS, with TLS provided by OpenSSL.
- **Synchronous and asynchronous.** The same calls with or without `.await`:
  `kmipkit::aio`, on tokio, is an optional feature.
- **Multi-language.** Rust first, and all of it from C: a C ABI with every
  operation, the same examples and the same verification of a server
  ([docs/c-abi.md](docs/c-abi.md)). On it, bindings for
  [Java](docs/java.md), [Python](docs/python.md) and [Go](docs/go.md): each
  one generated from the same source, with every operation, the same
  examples and the same verification of a server.

## What it looks like

This works today; every client-to-server operation of the specification has
a call of the same shape. Add `.https()` or `.encoding(Encoding::Json)` to
the builder for the other transports; `kmipkit::s2c` answers the requests a
server sends (*Put*, *Notify*...):

```rust
use kmipkit::Client;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::transport::tls::TlsConfig;

let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client-cert.pem", "client-key.pem");
let mut kms = Client::builder("kms.example.com").tls(tls).connect()?;

let key = kms
    .create_aes_key(256)
    .name("payments")
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?;
let bytes = kms.get(&key.unique_identifier).send()?;
kms.destroy(&key.unique_identifier).send()?;
```

## Examples

Complete programs, one per task, in
[`crates/kmipkit/examples/`](crates/kmipkit/examples/README.md): connecting
with mutual TLS, the life of a key (create, activate, rotate, destroy),
encrypting and signing with keys that never leave the server, exporting a
wrapped key, issuing a certificate, a pool of connections for several
threads, and finding out why something fails. The same programs in C are in
[`crates/kmipkit-ffi/examples/`](crates/kmipkit-ffi/examples/README.md).

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
cargo run --example connect
```

## Built for production

- **Connections take care of themselves.** A lost connection is opened
  again; requests that only read are sent again, and nothing that could be
  performed twice ever is. `Client::builder(...).pool(8)` shares
  connections between threads, and `.pool_async(8)` between tokio tasks.
  See [`docs/connections.md`](docs/connections.md).
- **Failures explain themselves.** `error.hint()` says what to check;
  `.trace(|event| ...)` shows every message without its secrets;
  `call.preview()` and `call.validate()` work before anything is sent. See
  [`docs/diagnostics.md`](docs/diagnostics.md).
- **Standard by default.** What a particular server needs beyond KMIP is an
  option, off unless asked for.
- **Reasonable defaults, all of them yours to change.** Timeouts, retries,
  what is sent again, the pool, the versions of KMIP and TLS accepted: see
  [`docs/configuration.md`](docs/configuration.md).

## Repository layout

| Path | Contents |
|---|---|
| `crates/kmipkit` | The Rust library. |
| `crates/xtask` | Repository tooling: spec extraction, code generation, checks. |
| `crates/kmipkit-ffi` | The C ABI: the library `kmipkit_c`, its headers (generated from the Rust source) and the C examples. |
| `bindings/` | The bindings for Java, Python and Go, on the C ABI. |
| `verifications/` | Verifies what a KMIP server does and writes it as a report: one project per language, the same checks. |
| `spec/` | Tables extracted from the OASIS specification; the single source for generated code. |
| `vendors/` | Tables of what each vendor's product adds to KMIP, one directory per vendor. |
| `docs/` | Developer documentation and architecture decision records. |

## Building

Requires Rust 1.94 or newer.

```bash
cargo build --workspace
cargo test --workspace
cargo xtask check
cargo xtask codegen --check
cargo xtask ffi --check
```

## Documentation

Start with [`docs/README.md`](docs/README.md). Contributors should read
[`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/architecture.md`](docs/architecture.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
