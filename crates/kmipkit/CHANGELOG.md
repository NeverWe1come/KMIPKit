# Changelog: the Rust crate `kmipkit`

All notable changes to the crate `kmipkit` (`crates/kmipkit`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the crate adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `Cargo.toml`; the tag `rust-vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

## [Unreleased]

The first release, not yet made. What it has:

### Added

- A client of KMIP 2.0, 2.1 and 3.0 (3.0 as in the OASIS draft): it agrees
  with the server on the newest version both speak, or speaks the one it is
  given.
- Every operation of the specification: the 64 a client sends, each with a
  request and a response type and a fluent call (`client.create_aes_key(256)
  .name("k").send()`), batches, and answering the 5 a server can send.
- TTLV, JSON and XML; over TLS (OpenSSL: TLS 1.2 and 1.3, mutual TLS, PEM
  and PKCS#12) or HTTPS.
- A blocking client, and an asynchronous one on tokio (feature `tokio`).
- Reconnection, retries of requests that only read, pools of connections.
- Errors with a numbered kind and a hint; validating and previewing a
  request before it is sent; traces without secrets.
- Secrets erased from memory when dropped (`zeroize`).
- Vendor extensions as tables per vendor (Cosmian KMS).
- Every decision of the client is a setting with a default
  (`docs/configuration.md`).
