# 0008. TLS with OpenSSL

**Status:** Accepted · 2026-12-07

## Context

The KMIP profiles require specific TLS 1.2 cipher suites, including
`TLS_RSA_WITH_AES_256_CBC_SHA256` and `TLS_RSA_WITH_AES_128_CBC_SHA256`. Rustls
does not implement RSA key exchange or CBC suites, so it cannot meet these
requirements. Some servers in use (for example older appliances) also speak only
TLS 1.2.

## Decision

TLS is provided by OpenSSL through the `openssl` crate, over a standard
`TcpStream`. TLS 1.2 and 1.3 are supported; cipher suites are configurable, with
defaults following the KMIP profiles.

## Consequences

- A system OpenSSL (or a vendored build) is required to compile.
- Hostname verification, minimum protocol version and timeouts must be set
  explicitly and are covered by tests.
- Open question: whether the default TLS 1.2 suite list follows the profile
  strictly or also enables ECDHE-GCM suites, which many real servers require.
  Until it is decided, the transport uses OpenSSL's default suites (which
  include both kinds at the default security level) and applications can set
  their own with `TlsConfig::cipher_list` and `TlsConfig::cipher_suites`.
