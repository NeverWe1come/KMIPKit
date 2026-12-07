# Interoperability testing

`crates/kmipkit/tests/interop.rs` runs the client against a real KMIP server.
The tests are ignored by default (CI has no server); they run when asked for,
with the server described in environment variables:

```bash
KMIPKIT_INTEROP_HOST=kms.example.com \
KMIPKIT_INTEROP_CA=ca.pem \
KMIPKIT_INTEROP_CERT=client-cert.pem \
KMIPKIT_INTEROP_KEY=client-key.pem \
cargo test -p kmipkit --test interop -- --ignored --nocapture --test-threads 1
```

| Variable (`KMIPKIT_INTEROP_...`) | Meaning | Default |
|---|---|---|
| `HOST` | Host name or address of the server. Required. | |
| `PORT` | Port. | 5696 |
| `CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `CERT`, `KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `PKCS12`, `PKCS12_PASSWORD` | A PKCS#12 archive with the client certificate and key, instead of `CERT` and `KEY`. | |
| `SERVER_NAME` | The name in the server's certificate, when it is not `HOST`. | `HOST` |
| `INSECURE` | Set to anything to accept any server certificate. | verify |
| `CIPHER_LIST` | TLS 1.2 cipher suites, in OpenSSL's format. | OpenSSL's defaults |
| `HTTPS_PATH` | Use HTTPS, with this path (`/kmip`). | straight over TLS |
| `ENCODING` | `ttlv`, `json` or `xml`. | `ttlv` |
| `VERSION` | `2.0`, `2.1` or `3.0`. | negotiated with *Discover Versions* |
| `USERNAME`, `PASSWORD` | A *Username and Password* credential sent with every request. | none |

## What the tests do

| Test | Operations |
|---|---|
| `the_server_says_what_it_supports` | Discover Versions, Query; prints the answers. Run it first. |
| `a_symmetric_key_lives_and_dies` | Create, Get, Get Attributes, Locate, Activate, Revoke, Destroy. |
| `a_registered_key_comes_back_the_same` | Register, Get, Destroy. |
| `the_server_encrypts_and_decrypts` | Create, Activate, Encrypt, Decrypt (AES-GCM), Revoke, Destroy. |

Each test creates the objects it uses, with names starting with
`kmipkit-interop-`, and destroys them at the end. A test that fails halfway
may leave its object behind.

## Recording results

When a server is tested, add a row here with the date, the server and its
version, the KMIP version negotiated, the transports and encodings tried, and
what failed. A difference between a server and the specification is recorded
as a row first; whether and where the code accommodates it is decided
afterwards.

| Date | Server | KMIP | Transport | Result |
|---|---|---|---|---|
| | Cosmian KMS | | | not tested yet |
| | Utimaco ESKM | | | not tested yet |
