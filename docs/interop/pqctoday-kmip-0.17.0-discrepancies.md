# PQCToday KMIP server 0.17.0: discrepancies

Analysis of the results in [`pqctoday-kmip-0.17.0-results.md`](pqctoday-kmip-0.17.0-results.md),
which `kmipkit-verify` (`verifications/rust`) generates.

- Server: `pqctoday-kmip` 0.17.0, built from the commit `e8ee385` of
  [`pqctoday-org/pqctoday-hsm`](https://github.com/pqctoday-org/pqctoday-hsm/tree/main/kmip),
  as [`verifications/pqctoday`](../../verifications/pqctoday/README.md)
  says: KMIP 3.0 only, TTLV over TLS 1.3, client certificates, its default
  policy, everything in memory. It answers *Query* with its version and the
  vendor identification `pqctoday-hsm`, and no server name, which is why the
  report is titled "KMIP server".
- Client: KMIPKit 0.3.0 and what is unreleased after it, KMIP 3.0, with
  `--connection per-request` (P1), run on 2026-12-12.
- Claims: none. The server's README lists its algorithms, not operations or
  attributes in the form of the report.
- Standard: the OASIS *KMIP Specification* 3.0, Committee Specification
  Draft 02, in `KMIP-Docs/`: the version the server implements too.

"Verified" means a check of the suite showed it; "the server's code" means
its sources at that commit say so.

## The differences

| | What | Whose | Verified |
|---|---|---|---|
| P1 | The server reads one message on a connection, answers it and closes the connection. KMIP does not say a server must keep it open, so it is not a fault; but a client that sends a second message on it gets nothing. | The server's design (`server/listener.rs` reads one frame). | Verified; the server's code. |
| P2 | It speaks only TLS 1.3. The KMIP 3.0 *Profiles* (3.1.1, the Basic Authentication Suite) say a server SHOULD support TLS 1.2. | The server: a SHOULD, not a SHALL. | Verified (*TLS 1.2* check). |
| P3 | *Query Extension List* and *Query Extension Map* answer *Extension Type* as an Integer. The 3.0 specification defines it as an Enumeration. | The server. | Verified: the library refuses to read the answer. |
| P4 | *PKCS#11* answers *PKCS#11 Return Code* as an Integer; the specification defines an Enumeration. | The server. | Verified. |
| P5 | *Query Protection Storage Masks* answers the masks directly in the payload, not inside the *Protection Storage Masks* structure the response payload defines. | The server. | Verified. |
| P6 | *Rotate Offset* is refused as "expected Integer"; the specification defines it as an Interval. | The server. | Verified, in *Create* and *Add Attribute*. |
| P7 | *Add Attribute* with *Protection Level* or *Protection Period* is refused with "missing required field: New Attribute", although the request has it: the server does not read those attributes. | The server. | Verified; the request is in the trace. |
| P8 | *Sign* with RSA returns a PKCS#1 v1.5 signature with SHA-256 whatever is asked: RSASSA-PSS, SHA-384 or SHA-512 give a signature OpenSSL does not accept for those parameters. | The server. | Verified, with OpenSSL. |
| P9 | AES key wrapping (RFC 3394 and 5649): what *Get* and *Export* return wrapped unwraps with OpenSSL to 48 bytes that are not the key, and a key registered or imported wrapped comes back unwrapped. | The server. | Verified, with OpenSSL. |

What the server does not offer, and refuses cleanly, is in the report and
not repeated here. The most of it: the algorithm EC (it creates no EC key
pairs; ECDSA is the only elliptic curve one), RSA of 1024 bits, AES modes
other than those of its engine, MAC with CMAC (HMAC only), HKDF, keys in
PKCS#8 or X.509 (it gives the raw form), private keys out of its engine
(*Not Extractable*), and *Certify* unless it is set up as a certificate
authority. *Encapsulate* takes only ML-KEM and its hybrids, not RSA.

A check asks AES-CBC without a *Padding Method*, and expects the server to
pad, as the other servers did; the standard gives no default, and this
server does not pad. That is not a fault of either.

## Defects found in the verifications

| What | Fixed |
|---|---|
| The Rust verification computed AES-CCM on its own side with `openssl::symm::encrypt_aead`, which sets the length of the tag after the key: OpenSSL then refuses any tag but one of 12 bytes, and the check failed with "the local OpenSSL computation failed" whatever the server did. The other servers refuse CCM, so no published report was wrong. | `verifications/rust/src/local.rs`: the nonce's and the tag's lengths first, as C, Java, Python and Go did. |
| An *Export* response without its object was a "library error" in the Rust verification, and a "wrong result" in the other four. | The Rust one now says what the others say: the object is the server's to send. |
| A server that closes the connection after each answer could not be verified. | `--connection per-request` in the five verifications ([options](../../verifications/README.md)). |
