# Cosmian KMS 5.30.0: interoperability results

> **Generated file.** Written by the test suite `crates/kmipkit/tests/cosmian.rs` on 2026-12-07 23:40 UTC. Do not edit it: run the suite again.

| | |
|---|---|
| Server (from *Query*) | Cosmian KMS 5.30.0, vendor identification `cosmian` |
| KMIP versions the server offers (*Discover Versions*) | 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0 |
| Configurations run | 2.0 TTLV/TLS; 2.0 TTLV/HTTPS; 2.0 JSON/HTTPS; 2.0 JSON#/HTTPS; 2.1 TTLV/TLS; 2.1 TTLV/HTTPS; 2.1 JSON/HTTPS; 2.1 JSON#/HTTPS |
| Claims compared against | `README.md` and `documentation/docs` of <https://github.com/Cosmian/kms> at tag `5.30.0`, read on 2026-12-07 (see `tests/cosmian/claims.rs`) |

To regenerate (the server of `docs/interop.md`, with its TLS port 5696 and HTTPS port 9998):

```bash
C=/path/to/cosmian-kms/certs
KMIPKIT_INTEROP_HOST=localhost KMIPKIT_INTEROP_CA=$C/ca.crt \
KMIPKIT_INTEROP_CERT=$C/client.crt KMIPKIT_INTEROP_KEY=$C/client.key \
cargo test -p kmipkit --test cosmian -- --ignored --nocapture
```

The analysis of these results is in `cosmian-kms-5.30.0-discrepancies.md`, and what to do about them in `cosmian-kms-5.30.0-interop-changes.md`.

## Summary

A *check* is one thing tried in one configuration (KMIP version, transport and encoding). Its outcome is one of: **pass** (the server did it and the result was verified); **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit could not write the request or read the response); **wrong result** (everything was exchanged, and the result is not what it must be); **not in this version** (KMIPKit says the request does not exist in that KMIP version, so nothing was sent); **transport error**.

The transports: **TTLV/TLS** (port 5696), **TTLV/HTTPS** and **JSON/HTTPS** (port 9998) are KMIPKit's own. **JSON#/HTTPS** is JSON written by the suite with every enumeration as its number instead of its name: Cosmian KMS does not read the standard's enumeration names that have an underscore (`PKCS_8`, `SHA_256`...), which hides what else it does over JSON.

| Configuration | Checks | Pass | Server refuses | Library error | Wrong result | Not in this version | Transport error |
|---|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 538 | 395 | 67 | 5 | 46 | 25 | 0 |
| 2.0 TTLV/HTTPS | 538 | 395 | 67 | 5 | 46 | 25 | 0 |
| 2.0 JSON/HTTPS | 538 | 218 | 260 | 5 | 28 | 25 | 2 |
| 2.0 JSON#/HTTPS | 538 | 378 | 80 | 5 | 42 | 25 | 8 |
| 2.1 TTLV/TLS | 538 | 401 | 75 | 9 | 49 | 4 | 0 |
| 2.1 TTLV/HTTPS | 538 | 401 | 75 | 9 | 49 | 4 | 0 |
| 2.1 JSON/HTTPS | 538 | 224 | 268 | 9 | 31 | 4 | 2 |
| 2.1 JSON#/HTTPS | 538 | 384 | 88 | 9 | 45 | 4 | 8 |
| **Total** | 4304 | 2796 | 980 | 56 | 336 | 116 | 20 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both.

### How to read the tables

- **Claimed**: what Cosmian's documentation says. ✅ supported, ❌ not implemented, N/A not defined in that KMIP version, — not mentioned.
- **Measured**: ✅ every check of the row passed; ❌ none passed; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over the four transports.
- **≠**: what was measured is not what is claimed (or works without being documented). Every ≠ and every ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

Claims from: README, "Operations by KMIP Version".

| Operation | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Activate | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Add Attribute | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Adjust Attribute | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Archive | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Cancel | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Certify | ✅ | ✅ | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 4/12 | 4/12 | ≠ |
| Check | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Create | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Create Key Pair | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Create Split Key | ✅ | ✅ | ⚠️ | ⚠️ | 4/16 | 4/16 | ≠ |
| Decrypt | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Delegated Login | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Delete Attribute | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Derive Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Destroy | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Discover Versions | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Encrypt | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Export | ✅ | ✅ | ⚠️ | ⚠️ | 4/8 | 4/8 | ≠ |
| Get | ✅ | ✅ | ⚠️ | ⚠️ | 8/12 | 8/12 | ≠ |
| Get Attribute List | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Get Attributes | ✅ | ✅ | ⚠️ | ⚠️ | 8/12 | 8/12 | ≠ |
| Get Constraints | N/A | ✅ | N/A | ✅ | – | 4/4 |  |
| Get Usage Allocation | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Hash | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Import | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 7/8 | 7/8 | ≠ |
| Interop | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Join Split Key | ✅ | ✅ | ⚠️ | ⚠️ | 4/16 | 4/16 | ≠ |
| Locate | ✅ | ✅ | ⚠️ | ⚠️ | 32/112 | 32/128 | ≠ |
| Log | — | — | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| Login | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Logout | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| MAC | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| MAC Verify | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Modify Attribute | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Notify | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Obtain Lease | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| PKCS#11 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Ping | — | — | N/A | ✅ | – | 4/4 | ≠ |
| Poll | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Process | — | — | N/A | ❌ | – | 0/4 |  |
| Put | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Query | ✅ | ✅ | ✅ | ✅ | 48/48 | 48/48 |  |
| Query Asynchronous Requests | — | — | N/A | ❌ | – | 0/4 |  |
| RNG Retrieve | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| RNG Seed | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Re-Provision | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Re-certify | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 2/4 | 2/4 | ≠ |
| Re-key | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Re-key Key Pair | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Recover | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Register | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Revoke | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Set Attribute | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Set Constraints | N/A | ✅ | N/A | ❌ | – | 0/4 | ≠ |
| Set Defaults | — | — | N/A | ❌ | – | 0/4 |  |
| Set Endpoint Role | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Sign | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Signature Verify | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Validate | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 5/8 | 5/8 | ≠ |

- **Modify Attribute**: The README has one row, "Set Attribute (Modify)", for *Set Attribute* and *Modify Attribute*.
- **PKCS#11**: Not in the README table; the text under it says PKCS#11 needs an HSM and a Crypto Officer, which this server does not have.

## 2. Messages: batches and the Asynchronous Indicator

Claims from: `messages.md`, "Batch semantics".

| Feature | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Batch: several operations in one message | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Batch: ID Placeholder | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 7/8 | 7/8 | ≠ |
| Batch Error Continuation Option: Stop (and the default) | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Batch Error Continuation Option: Continue | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Batch Error Continuation Option: Undo | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Asynchronous Indicator: Prohibited | — | — | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| Asynchronous Indicator: Optional | — | — | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| Asynchronous Indicator: Mandatory | — | — | ❌ | ❌ | 0/4 | 0/4 |  |

- **Asynchronous Indicator: Mandatory**: A server without asynchronous operations cannot honour it; the check passes only if the answer is *Operation Pending*.

## 3. Managed objects

Claims from: README, "Managed Objects"; `objects.md`.

| Managed object | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Certificate | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Certificate Request | ✅ | ✅ | ❌ | ❌ | 0/4 | 0/4 | ≠ |
| Symmetric Key | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Public Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 7/8 | 7/8 | ≠ |
| Private Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 7/8 | 7/8 | ≠ |
| Split Key | ✅ | ✅ | ❌ | ❌ | 0/8 | 0/8 | ≠ |
| Secret Data | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Opaque Object | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 2/4 | 2/4 | ≠ |
| PGP Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ⚠️) | 6/8 | 6/8 | ≠ |

- **Certificate Request**: Not in the README table; listed in `objects.md` and `formats.md`.
- **Opaque Object**: "Opaque Data" in the README.

## 4. Base objects

Claims from: README, "Base Objects".

| Base object | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Attribute | ❌ | ❌ | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| Credential | ❌ | ❌ | ✅ | ✅ | 8/8 | 8/8 | ≠ |
| Key Block | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Key Value | ❌ | ❌ | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| Key Wrapping Data | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Key Wrapping Specification | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Server Information | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Extension Information | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Data | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Data Length | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Signature Data | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| MAC Data | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Nonce | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Correlation Value | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 10/12 | 10/12 | ≠ |
| Init Indicator | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 10/12 | 10/12 | ≠ |
| Final Indicator | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 10/12 | 10/12 | ≠ |
| RNG Parameters | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Profile Information | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Validation Information | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Capability Information | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Authenticated Encryption Additional Data | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Authenticated Encryption Tag | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |

- **Attribute**: The README marks the *Attribute* structure ❌ and *Vendor Attribute* (which travels in it) ✅.
- **Nonce**: The README note says the nonce is "used by symmetric encryption paths": measured as *IV/Counter/Nonce*.

## 5. Transparent key structures

Claims from: README, "Transparent Key Structures".

| Structure | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Symmetric Key | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| DSA Private Key | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| DSA Public Key | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| RSA Private Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 7/8 | 7/8 | ≠ |
| RSA Public Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ✅) | 7/8 | 7/8 | ≠ |
| DH Private Key | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| DH Public Key | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| EC Private Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| EC Public Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |

## 6. Key format types

Claims from: `formats.md`.

| Object: Key Format Type | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Symmetric Key: Raw | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Symmetric Key: Transparent Symmetric Key | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Symmetric Key: Opaque | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Secret Data: Raw | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Secret Data: Opaque | — | — | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| RSA Private Key: PKCS#1 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| RSA Private Key: PKCS#8 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| RSA Private Key: Transparent RSA Private Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| RSA Public Key: PKCS#1 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| RSA Public Key: PKCS#8 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| RSA Public Key: Transparent RSA Public Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| RSA Public Key: X.509 | — | — | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 3/8 | 3/8 | ≠ |
| EC Private Key: Transparent EC Private Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| EC Private Key: PKCS#8 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| EC Private Key: ECPrivateKey | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| EC Public Key: Transparent EC Public Key | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| EC Public Key: PKCS#8 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| EC Public Key: X.509 | — | — | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 3/8 | 3/8 | ≠ |
| DSA Private Key: Transparent DSA Private Key | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| DSA Public Key: Transparent DSA Public Key | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| Certificate: X.509 | ✅ | ✅ | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 3/8 | 3/8 | ≠ |
| Certificate Request: PKCS#10 | ✅ | ✅ | ❌ | ❌ | 0/4 | 0/4 | ≠ |
| Private Key: PKCS#12 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| Key Compression Type: EC Public Key Type Uncompressed | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |

- **Symmetric Key: Transparent Symmetric Key**: `formats.md` lists only Raw for import and export; the README lists the transparent structure as supported.
- **RSA Public Key: PKCS#8**: `formats.md`: SubjectPublicKeyInfo is called PKCS#8 for public keys.
- **DSA Public Key: Transparent DSA Public Key**: `formats.md` names it as the default format; the README marks the structure ❌.
- **Private Key: PKCS#12**: `objects.md` and `_import.md`: a PKCS#12 file can be imported.
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**: `formats.md`: any other compression gives *Key Compression Type Not Supported*.

## 7. Algorithms: symmetric key generation (Create)

Claims from: `objects.md`, `algorithms.md`, `_mac.md`.

| Key | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES-128 | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| AES-192 | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| AES-256 | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| AES-512 (for XTS) | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| ChaCha20-256 | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| ChaCha20-Poly1305-256 | — | — | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| HMAC-SHA1 | — | — | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HMAC-SHA224 | — | — | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HMAC-SHA256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HMAC-SHA384 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HMAC-SHA512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HMAC-SHA3-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HMAC-SHA3-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| 3DES-192 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Camellia-256 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| ARIA-256 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| SM4-128 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Twofish-256 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Secret Data (Create) | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |

- **AES-512 (for XTS)**: `algorithms.md`: AES-XTS "requires 2 keys (e.g. a double-sized key)".
- **HMAC-SHA3-256**: `_mac.md`: "keys of algorithm HMACSHA3224 to HMACSHA3512 can be created".

## 8. Algorithms: key pairs (Create Key Pair)

Claims from: `objects.md`, `algorithms.md`.

| Key pair | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| RSA-1024 | — | — | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| RSA-2048 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| RSA-3072 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| RSA-4096 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| EC P-192 | — | — | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| EC P-224 | — | — | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| EC P-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 9/16 | 9/16 | ≠ |
| EC P-384 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| EC P-521 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| EC secp256k1 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| EC brainpoolP256r1 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| X25519 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| X448 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Ed25519 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 4/8 | 4/8 | ≠ |
| Ed448 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 2/4 | 2/4 | ≠ |
| DSA-2048 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| DH-2048 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| ML-KEM-768 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| ML-DSA-65 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| SLH-DSA-SHA2-128s | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |

- **ML-KEM-768**: A KMIP 3.0 algorithm value: in a 2.x message it is outside the standard.
- **ML-DSA-65**: As ML-KEM.
- **SLH-DSA-SHA2-128s**: As ML-KEM.

## 9. Algorithms and modes: Encrypt and Decrypt

Claims from: `algorithms.md`, "Encryption schemes".

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES-GCM | ✅ | ✅ | ✅ | ✅ | 12/12 | 12/12 |  |
| AES-CBC (PKCS#5 padding) | — | — | ✅ | ✅ | 12/12 | 12/12 | ≠ |
| AES-CBC (no padding) | — | — | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| AES-ECB | — | — | ✅ | ✅ | 8/8 | 8/8 | ≠ |
| AES-CTR | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| AES-CFB | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| AES-OFB | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| AES-CCM | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| AES-XTS | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| AES-GCM-SIV | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| AES Key Wrap (RFC 3394) as a mode of Encrypt | — | — | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt | — | — | ✅ | ✅ | 4/4 | 4/4 | ≠ |
| ChaCha20-Poly1305 | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| ChaCha20 | — | — | ⚠️ | ⚠️ | 4/8 | 4/8 | ≠ |
| 3DES-CBC | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| RSA-OAEP | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 15/20 | 15/20 | ≠ |
| RSA PKCS#1 v1.5 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| RSA-OAEP with AES-128-GCM (hybrid) | ✅ | ✅ | ❌ | ❌ | 0/4 | 0/4 | ≠ |
| ECIES (NIST curves) | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| Salsa sealed box (X25519) | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |

- **AES-GCM-SIV**: Not a KMIP block cipher mode: sent as Cosmian's extension value.
- **RSA-OAEP with AES-128-GCM (hybrid)**: `algorithms.md`, "RSA OAEP AES 128 GCM": selected with an RSA key and *Cryptographic Algorithm* AES.

## 10. Algorithms: Sign and Signature Verify

Claims from: `algorithms.md`, "Signature schemes"; `_signature.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| RSASSA-PSS, SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 6/8 | 6/8 | ≠ |
| RSASSA-PSS, SHA-384 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| RSASSA-PSS, SHA-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| RSA PKCS#1 v1.5, SHA-1 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| RSA PKCS#1 v1.5, SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 3/8 | 3/8 | ≠ |
| RSA PKCS#1 v1.5, SHA-384 | ✅ | ✅ | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 3/8 | 3/8 | ≠ |
| RSA PKCS#1 v1.5, SHA-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 3/8 | 3/8 | ≠ |
| ECDSA P-256, SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| ECDSA P-384, SHA-384 | ✅ | ✅ | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 3/8 | 3/8 | ≠ |
| ECDSA P-521, SHA-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ⚠️, TTLV/HTTPS ⚠️, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 3/8 | 3/8 | ≠ |
| ECDSA secp256k1, SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Ed25519 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 2/4 | 2/4 | ≠ |
| Ed448 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 2/4 | 2/4 | ≠ |
| Digested Data (RSASSA-PSS, SHA-256) | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Digested Data (ECDSA P-256, SHA-256) | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| ML-DSA-65 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |

- **ML-DSA-65**: A KMIP 3.0 algorithm value: in a 2.x message it is outside the standard.

## 11. Algorithms: MAC and MAC Verify

Claims from: `algorithms.md`, "Message authentication codes"; `_mac.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| HMAC-MD5 | — | — | ❌ | ❌ | 0/12 | 0/12 |  |
| HMAC-SHA1 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| HMAC-SHA224 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| HMAC-SHA256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| HMAC-SHA384 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| HMAC-SHA512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| HMAC-SHA3-224 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| HMAC-SHA3-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| HMAC-SHA3-384 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| HMAC-SHA3-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| AES-CMAC | ✅ | ✅ | ✅ | ✅ | 12/12 | 12/12 |  |
| AES-GMAC | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |

## 12. Algorithms: Hash

Claims from: `algorithms.md`, "Hash functions"; `_hash.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| MD5 | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| SHA-1 | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| SHA-224 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| SHA-384 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| SHA-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| SHA-512/224 | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| SHA-512/256 | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |
| SHA3-224 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| SHA3-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| SHA3-384 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| SHA3-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| RIPEMD-160 | ❌ | ❌ | ❌ | ❌ | 0/4 | 0/4 |  |

## 13. Algorithms: Derive Key

Claims from: `algorithms.md`, "Key derivation".

| Method | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| PBKDF2, SHA-1 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| PBKDF2, SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| PBKDF2, SHA-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HKDF, SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HKDF, SHA-512 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HASH, SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| HMAC, SHA-256 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| ENCRYPT | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| NIST 800-108-C | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| NIST 800-108-F | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| NIST 800-108-DPI | — | — | ❌ | ❌ | 0/4 | 0/4 |  |
| Asymmetric Key | — | — | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| AWS Signature Version 4 | — | — | ❌ | ❌ | 0/4 | 0/4 |  |

## 14. Algorithms: key wrapping (Get, Export, Register, Import)

Claims from: `algorithms.md`, "Key-wrapping schemes".

| Scheme | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES Key Wrap (RFC 3394) | ✅ | ✅ | ✅ | ✅ | 16/16 | 16/16 |  |
| AES Key Wrap with Padding (RFC 5649) | ✅ | ✅ | ✅ | ✅ | 16/16 | 16/16 |  |
| AES-GCM | ✅ | ✅ | ✅ | ✅ | 16/16 | 16/16 |  |
| RSA-OAEP | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 9/12 | 9/12 | ≠ |
| RSA PKCS#1 v1.5 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 2/4 | 2/4 | ≠ |
| RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP) | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| ECIES (NIST curves) | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Salsa sealed box (X25519) | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Encoding Option: TTLV Encoding | — | — | ✅ | ✅ | 8/8 | 8/8 | ≠ |
| Wrapping Method: MAC/sign | — | — | ❌ | ❌ | 0/4 | 0/4 |  |

- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**: `algorithms.md`: selected with an RSA key and *Padding Method* None.

## 15. Attributes

Claims from: README, "Attributes".

| Attribute | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Activation Date | ✅ | ✅ | ✅ | ✅ | 16/16 | 16/16 |  |
| Alternative Name | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Always Sensitive | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Application Specific Information | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Archive Date | ✅ | ✅ | ❌ | ❌ | 0/4 | 0/4 | ≠ |
| Certificate Attributes | ✅ | ✅ | ❌ | ❌ | 0/12 | 0/12 | ≠ |
| Certificate Length | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 5/8 | 5/8 | ≠ |
| Certificate Type | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ⚠️) | 5/8 | 5/8 | ≠ |
| Comment | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Compromise Date | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Compromise Occurrence Date | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Contact Information | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Cryptographic Algorithm | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Cryptographic Domain Parameters | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ✅) | 3/4 | 3/4 | ≠ |
| Cryptographic Length | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Cryptographic Parameters | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Cryptographic Usage Mask | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Deactivation Date | ✅ | ✅ | ✅ | ✅ | 12/12 | 12/12 |  |
| Description | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Destroy Date | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Digest | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Digital Signature Algorithm | ✅ | ✅ | ❌ | ❌ | 0/8 | 0/8 | ≠ |
| Extractable | ✅ | ✅ | ✅ | ✅ | 12/12 | 12/12 |  |
| Fresh | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Initial Date | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Key Format Type | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Key Value Location | ✅ | ✅ | ❌ | ❌ | 0/4 | 0/4 | ≠ |
| Key Value Present | ✅ | ✅ | ❌ | ❌ | 0/4 | 0/4 | ≠ |
| Last Change Date | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Lease Time | ✅ | ✅ | ❌ | ❌ | 0/4 | 0/4 | ≠ |
| Link | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ⚠️) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ⚠️, JSON#/HTTPS ⚠️) | 13/16 | 13/16 | ≠ |
| Name | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Never Extractable | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| NIST Key Type | ✅ | ✅ | ⚠️ | ⚠️ | 4/8 | 4/8 | ≠ |
| Object Group | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Object Type | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Opaque Data Type | ✅ | ✅ | ❌ | ❌ | 0/4 | 0/4 | ≠ |
| Original Creation Date | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| PKCS#12 Friendly Name | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌, JSON#/HTTPS ❌) | 4/8 | 4/8 | ≠ |
| Process Start Date | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Protect Stop Date | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Protection Level | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Protection Period | ✅ | ✅ | ❌ | ❌ | 0/8 | 0/8 | ≠ |
| Protection Storage Mask | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Quantum Safe | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Random Number Generator | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Revocation Reason | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Rotate Automatic | N/A | ✅ | N/A | ⚠️ | – | 4/8 | ≠ |
| Rotate Date | N/A | ✅ | N/A | ✅ | – | 4/4 |  |
| Rotate Generation | N/A | ✅ | N/A | ✅ | – | 4/4 |  |
| Rotate Interval | N/A | ✅ | N/A | ❌ | – | 0/8 | ≠ |
| Rotate Latest | N/A | ✅ | N/A | ✅ | – | 4/4 |  |
| Rotate Name | N/A | ✅ | ❌ | ❌ | 0/4 | 0/12 | ≠ |
| Rotate Offset | N/A | ✅ | N/A | ❌ | – | 0/8 | ≠ |
| Sensitive | ✅ | ✅ | ✅ | ✅ | 16/16 | 16/16 |  |
| Short Unique Identifier | ✅ | ✅ | ⚠️ | ⚠️ | 4/8 | 4/8 | ≠ |
| State | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Unique Identifier | ✅ | ✅ | ✅ | ✅ | 4/4 | 4/4 |  |
| Usage Limits | ✅ | ✅ | ✅ | ✅ | 8/8 | 8/8 |  |
| Vendor Attribute | ✅ | ✅ | ✅ | ✅ | 12/12 | 12/12 |  |
| X.509 Certificate Identifier | ✅ | ✅ | ❌ | ❌ | 0/8 | 0/8 | ≠ |
| X.509 Certificate Issuer | ✅ | ✅ | ❌ | ❌ | 0/8 | 0/8 | ≠ |
| X.509 Certificate Subject | ✅ | ✅ | ❌ | ❌ | 0/8 | 0/8 | ≠ |

## 16. Rows where measured and claimed differ

### Operations by KMIP version

- **Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get; parse the certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *a public key, subject in Cosmian's Certificate Attributes structure*. Sent: Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension tag); Get; parse the certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; verify the signature with the issuer's certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
- **Create Split Key**
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Split Key: Unknown Enumeration: Unknown enumeration value: "PolynomialSharingGF2_8" for SplitKeyMethod
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Split Key: Unknown Enumeration: Unknown enumeration value: "PolynomialSharingGF2_16" for SplitKeyMethod
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
- **Derive Key**
    - *PBKDF2 with HMAC-SHA256*. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Export**
    - *a symmetric key with its attributes, as the library reads it*. Sent: Register (AES-256); Activate; Export.
        - every configuration: library error at Export: the response cannot be read: Short Unique Identifier must be a Byte String, found a Text String
- **Get**
    - *a Deactivated key*. Sent: Create; Activate; Revoke (Cessation of Operation); Get.
        - every configuration: server refuses Get: Permission Denied: DENIED
- **Get Attributes**
    - *all attributes, as the library reads them*. Sent: Create; Get Attributes with no Attribute Reference.
        - every configuration: library error at Get Attributes: the response cannot be read: Short Unique Identifier must be a Byte String, found a Text String
- **Hash**
    - *SHA-256*. Sent: Hash (SHA-256); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Import: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Join Split Key**
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Split Key: Unknown Enumeration: Unknown enumeration value: "PolynomialSharingGF2_8" for SplitKeyMethod
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Split Key: Unknown Enumeration: Unknown enumeration value: "PolynomialSharingGF2_16" for SplitKeyMethod
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
- **Locate**
    - *by Activation Date*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: Known(UninterpretedTextString) })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Known(Cbc)), padding_method: Some(Known(Pkcs5)), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Cryptographic Usage Mask*. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Deactivation Date*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(Known(SymmetricDataEncryptionKey))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(Known(High))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Period*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: Known(UninterpretedTextString) })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: server refuses Create: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Known(Object) })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Vendor Attribute*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
- **Log**
    - *a message*: pass. Sent: Log with a Log Message.
- **MAC**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **MAC Verify**
    - *HMAC-SHA256, computed here*. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **Ping**
    - *plain*. Sent: Ping.
        - KMIP 2.0, every transport: not in this version: Operation Ping does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Re-certify**
    - *a self-signed certificate*. Sent: Certify (self-signed); Activate; Re-certify; Get; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
- **Set Constraints**
    - *a constraint every object of this suite satisfies, then none*. Sent: Set Constraints (Object Types: all eight); Get Constraints; Set Constraints (none); Get Constraints.
        - KMIP 2.0, every transport: not in this version: Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Constraints: Permission Denied: SetConstraints requires a configured Crypto Officer
- **Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Sign: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*. Sent: Register an RSA public key (PKCS#8); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Validate**
    - *a certificate in the request*. Sent: Validate (Certificate: self-signed, made here).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Validate: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *a certificate on the server*. Sent: Certify (self-signed); Validate (Unique Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
### Messages: batches and the Asynchronous Indicator

- **Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Activate: Object Not Found: object not found for identifier IDPlaceholder
- **Asynchronous Indicator: Prohibited**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - noted: the server's answer: Success
- **Asynchronous Indicator: Optional**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - noted: the server's answer: Success
### Managed objects

- **Certificate**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Certificate Request**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Public Key**
    - *Register and Get*. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as PKCS#8); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Private Key**
    - *Register and Get*. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Split Key**
    - *Get a part that Create Split Key made*. Sent: Create Split Key (3 parts, XOR, AES-256); Get each part.
        - every configuration: server refuses Get: Sensitive: DENIED
    - *Register and Get*. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : SplitKey
- **Opaque Object**
    - *Register and Get*. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS and JSON#/HTTPS; KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType: no enumeration names are known for this tag; write "Unknown" in hexadecimal
- **PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS and JSON#/HTTPS; KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PGPKey/KeyBlock/KeyFormatType: unknown value "OpenPgpSecretKey"
### Base objects

- **Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
- **Credential**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 32 bytes
    - *Username and Password in the request header*: pass. Sent: Query with a Credential (Username and Password).
- **Key Value**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- **Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Sign: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **MAC Data**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
### Transparent key structures

- **RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
- **EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (PKCS#8); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
### Key format types

- **Secret Data: Opaque**
    - *Register in the format and Get*: pass. Sent: Register (Secret Data, Opaque key block); Get.
        - noted: returned as Opaque
- **RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_1" for KeyFormatType
- **RSA Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_1" for KeyFormatType
- **RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Get: Key Format Type Not Supported: export: unsupported Key Format Type: X509
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for KeyFormatType
- **EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (PKCS#8); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Get: Key Format Type Not Supported: export: unsupported Key Format Type: X509
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for KeyFormatType
- **Certificate: X.509**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Signature Verify: Invalid Object Type: SignatureVerify: key <id> is not usable for this operation: Invalid_Object_Type
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Import: Unknown Enumeration: Unknown enumeration value: "PKCS_12PasswordLink" for LinkType
    - *Import with the password in the link, as Cosmian documents*. Sent: Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is the password itself); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Import: Unknown Enumeration: Unknown enumeration value: "PKCS_12PasswordLink" for LinkType
- **Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
### Algorithms: symmetric key generation (Create)

- **ChaCha20-Poly1305-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA1" for CryptographicAlgorithm
- **HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA224" for CryptographicAlgorithm
- **HMAC-SHA256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **HMAC-SHA384**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA384" for CryptographicAlgorithm
- **HMAC-SHA512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA512" for CryptographicAlgorithm
- **HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_256" for CryptographicAlgorithm
- **HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_512" for CryptographicAlgorithm
### Algorithms: key pairs (Create Key Pair)

- **RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_192" for RecommendedCurve
- **EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_224" for RecommendedCurve
- **EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: the public key is Id(1034) on None
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_384" for RecommendedCurve
- **EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_521" for RecommendedCurve
- **EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED25519"
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED25519"
- **Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED448"
- **ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "ML_KEM_768" for CryptographicAlgorithm
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "ML_DSA_65" for CryptographicAlgorithm
- **SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "SLH_DSA_SHA2_128s" for CryptographicAlgorithm
### Algorithms and modes: Encrypt and Decrypt

- **AES-CBC (PKCS#5 padding)**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CBC (no padding)**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-ECB**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, PKCS5*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Invalid Request: Encrypt: invalid IV/nonce length: expected 8 bytes for Chacha20, got 12
- **RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Hashing Algorithm SHA-256*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Hashing Algorithm SHA-384*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Hashing Algorithm SHA-512*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *SHA-256, with Mask Generator MGF1 and its Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA-OAEP with AES-128-GCM (hybrid)**
    - *an RSA key, Cryptographic Algorithm AES*. Sent: Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Encrypt: General Failure: Unexpected server error: Unable to encrypt with RSA: algorithm not supported for encrypting: AES
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_384" for RecommendedCurve
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_521" for RecommendedCurve
### Algorithms: Sign and Signature Verify

- **RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-256 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-384 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-512 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED25519"
- **Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED448"
- **Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "ML_DSA_65" for CryptographicAlgorithm
### Algorithms: MAC and MAC Verify

- **HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA1" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA1" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA1" for CryptographicAlgorithm
- **HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA224" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA224" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA224" for CryptographicAlgorithm
- **HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA384" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA384" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA384" for CryptographicAlgorithm
- **HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA512" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA512" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA512" for CryptographicAlgorithm
- **HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_224" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_224" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_224" for CryptographicAlgorithm
- **HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_256" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_256" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_256" for CryptographicAlgorithm
- **HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_384" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_384" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_384" for CryptographicAlgorithm
- **HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_512" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_512" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_512" for CryptographicAlgorithm
### Algorithms: Hash

- **SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_224" for HashingAlgorithm
- **SHA-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **SHA-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_384" for HashingAlgorithm
- **SHA-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- **SHA3-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_224" for HashingAlgorithm
- **SHA3-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_256" for HashingAlgorithm
- **SHA3-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_384" for HashingAlgorithm
- **SHA3-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_512" for HashingAlgorithm
### Algorithms: Derive Key

- **PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_1" for HashingAlgorithm
- **PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- **HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- **HASH, SHA-256**
    - *the hash of the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "AsymmetricKey" for DerivationMethod
### Algorithms: key wrapping (Get, Export, Register, Import)

- **RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyWrappingData/EncryptionKeyInformation/CryptographicParameters/PaddingMethod: unknown value "PKCS1v15"
- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
- **Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - noted: Encoding Option in the response: Some(Known(TtlvEncoding))
        - noted: the unwrapped data is a TTLV-encoded Key Value
### Attributes

- **Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
- **Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Subject CN after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Certificate Subject CN).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
- **Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Length after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
- **Certificate Type**
    - *set by the server: Certificate Type after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
- **Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Digital Signature Algorithm).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Key Value Location**
    - *set by the server: Key Value Location after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Key Value Location).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Key Value Present**
    - *set by the server: Key Value Present after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Key Value Present).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Lease Time).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Link**
    - *set by the server: Link after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
- **NIST Key Type**
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (NistKeyType(Known(SymmetricDataEncryptionKey))); Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Read Only Attribute: DENIED: this attribute is server-managed and cannot be added by the user
- **Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get Attributes: Invalid Message: data did not match any variant of untagged enum AttributeReference
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS and JSON#/HTTPS; KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: server refuses Add Attribute: Invalid Message: unknown variant `PKCS_12FriendlyName`, expected one of `ActivationDate`, `AlternativeName`, `AlwaysSensitive`, `ApplicationSpecificInformation`, `ArchiveDate`, `AttributeIndex`, `CertificateAttributes`, `CertificateType`, `CertificateLength`, `Comment`, `CompromiseDate`, `CompromiseOccurrenceDate`, `ContactInformation`, `Critical`, `CryptographicAlgorithm`, `CryptographicDomainParameters`, `CryptographicLength`, `CryptographicParameters`, `CryptographicUsageMask`, `DeactivationDate`, `Description`, `Destroy
- **Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: library error at Get Attributes: the response cannot be read: Protection Period must be a Interval, found a Long Integer
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: library error at Get Attributes: the response cannot be read: Protection Period must be a Interval, found a Long Integer
- **Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Add Attribute: Read Only Attribute: DENIED: this attribute is server-managed and cannot be added by the user
- **Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: library error at Get Attributes: the response cannot be read: Rotate Interval must be a Interval, found a Long Integer
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: library error at Get Attributes: the response cannot be read: Rotate Interval must be a Interval, found a Long Integer
- **Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: Known(UninterpretedTextString) })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: server refuses Create: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: Known(UninterpretedTextString) })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Add Attribute: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: server refuses Add Attribute: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - every configuration: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('<id>') — set the key ID to the keyset name at creation time
- **Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: library error at Get Attributes: the response cannot be read: Rotate Offset must be a Interval, found a Long Integer
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: library error at Get Attributes: the response cannot be read: Rotate Offset must be a Interval, found a Long Integer
- **Short Unique Identifier**
    - *set by the server, as the library reads it*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
        - every configuration: library error at Get Attributes: the response cannot be read: Short Unique Identifier must be a Byte String, found a Text String
- **X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (X.509 Certificate Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (X.509 Certificate Issuer).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (X.509 Certificate Subject).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
## 17. Other checks that did not pass

Rows where the outcome is what the documentation says (not implemented, or not mentioned and refused), for the record of what was sent and what came back.

### Operations by KMIP version

- **Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Operation Not Supported: Operation not supported by this server: AdjustAttribute
- **Archive**
    - *an Active key*. Sent: Create; Archive.
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
- **Cancel**
    - *an unknown Asynchronous Correlation Value*. Sent: Cancel (Asynchronous Correlation Value: 8 bytes).
        - every configuration: server refuses Cancel: Operation Not Supported: Operation not supported by this server: Cancel
- **Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Operation Not Supported: Operation not supported by this server: DelegatedLogin
- **Get Constraints**
    - *with no constraints set*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Get Usage Allocation (10).
        - every configuration: server refuses Get Usage Allocation: Operation Not Supported: Operation not supported by this server: GetUsageAllocation
- **Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Operation Not Supported: Interop is disabled
- **Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: Operation not supported by this server: Notify
- **Obtain Lease**
    - *a key*. Sent: Create; Obtain Lease.
        - every configuration: server refuses Obtain Lease: Operation Not Supported: Operation not supported by this server: ObtainLease
- **PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses PKCS#11: Permission Denied: PKCS11 requires a configured Crypto Officer
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses PKCS#11: Unknown Enumeration: Unknown enumeration value: "PKCS_11" for OperationEnumeration
- **Poll**
    - *an unknown Asynchronous Correlation Value*. Sent: Poll (Asynchronous Correlation Value: 8 bytes).
        - every configuration: server refuses Poll: Operation Not Supported: Operation not supported by this server: Poll
- **Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes).
        - KMIP 2.0, every transport: not in this version: Operation Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Process: Operation Not Supported: Operation not supported by this server: Process
- **Put**
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Operation Not Supported: Operation not supported by this server: Put
- **Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - KMIP 2.0, every transport: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Query Asynchronous Requests: Operation Not Supported: Operation not supported by this server: QueryAsynchronousRequests
- **Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Operation Not Supported: Operation not supported by this server: ReProvision
- **Recover**
    - *a key*. Sent: Create; Recover.
        - every configuration: server refuses Recover: Operation Not Supported: Operation not supported by this server: Recover
- **Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Defaults: Operation Not Supported: Operation not supported by this server: SetDefaults
- **Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Operation Not Supported: Operation not supported by this server: SetEndpointRole
### Messages: batches and the Asynchronous Indicator

- **Asynchronous Indicator: Mandatory**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - every configuration: wrong result: the server performed the request synchronously, with no Asynchronous Correlation Value
### Base objects

- **Profile Information**
    - *returned by Query Profiles*. Sent: Query with Query Profiles.
        - every configuration: wrong result: the response has no Profile Information
- **Validation Information**
    - *returned by Query Validations*. Sent: Query with Query Validations.
        - every configuration: wrong result: the response has no Validation Information
- **Capability Information**
    - *returned by Query Capabilities*. Sent: Query with Query Capabilities.
        - every configuration: wrong result: the response has no Capability Information
### Transparent key structures

- **DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - every configuration: server refuses Get: General Failure: Unexpected server error: Private Keys of type: Id(116), are not supported
- **DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Cryptographic Failure: Unsupported key format type: TransparentDHPrivateKey, for a Transparent EC private key
- **DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Cryptographic Failure: Unsupported key format type: TransparentDHPublicKey, for transforming a PublicKey to openssl
### Key format types

- **Symmetric Key: Opaque**
    - *Get asking for the format*. Sent: Create (AES-256); Get (Key Format Type Opaque).
        - every configuration: server refuses Get: Key Format Type Not Supported: export: unsupported requested Key Format Type for a symmetric key: Some(Opaque)
- **DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - every configuration: server refuses Get: General Failure: Unexpected server error: Private Keys of type: Id(116), are not supported
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Get: Key Compression Type Not Supported: Key Compression Type is not supported
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
### Algorithms: symmetric key generation (Create)

- **3DES-192**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create: Invalid Attribute Value: unsupported THREE_DES cryptographic_length: 192 (expected 112 or 168)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "DES3" for CryptographicAlgorithm
- **Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: Camellia is not supported
- **ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: ARIA is not supported
- **SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: SM4 is not supported
- **Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: Twofish is not supported
### Algorithms: key pairs (Create Key Pair)

- **EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: Generation of Key Pair for curve: BRAINPOOLP256R1, is not supported
- **DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: The creation of a keypair for algorithm: DSA is not supported
- **DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: The creation of a keypair for algorithm: DH is not supported
### Algorithms and modes: Encrypt and Decrypt

- **AES-CTR**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CTR
- **AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CFB
- **AES-OFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: OFB
- **AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CCM
- **3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Encrypt: Unsupported Cryptographic Parameters: unsupported cryptographic algorithm: THREE_DES for a symmetric key
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "DES3" for CryptographicAlgorithm
### Algorithms: Sign and Signature Verify

- **RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-1 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
### Algorithms: MAC and MAC Verify

- **HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses MAC: Bad Cryptographic Parameters: MAC: HMACMD5 is not an HMAC algorithm
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_MD5" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses MAC: Invalid Field: Invalid Request: Cryptographic parameters are required or inferable from key's cryptographic algorithm or attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_MD5" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses MAC: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_MD5" for CryptographicAlgorithm
### Algorithms: Hash

- **MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
- **SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA1
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_1" for HashingAlgorithm
- **SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512224
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512_224" for HashingAlgorithm
- **SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512256
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512_256" for HashingAlgorithm
- **RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: RIPEMD160
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "RIPEMD_160" for HashingAlgorithm
### Algorithms: Derive Key

- **ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: ENCRYPT
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108C
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "NIST800_108_C" for DerivationMethod
- **NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108F
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "NIST800_108_F" for DerivationMethod
- **NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108DPI
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "NIST800_108_DPI" for DerivationMethod
- **AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: AWS_Signature_Version_4
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "AWSSignatureVersion4" for DerivationMethod
### Algorithms: key wrapping (Get, Export, Register, Import)

- **Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Get: General Failure: Unexpected server error: unable to wrap key: wrapping key uid is missing
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
### Attributes

- **Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - KMIP 2.0, every transport: not in this version: Rotate Date does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - KMIP 2.0, every transport: not in this version: Rotate Generation does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
## 18. Every check

One line per check: what was sent and, when the check noted something, what the server answered. "pass" without more means every configuration passed.

### Operations by KMIP version

- **Activate**
    - *a Pre-Active key*: pass. Sent: Create; Activate; Get Attributes (State).
- **Add Attribute**
    - *a single-valued attribute not yet set*: pass. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
    - *another instance of a multi-valued attribute*: pass. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
- **Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Operation Not Supported: Operation not supported by this server: AdjustAttribute
- **Archive**
    - *an Active key*. Sent: Create; Archive.
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
- **Cancel**
    - *an unknown Asynchronous Correlation Value*. Sent: Cancel (Asynchronous Correlation Value: 8 bytes).
        - every configuration: server refuses Cancel: Operation Not Supported: Operation not supported by this server: Cancel
- **Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get; parse the certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *a public key, subject in Cosmian's Certificate Attributes structure*. Sent: Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension tag); Get; parse the certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: subject: [commonName = "<name>", countryName = "ES", organizationName = "KMIPKit interoperability"]
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; verify the signature with the issuer's certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: subject: [countryName = "ES", organizationName = "KMIPKit interoperability", commonName = "<name>"]
- **Check**
    - *Cryptographic Usage Mask*: pass. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail or return the allowed mask).
        - noted: Check (Sign) refused with Incompatible Cryptographic Usage Mask
- **Create**
    - *AES-256 symmetric key*: pass. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
- **Create Key Pair**
    - *RSA-2048*: pass. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
- **Create Split Key**
    - *a new key, XOR*: pass. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Split Key: Unknown Enumeration: Unknown enumeration value: "PolynomialSharingGF2_8" for SplitKeyMethod
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Split Key: Unknown Enumeration: Unknown enumeration value: "PolynomialSharingGF2_16" for SplitKeyMethod
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
- **Decrypt**
    - *AES-256-GCM, encrypted here*: pass. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
- **Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Operation Not Supported: Operation not supported by this server: DelegatedLogin
- **Delete Attribute**
    - *by Attribute Reference*: pass. Sent: Create; Add Attribute (Comment); Delete Attribute (Attribute Reference: Comment); Get Attributes.
    - *by Current Attribute*: pass. Sent: Create with two Names; Delete Attribute (Current Attribute: one Name); Get Attributes.
- **Derive Key**
    - *PBKDF2 with HMAC-SHA256*. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Destroy**
    - *a Pre-Active key*: pass. Sent: Create; Destroy; Get (must fail); Get Attributes (State).
        - noted: Get after Destroy: Object Destroyed
    - *an Active key is refused*: pass. Sent: Create; Activate; Destroy (must fail).
        - noted: refused with Wrong Key Lifecycle State
- **Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- **Encrypt**
    - *AES-256-GCM, IV from the server*: pass. Sent: Create; Activate; Encrypt (AES, GCM); decrypt here with OpenSSL.
- **Export**
    - *a symmetric key with its attributes, as the library reads it*. Sent: Register (AES-256); Activate; Export.
        - every configuration: library error at Export: the response cannot be read: Short Unique Identifier must be a Byte String, found a Text String
    - *a symmetric key with its attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Register (AES-256); Activate; Export.
- **Get**
    - *a Deactivated key*. Sent: Create; Activate; Revoke (Cessation of Operation); Get.
        - every configuration: server refuses Get: Permission Denied: DENIED
    - *a Compromised key*: pass. Sent: Create; Activate; Revoke (Key Compromise); Get.
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- **Get Attribute List**
    - *a symmetric key*: pass. Sent: Create; Get Attribute List.
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Length, Always Sensitive, Cryptographic Usage Mask, Digest, Extractable, Fresh, Initial Date, Last Change Date, Name, Never Extractable, Original Creation Date, Random Number Generator, Sensitive, State, Key Format Type, Short Unique Identifier
- **Get Attributes**
    - *named attributes*: pass. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
    - *all attributes, as the library reads them*. Sent: Create; Get Attributes with no Attribute Reference.
        - every configuration: library error at Get Attributes: the response cannot be read: Short Unique Identifier must be a Byte String, found a Text String
    - *all attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Extractable, Fresh, Initial Date, Key Format Type, Last Change Date, Name, Never Extractable, Object Type, Original Creation Date, Random Number Generator, Sensitive, Short Unique Identifier, State, Unique Identifier
- **Get Constraints**
    - *with no constraints set*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Get Usage Allocation (10).
        - every configuration: server refuses Get Usage Allocation: Operation Not Supported: Operation not supported by this server: GetUsageAllocation
- **Hash**
    - *SHA-256*. Sent: Hash (SHA-256); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Import: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *Replace Existing*: pass. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - noted: a second Import without Replace Existing: Object Already Exists
- **Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Operation Not Supported: Interop is disabled
- **Join Split Key**
    - *the threshold of the parts of an existing key, XOR*: pass. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Split Key: Unknown Enumeration: Unknown enumeration value: "PolynomialSharingGF2_8" for SplitKeyMethod
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Split Key: Unknown Enumeration: Unknown enumeration value: "PolynomialSharingGF2_16" for SplitKeyMethod
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
- **Locate**
    - *by Name*: pass. Sent: Create with a Name; Locate (Name).
    - *by several attributes*: pass. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length).
    - *Maximum Items and Offset Items*: pass. Sent: Create three keys in one Object Group; Locate (Object Group) with Maximum Items 2, then Offset Items 2.
        - noted: Located Items: None
    - *by State*: pass. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
    - *by Activation Date*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: Known(UninterpretedTextString) })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Application Specific Information*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Known(Cbc)), padding_method: Some(Known(Pkcs5)), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Cryptographic Usage Mask*. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Deactivation Date*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Link*: pass. Sent: Create (AES-256, the attribute Link(Link { link_type: Known(ParentLink), linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(Known(SymmetricDataEncryptionKey))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Object Group*: pass. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(Known(High))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Period*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: Known(UninterpretedTextString) })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: server refuses Create: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Known(Object) })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Vendor Attribute*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
- **Log**
    - *a message*: pass. Sent: Log with a Log Message.
- **Login**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 32 bytes
- **Logout**
    - *the ticket stops working*: pass. Sent: Login; Logout (Ticket); Query with the Ticket as a Credential (must fail).
        - noted: after Logout the ticket is refused with Invalid Ticket
- **MAC**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **MAC Verify**
    - *HMAC-SHA256, computed here*. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **Modify Attribute**
    - *a single-valued attribute*: pass. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
    - *one instance of a multi-valued attribute*: pass. Sent: Create with a Name; Modify Attribute (Current Attribute: the Name, New Attribute: another Name); Get Attributes.
- **Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: Operation not supported by this server: Notify
- **Obtain Lease**
    - *a key*. Sent: Create; Obtain Lease.
        - every configuration: server refuses Obtain Lease: Operation Not Supported: Operation not supported by this server: ObtainLease
- **PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses PKCS#11: Permission Denied: PKCS11 requires a configured Crypto Officer
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses PKCS#11: Unknown Enumeration: Unknown enumeration value: "PKCS_11" for OperationEnumeration
- **Ping**
    - *plain*. Sent: Ping.
        - KMIP 2.0, every transport: not in this version: Operation Ping does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Poll**
    - *an unknown Asynchronous Correlation Value*. Sent: Poll (Asynchronous Correlation Value: 8 bytes).
        - every configuration: server refuses Poll: Operation Not Supported: Operation not supported by this server: Poll
- **Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes).
        - KMIP 2.0, every transport: not in this version: Operation Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Process: Operation Not Supported: Operation not supported by this server: Process
- **Put**
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Operation Not Supported: Operation not supported by this server: Put
- **Query**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Activate, Add Attribute, Modify Attribute, Set Attribute, Delete Attribute, Get Attribute List, Get Attributes, Create, Create Key Pair, Register, Import, Export, Get, Locate, Re-key, Re-key Key Pair, Re-certify, Destroy, Revoke, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Derive Key, Query, Discover Versions, Login, Logout, RNG Retrieve, RNG Seed, Certify, Validate, Log, Check, Create Split Key, Join Split Key
        - noted: object types: Certificate, Symmetric Key, Private Key, Public Key, Secret Data, Split Key, Opaque Object, PGP Key
        - noted: vendor: Some("cosmian")
        - noted: operations: Activate, Add Attribute, Modify Attribute, Set Attribute, Delete Attribute, Get Attribute List, Get Attributes, Create, Create Key Pair, Register, Import, Export, Get, Locate, Re-key, Re-key Key Pair, Re-certify, Destroy, Revoke, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Derive Key, Query, Discover Versions, Login, Logout, Set Constraints, Get Constraints, Ping, RNG Retrieve, RNG Seed, Certify, Validate, Log, Check, Create Split Key, Join Split Key
    - *Query Application Namespaces*: pass. Sent: Query with Query Application Namespaces.
    - *Query Extension List*: pass. Sent: Query with Query Extension List.
    - *Query Extension Map*: pass. Sent: Query with Query Extension Map.
    - *Query Attestation Types*: pass. Sent: Query with Query Attestation Types.
    - *Query RNGs*: pass. Sent: Query with Query RNGs.
    - *Query Validations*: pass. Sent: Query with Query Validations.
    - *Query Profiles*: pass. Sent: Query with Query Profiles.
    - *Query Capabilities*: pass. Sent: Query with Query Capabilities.
    - *Query Client Registration Methods*: pass. Sent: Query with Query Client Registration Methods.
    - *Query Defaults Information*: pass. Sent: Query with Query Defaults Information.
    - *Query Storage Protection Masks*: pass. Sent: Query with Query Storage Protection Masks.
- **Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - KMIP 2.0, every transport: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Query Asynchronous Requests: Operation Not Supported: Operation not supported by this server: QueryAsynchronousRequests
- **RNG Retrieve**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **RNG Seed**
    - *32 bytes*: pass. Sent: RNG Seed (Data: 32 bytes).
        - noted: Data Length in the response: 32
- **Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Operation Not Supported: Operation not supported by this server: ReProvision
- **Re-certify**
    - *a self-signed certificate*. Sent: Certify (self-signed); Activate; Re-certify; Get; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: subject: [commonName = "<name>", countryName = "ES", organizationName = "KMIPKit interoperability"]
- **Re-key**
    - *an Active AES key*: pass. Sent: Create; Activate; Re-key; Get the new key; Export the old key; Get Attributes (Link) of both.
        - noted: State of the old key: Deactivated
    - *with an Offset*: pass. Sent: Create; Activate; Re-key (Offset 3600); Get Attributes (State, Activation Date).
        - noted: State of the new key: Pre-Active
- **Re-key Key Pair**
    - *an Active RSA-2048 pair*: pass. Sent: Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys.
- **Recover**
    - *a key*. Sent: Create; Recover.
        - every configuration: server refuses Recover: Operation Not Supported: Operation not supported by this server: Recover
- **Register**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- **Revoke**
    - *Cessation of Operation*: pass. Sent: Create; Activate; Revoke (Cessation of Operation); Get Attributes (State).
    - *Key Compromise with a Compromise Occurrence Date*: pass. Sent: Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State).
- **Set Attribute**
    - *replace the value of an attribute*: pass. Sent: Create; Set Attribute (Description) twice; Get Attributes (Description).
- **Set Constraints**
    - *a constraint every object of this suite satisfies, then none*. Sent: Set Constraints (Object Types: all eight); Get Constraints; Set Constraints (none); Get Constraints.
        - KMIP 2.0, every transport: not in this version: Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Constraints: Permission Denied: SetConstraints requires a configured Crypto Officer
- **Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Defaults: Operation Not Supported: Operation not supported by this server: SetDefaults
- **Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Operation Not Supported: Operation not supported by this server: SetEndpointRole
- **Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Sign: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*. Sent: Register an RSA public key (PKCS#8); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Validate**
    - *a certificate in the request*. Sent: Validate (Certificate: self-signed, made here).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Validate: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: Validity Indicator: Valid
    - *a certificate on the server*. Sent: Certify (self-signed); Validate (Unique Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: Validity Indicator: Valid
### Messages: batches and the Asynchronous Indicator

- **Batch: several operations in one message**
    - *Create, Create and Query*: pass. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
- **Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Activate: Object Not Found: object not found for identifier IDPlaceholder
        - noted: the response message: `{"tag":"ResponseMessage","value":[{"tag":"ResponseHeader","value":[{"tag":"ProtocolVersion","value":[{"tag":"ProtocolVersionMajor","type":"Integer","value":2},{"tag":"ProtocolVersionMinor","type":"Integer","value":0}]},{"tag":"TimeStamp","type":"DateTime","value":"2026-12-07T23:35:52Z"},{"tag":"BatchCount","type":"Integer","value":2}]},{"tag":"BatchItem","value":[{"tag":"Operation","type":"Enumeration","value":"Create"},{"tag":"UniqueBatchItemID","type":"ByteString","value":"0000000000000000"},{"tag":"ResultStatus","type":"Enumeration","value":"Success"},{"tag":"ResponsePayload","value":[{"tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"},{"tag":"UniqueIdentifier","type":"TextString","value":"<id>"}]}]},{"tag":"BatchItem","value":[{"tag":"Operation","type":"Enumeration","value":"Activate"},{"tag":"UniqueBatchItemID","type":"ByteString","value":"0000000000000001"},{"tag":"ResultStatus","type":"Enumeration","value":"OperationFailed"},{"tag":"ResultReason","type":"Enumeration","value":"Object_Not_Found"},{"tag":"ResultMessage","type":"TextString","value":"object not found for identifier IDPlaceholder"}]}]}`
        - noted: the response message: `{"tag":"ResponseMessage","value":[{"tag":"ResponseHeader","value":[{"tag":"ProtocolVersion","value":[{"tag":"ProtocolVersionMajor","type":"Integer","value":2},{"tag":"ProtocolVersionMinor","type":"Integer","value":1}]},{"tag":"TimeStamp","type":"DateTime","value":"2026-12-07T23:38:26Z"},{"tag":"BatchCount","type":"Integer","value":2}]},{"tag":"BatchItem","value":[{"tag":"Operation","type":"Enumeration","value":"Create"},{"tag":"UniqueBatchItemID","type":"ByteString","value":"0000000000000000"},{"tag":"ResultStatus","type":"Enumeration","value":"Success"},{"tag":"ResponsePayload","value":[{"tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"},{"tag":"UniqueIdentifier","type":"TextString","value":"<id>"}]}]},{"tag":"BatchItem","value":[{"tag":"Operation","type":"Enumeration","value":"Activate"},{"tag":"UniqueBatchItemID","type":"ByteString","value":"0000000000000001"},{"tag":"ResultStatus","type":"Enumeration","value":"OperationFailed"},{"tag":"ResultReason","type":"Enumeration","value":"Object_Not_Found"},{"tag":"ResultMessage","type":"TextString","value":"object not found for identifier IDPlaceholder"}]}]}`
    - *by leaving the Unique Identifier out*: pass. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
- **Batch Error Continuation Option: Stop (and the default)**
    - *no Batch Error Continuation Option*: pass. Sent: One message with Create, Get of an object that does not exist, and Create.
        - noted: the request after the failure: no answer (not performed)
    - *Stop*: pass. Sent: One message with Create, Get of an object that does not exist, and Create.
        - noted: the request after the failure: no answer (not performed)
- **Batch Error Continuation Option: Continue**
    - *a failure in the middle*: pass. Sent: One message (Continue) with Create, Get of an object that does not exist, and Create.
- **Batch Error Continuation Option: Undo**
    - *a failure after a Create*: pass. Sent: One message (Undo) with Create and Get of an object that does not exist; then Locate (the Name of the key).
        - noted: the Create that was undone: Operation Undone
- **Asynchronous Indicator: Prohibited**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - noted: the server's answer: Success
- **Asynchronous Indicator: Optional**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - noted: the server's answer: Success
- **Asynchronous Indicator: Mandatory**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - every configuration: wrong result: the server performed the request synchronously, with no Asynchronous Correlation Value
        - noted: the server's answer: Success
### Managed objects

- **Certificate**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Certificate Request**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Symmetric Key**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES-256); Get.
    - *Register and Get*: pass. Sent: Register (Symmetric Key, Raw); Get.
- **Public Key**
    - *Create Key Pair and Get*: pass. Sent: Create Key Pair (RSA 2048); Get the private key.
    - *Register and Get*. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as PKCS#8); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Private Key**
    - *Create Key Pair and Get*: pass. Sent: Create Key Pair (RSA 2048); Get the private key.
    - *Register and Get*. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Split Key**
    - *Get a part that Create Split Key made*. Sent: Create Split Key (3 parts, XOR, AES-256); Get each part.
        - every configuration: server refuses Get: Sensitive: DENIED
    - *Register and Get*. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : SplitKey
- **Secret Data**
    - *Register and Get*: pass. Sent: Register (Secret Data, Password, Raw); Get.
    - *Create and Get*: pass. Sent: Create (Secret Data, Cryptographic Length 256); Get.
- **Opaque Object**
    - *Register and Get*. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS and JSON#/HTTPS; KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType: no enumeration names are known for this tag; write "Unknown" in hexadecimal
- **PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS and JSON#/HTTPS; KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PGPKey/KeyBlock/KeyFormatType: unknown value "OpenPgpSecretKey"
        - noted: PGP Key Version 4, key block format 0x88800007
    - *Register a key block made here*: pass. Sent: Register (PGP Key, version 4, Raw key block with arbitrary bytes).
        - noted: refused as not an OpenPGP key: General Failure: failed to parse OpenPGP certificate: not enough bytes in buffer: armor header
### Base objects

- **Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
- **Credential**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 32 bytes
    - *Username and Password in the request header*: pass. Sent: Query with a Credential (Username and Password).
- **Key Block**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- **Key Value**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- **Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
- **Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
- **Server Information**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Activate, Add Attribute, Modify Attribute, Set Attribute, Delete Attribute, Get Attribute List, Get Attributes, Create, Create Key Pair, Register, Import, Export, Get, Locate, Re-key, Re-key Key Pair, Re-certify, Destroy, Revoke, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Derive Key, Query, Discover Versions, Login, Logout, RNG Retrieve, RNG Seed, Certify, Validate, Log, Check, Create Split Key, Join Split Key
        - noted: object types: Certificate, Symmetric Key, Private Key, Public Key, Secret Data, Split Key, Opaque Object, PGP Key
        - noted: vendor: Some("cosmian")
        - noted: operations: Activate, Add Attribute, Modify Attribute, Set Attribute, Delete Attribute, Get Attribute List, Get Attributes, Create, Create Key Pair, Register, Import, Export, Get, Locate, Re-key, Re-key Key Pair, Re-certify, Destroy, Revoke, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Derive Key, Query, Discover Versions, Login, Logout, Set Constraints, Get Constraints, Ping, RNG Retrieve, RNG Seed, Certify, Validate, Log, Check, Create Split Key, Join Split Key
- **Extension Information**
    - *returned by Query Extension List*: pass. Sent: Query with Query Extension List.
    - *returned by Query Extension Map*: pass. Sent: Query with Query Extension Map.
- **Data**
    - *AES-256-GCM, IV from the server*: pass. Sent: Create; Activate; Encrypt (AES, GCM); decrypt here with OpenSSL.
- **Data Length**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Sign: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **MAC Data**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **Nonce**
    - *IV/Counter/Nonce given by the client*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
- **Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **RNG Parameters**
    - *returned by Query RNGs*: pass. Sent: Query with Query RNGs.
- **Profile Information**
    - *returned by Query Profiles*. Sent: Query with Query Profiles.
        - every configuration: wrong result: the response has no Profile Information
- **Validation Information**
    - *returned by Query Validations*. Sent: Query with Query Validations.
        - every configuration: wrong result: the response has no Validation Information
- **Capability Information**
    - *returned by Query Capabilities*. Sent: Query with Query Capabilities.
        - every configuration: wrong result: the response has no Capability Information
- **Authenticated Encryption Additional Data**
    - *AES-GCM with additional data*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, Additional Data); open with OpenSSL; Decrypt with other Additional Data (must fail).
        - noted: Decrypt with other additional data: Cryptographic Failure
- **Authenticated Encryption Tag**
    - *AES-256-GCM, IV from the server*: pass. Sent: Create; Activate; Encrypt (AES, GCM); decrypt here with OpenSSL.
### Transparent key structures

- **Symmetric Key**
    - *Register in this structure, Get in it and in Raw*: pass. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
    - *Get a key the server generated*: pass. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
- **DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- **DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - every configuration: server refuses Get: General Failure: Unexpected server error: Private Keys of type: Id(116), are not supported
- **RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get a key the server generated*: pass. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
- **RSA Public Key**
    - *Get a key the server generated*: pass. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Cryptographic Failure: Unsupported key format type: TransparentDHPrivateKey, for a Transparent EC private key
- **DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Cryptographic Failure: Unsupported key format type: TransparentDHPublicKey, for transforming a PublicKey to openssl
- **EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
- **EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (PKCS#8); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
### Key format types

- **Symmetric Key: Raw**
    - *the default format of Get*: pass. Sent: Create (AES-256); Get without Key Format Type.
    - *Get and Export asking for the format*: pass. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
- **Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*: pass. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
    - *Get a key the server generated*: pass. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
- **Symmetric Key: Opaque**
    - *Get asking for the format*. Sent: Create (AES-256); Get (Key Format Type Opaque).
        - every configuration: server refuses Get: Key Format Type Not Supported: export: unsupported requested Key Format Type for a symmetric key: Some(Opaque)
- **Secret Data: Raw**
    - *the default format of Get*: pass. Sent: Register (Secret Data, Raw); Get without Key Format Type.
- **Secret Data: Opaque**
    - *Register in the format and Get*: pass. Sent: Register (Secret Data, Opaque key block); Get.
        - noted: returned as Opaque
- **RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_1" for KeyFormatType
- **RSA Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_1" for KeyFormatType
- **RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Get: Key Format Type Not Supported: export: unsupported Key Format Type: X509
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for KeyFormatType
- **EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (PKCS#8); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Get: Key Format Type Not Supported: export: unsupported Key Format Type: X509
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for KeyFormatType
- **DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- **DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - every configuration: server refuses Get: General Failure: Unexpected server error: Private Keys of type: Id(116), are not supported
- **Certificate: X.509**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Signature Verify: Invalid Object Type: SignatureVerify: key <id> is not usable for this operation: Invalid_Object_Type
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Import: Unknown Enumeration: Unknown enumeration value: "PKCS_12PasswordLink" for LinkType
        - noted: links of the private key: [Link(Link { link_type: Known(Pkcs12CertificateLink), linked_object: Id("<name>") })]
    - *Import with the password in the link, as Cosmian documents*. Sent: Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is the password itself); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Import: Unknown Enumeration: Unknown enumeration value: "PKCS_12PasswordLink" for LinkType
- **Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Get: Key Compression Type Not Supported: Key Compression Type is not supported
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
### Algorithms: symmetric key generation (Create)

- **AES-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-192**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-512 (for XTS)**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **ChaCha20-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **ChaCha20-Poly1305-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA1" for CryptographicAlgorithm
- **HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA224" for CryptographicAlgorithm
- **HMAC-SHA256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **HMAC-SHA384**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA384" for CryptographicAlgorithm
- **HMAC-SHA512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA512" for CryptographicAlgorithm
- **HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_256" for CryptographicAlgorithm
- **HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_512" for CryptographicAlgorithm
- **3DES-192**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Create: Invalid Attribute Value: unsupported THREE_DES cryptographic_length: 192 (expected 112 or 168)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Unknown Enumeration: Unknown enumeration value: "DES3" for CryptographicAlgorithm
- **Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: Camellia is not supported
- **ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: ARIA is not supported
- **SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: SM4 is not supported
- **Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: Twofish is not supported
- **Secret Data (Create)**
    - *Create and Get*: pass. Sent: Create (Secret Data, Cryptographic Length 256); Get.
### Algorithms: key pairs (Create Key Pair)

- **RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_192" for RecommendedCurve
- **EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_224" for RecommendedCurve
- **EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: the public key is Id(1034) on None
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_384" for RecommendedCurve
- **EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_521" for RecommendedCurve
- **EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: Generation of Key Pair for curve: BRAINPOOLP256R1, is not supported
- **X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED25519"
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED25519"
- **Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED448"
- **DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: The creation of a keypair for algorithm: DSA is not supported
- **DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: The creation of a keypair for algorithm: DH is not supported
- **ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "ML_KEM_768" for CryptographicAlgorithm
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "ML_DSA_65" for CryptographicAlgorithm
- **SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "SLH_DSA_SHA2_128s" for CryptographicAlgorithm
### Algorithms and modes: Encrypt and Decrypt

- **AES-GCM**
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-192*: pass. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CBC (PKCS#5 padding)**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CBC (no padding)**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-ECB**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, PKCS5*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CTR**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CTR
- **AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CFB
- **AES-OFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: OFB
- **AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CCM
- **AES-XTS**
    - *a 512-bit key*: pass. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *a 256-bit key*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-GCM-SIV**
    - *AES-256, Cosmian's Block Cipher Mode 0x80000002*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode 0x80000002, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - noted: not compared with OpenSSL: only the round trip through the server is checked
- **AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*: pass. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*: pass. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Invalid Request: Encrypt: invalid IV/nonce length: expected 8 bytes for Chacha20, got 12
    - *an 8-byte nonce (the original ChaCha20)*: pass. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Encrypt: Unsupported Cryptographic Parameters: unsupported cryptographic algorithm: THREE_DES for a symmetric key
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "DES3" for CryptographicAlgorithm
- **RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Hashing Algorithm SHA-256*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Hashing Algorithm SHA-384*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Hashing Algorithm SHA-512*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *SHA-256, with Mask Generator MGF1 and its Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA-OAEP with AES-128-GCM (hybrid)**
    - *an RSA key, Cryptographic Algorithm AES*. Sent: Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Encrypt: General Failure: Unexpected server error: Unable to encrypt with RSA: algorithm not supported for encrypting: AES
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
        - noted: 81 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_384" for RecommendedCurve
        - noted: 97 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_521" for RecommendedCurve
        - noted: 115 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
- **Salsa sealed box (X25519)**
    - *an X25519 pair*: pass. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - noted: 80 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
### Algorithms: Sign and Signature Verify

- **RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-1 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-256 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-384 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-512 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED25519"
        - noted: a signature of 64 bytes
- **Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/PublicKey/KeyBlock/KeyValue/Attributes/CryptographicDomainParameters/RecommendedCurve: unknown value "CURVEED448"
        - noted: a signature of 114 bytes
- **Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "ML_DSA_65" for CryptographicAlgorithm
        - noted: a signature of 3309 bytes
### Algorithms: MAC and MAC Verify

- **HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses MAC: Bad Cryptographic Parameters: MAC: HMACMD5 is not an HMAC algorithm
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_MD5" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses MAC: Invalid Field: Invalid Request: Cryptographic parameters are required or inferable from key's cryptographic algorithm or attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_MD5" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses MAC: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_MD5" for CryptographicAlgorithm
- **HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA1" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA1" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA1" for CryptographicAlgorithm
- **HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA224" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA224" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA224" for CryptographicAlgorithm
- **HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
- **HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA384" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA384" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA384" for CryptographicAlgorithm
- **HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA512" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA512" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA512" for CryptographicAlgorithm
- **HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_224" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_224" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_224" for CryptographicAlgorithm
- **HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_256" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_256" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_256" for CryptographicAlgorithm
- **HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_384" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_384" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_384" for CryptographicAlgorithm
- **HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_512" for CryptographicAlgorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_512" for CryptographicAlgorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA3_512" for CryptographicAlgorithm
- **AES-CMAC**
    - *AES-128*: pass. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
    - *AES-192*: pass. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
    - *AES-256*: pass. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
- **AES-GMAC**
    - *AES-256*: pass. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
### Algorithms: Hash

- **MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
- **SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA1
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_1" for HashingAlgorithm
- **SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_224" for HashingAlgorithm
- **SHA-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **SHA-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_384" for HashingAlgorithm
- **SHA-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- **SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512224
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512_224" for HashingAlgorithm
- **SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512256
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512_256" for HashingAlgorithm
- **SHA3-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_224" for HashingAlgorithm
- **SHA3-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_256" for HashingAlgorithm
- **SHA3-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_384" for HashingAlgorithm
- **SHA3-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_512" for HashingAlgorithm
- **RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: RIPEMD160
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "RIPEMD_160" for HashingAlgorithm
### Algorithms: Derive Key

- **PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_1" for HashingAlgorithm
- **PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- **HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- **HASH, SHA-256**
    - *the hash of the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: ENCRYPT
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108C
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "NIST800_108_C" for DerivationMethod
- **NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108F
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "NIST800_108_F" for DerivationMethod
- **NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108DPI
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "NIST800_108_DPI" for DerivationMethod
- **Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "AsymmetricKey" for DerivationMethod
- **AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: AWS_Signature_Version_4
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Unknown Enumeration: Unknown enumeration value: "AWSSignatureVersion4" for DerivationMethod
### Algorithms: key wrapping (Get, Export, Register, Import)

- **AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
- **AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
- **AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - noted: no IV/Counter/Nonce in Key Wrapping Data: the wrapped key is IV \|\| ciphertext \|\| tag
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - noted: no IV/Counter/Nonce in Key Wrapping Data: the wrapped key is IV \|\| ciphertext \|\| tag
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
- **RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: transport error at Get: not a KMIP message: ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyWrappingData/EncryptionKeyInformation/CryptographicParameters/PaddingMethod: unknown value "PKCS1v15"
- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_8" for KeyFormatType
- **ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
- **Salsa sealed box (X25519)**
    - *Get wrapped with a X25519 public key; Import it back with the private key*: pass. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
- **Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - noted: Encoding Option in the response: Some(Known(TtlvEncoding))
        - noted: the unwrapped data is a TTLV-encoded Key Value
- **Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: server refuses Get: General Failure: Unexpected server error: unable to wrap key: wrapping key uid is missing
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "HMAC_SHA256" for CryptographicAlgorithm
### Attributes

- **Activation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)); Get Attributes (the attribute).
    - *set by the server: Activation Date after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - noted: the server's value: ActivationDate(1796686545)
        - noted: the server's value: ActivationDate(1796686550)
        - noted: the server's value: ActivationDate(1796686555)
        - noted: the server's value: ActivationDate(1796686681)
        - noted: the server's value: ActivationDate(1796686699)
        - noted: the server's value: ActivationDate(1796686704)
        - noted: the server's value: ActivationDate(1796686708)
        - noted: the server's value: ActivationDate(1796686837)
    - *a date in the past at Create makes the key Active*: pass. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
- **Alternative Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: Known(UninterpretedTextString) })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: Known(UninterpretedTextString) })); Get Attributes (the attribute).
- **Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - noted: the server's value: AlwaysSensitive(false)
    - *true for a key created sensitive*: pass. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
- **Application Specific Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
- **Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
- **Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Subject CN after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Certificate Subject CN).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
- **Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: the server's value: CertificateLength(810)
    - *set by the server: Certificate Length after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: the server's value: CertificateLength(841)
- **Certificate Type**
    - *set by the server: Certificate Type after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: the server's value: CertificateType(Known(X509))
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: the server's value: CertificateType(Known(X509))
- **Comment**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
- **Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - noted: the server's value: CompromiseDate(1796686546)
        - noted: the server's value: CompromiseDate(1796686551)
        - noted: the server's value: CompromiseDate(1796686555)
        - noted: the server's value: CompromiseDate(1796686685)
        - noted: the server's value: CompromiseDate(1796686700)
        - noted: the server's value: CompromiseDate(1796686705)
        - noted: the server's value: CompromiseDate(1796686708)
        - noted: the server's value: CompromiseDate(1796686841)
- **Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - noted: the server's value: CompromiseOccurrenceDate(1700000000)
- **Contact Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
- **Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - noted: the server's value: CryptographicAlgorithm(Known(Aes))
- **Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
        - noted: the server's value: CryptographicDomainParameters(CryptographicDomainParameters { qlength: Some(256), recommended_curve: Some(Known(P256)) })
- **Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - noted: the server's value: CryptographicLength(256)
- **Cryptographic Parameters**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Known(Cbc)), padding_method: Some(Known(Pkcs5)), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Known(Cbc)), padding_method: Some(Known(Pkcs5)), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
- **Cryptographic Usage Mask**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
- **Deactivation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)); Get Attributes (the attribute).
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - noted: the server's value: DeactivationDate(1796686546)
        - noted: the server's value: DeactivationDate(1796686551)
        - noted: the server's value: DeactivationDate(1796686555)
        - noted: the server's value: DeactivationDate(1796686687)
        - noted: the server's value: DeactivationDate(1796686700)
        - noted: the server's value: DeactivationDate(1796686705)
        - noted: the server's value: DeactivationDate(1796686708)
        - noted: the server's value: DeactivationDate(1796686842)
- **Description**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")); Get Attributes (the attribute).
- **Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - noted: the server's value: DestroyDate(1796686546)
        - noted: the server's value: DestroyDate(1796686551)
        - noted: the server's value: DestroyDate(1796686555)
        - noted: the server's value: DestroyDate(1796686687)
        - noted: the server's value: DestroyDate(1796686700)
        - noted: the server's value: DestroyDate(1796686705)
        - noted: the server's value: DestroyDate(1796686708)
        - noted: the server's value: DestroyDate(1796686843)
- **Digest**
    - *set by the server: Digest after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Digest).
        - noted: the server's value: Digest(Digest { hashing_algorithm: Known(Sha256), digest_value: Some([77, 97, 199, 32, 254, 227, 79, 219, 215, 147, 22, 154, 244, 199, 110, 217, 205, 225, 162, 13, 234, 168, 123, 2, 150, 27, 43, 216, 90, 5, 56, 216]), key_format_type: Some(Known(Raw)) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Known(Sha256), digest_value: Some([60, 97, 114, 191, 135, 155, 249, 222, 222, 197, 62, 140, 72, 170, 91, 48, 19, 23, 181, 131, 43, 55, 12, 7, 43, 38, 120, 27, 97, 212, 127, 134]), key_format_type: Some(Known(Raw)) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Known(Sha256), digest_value: Some([119, 143, 70, 158, 20, 75, 0, 38, 206, 17, 59, 147, 69, 148, 198, 122, 185, 25, 108, 185, 209, 13, 184, 37, 236, 26, 154, 99, 201, 172, 56, 174]), key_format_type: Some(Known(Raw)) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Known(Sha256), digest_value: Some([155, 247, 43, 120, 254, 4, 213, 157, 192, 10, 132, 113, 44, 220, 124, 163, 237, 97, 161, 242, 167, 38, 127, 86, 234, 34, 24, 170, 170, 175, 170, 28]), key_format_type: Some(Known(Raw)) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Known(Sha256), digest_value: Some([98, 63, 34, 6, 238, 154, 158, 9, 201, 202, 19, 149, 80, 35, 202, 225, 107, 230, 205, 61, 163, 243, 104, 84, 158, 56, 160, 43, 147, 36, 169, 56]), key_format_type: Some(Known(Raw)) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Known(Sha256), digest_value: Some([96, 104, 177, 217, 217, 72, 26, 58, 161, 211, 201, 127, 79, 82, 186, 69, 107, 180, 85, 134, 247, 104, 49, 67, 166, 220, 240, 153, 0, 153, 36, 210]), key_format_type: Some(Known(Raw)) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Known(Sha256), digest_value: Some([83, 139, 158, 29, 219, 54, 141, 131, 94, 153, 226, 172, 241, 234, 7, 56, 195, 32, 166, 230, 0, 85, 8, 173, 142, 118, 115, 97, 246, 93, 59, 148]), key_format_type: Some(Known(Raw)) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Known(Sha256), digest_value: Some([205, 155, 79, 243, 4, 44, 34, 138, 166, 193, 198, 42, 156, 253, 135, 212, 85, 186, 253, 180, 18, 135, 33, 252, 143, 214, 69, 190, 216, 124, 106, 233]), key_format_type: Some(Known(Raw)) })
- **Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Digital Signature Algorithm).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Extractable**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
    - *set by the server: Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Extractable).
        - noted: the server's value: Extractable(true)
    - *a key that is not extractable is not returned*: pass. Sent: Create (AES-256, Extractable false); Get.
        - noted: Get is refused with Not Extractable
- **Fresh**
    - *set by the server: Fresh after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Fresh).
        - noted: the server's value: Fresh(true)
    - *false once the key has been returned*: pass. Sent: Create (AES-256); Get; Get Attributes (Fresh).
- **Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Initial Date).
        - noted: the server's value: InitialDate(1796686546)
        - noted: the server's value: InitialDate(1796686551)
        - noted: the server's value: InitialDate(1796686555)
        - noted: the server's value: InitialDate(1796686688)
        - noted: the server's value: InitialDate(1796686700)
        - noted: the server's value: InitialDate(1796686705)
        - noted: the server's value: InitialDate(1796686708)
        - noted: the server's value: InitialDate(1796686844)
- **Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - noted: the server's value: KeyFormatType(Known(Raw))
- **Key Value Location**
    - *set by the server: Key Value Location after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Key Value Location).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Key Value Present**
    - *set by the server: Key Value Present after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Key Value Present).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - noted: the server's value: LastChangeDate(1796686546)
        - noted: the server's value: LastChangeDate(1796686551)
        - noted: the server's value: LastChangeDate(1796686555)
        - noted: the server's value: LastChangeDate(1796686689)
        - noted: the server's value: LastChangeDate(1796686700)
        - noted: the server's value: LastChangeDate(1796686705)
        - noted: the server's value: LastChangeDate(1796686708)
        - noted: the server's value: LastChangeDate(1796686845)
- **Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Lease Time).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Link**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Link(Link { link_type: Known(ParentLink), linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: Known(ParentLink), linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
    - *set by the server: Link after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: the server's value: Link(Link { link_type: Known(CertificateLink), linked_object: Id("<id>") })
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create Key Pair: Unknown Enumeration: Unknown enumeration value: "P_256" for RecommendedCurve
        - noted: the server's value: Link(Link { link_type: Known(PublicKeyLink), linked_object: Id("<id>") })
- **Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: Known(UninterpretedTextString) })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: Known(UninterpretedTextString) })); Get Attributes (the attribute).
- **Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - noted: the server's value: NeverExtractable(false)
    - *true for a key created not extractable*: pass. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
- **NIST Key Type**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute NistKeyType(Known(SymmetricDataEncryptionKey))); Get Attributes (the attribute).
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (NistKeyType(Known(SymmetricDataEncryptionKey))); Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Read Only Attribute: DENIED: this attribute is server-managed and cannot be added by the user
- **Object Group**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
- **Object Type**
    - *set by the server: Object Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Object Type).
        - noted: the server's value: ObjectType(Known(SymmetricKey))
- **Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - noted: the server's value: OriginalCreationDate(1796686546)
        - noted: the server's value: OriginalCreationDate(1796686551)
        - noted: the server's value: OriginalCreationDate(1796686555)
        - noted: the server's value: OriginalCreationDate(1796686690)
        - noted: the server's value: OriginalCreationDate(1796686700)
        - noted: the server's value: OriginalCreationDate(1796686705)
        - noted: the server's value: OriginalCreationDate(1796686708)
        - noted: the server's value: OriginalCreationDate(1796686846)
- **PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Get Attributes: Invalid Message: data did not match any variant of untagged enum AttributeReference
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS and JSON#/HTTPS; KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: server refuses Add Attribute: Invalid Message: unknown variant `PKCS_12FriendlyName`, expected one of `ActivationDate`, `AlternativeName`, `AlwaysSensitive`, `ApplicationSpecificInformation`, `ArchiveDate`, `AttributeIndex`, `CertificateAttributes`, `CertificateType`, `CertificateLength`, `Comment`, `CompromiseDate`, `CompromiseOccurrenceDate`, `ContactInformation`, `Critical`, `CryptographicAlgorithm`, `CryptographicDomainParameters`, `CryptographicLength`, `CryptographicParameters`, `CryptographicUsageMask`, `DeactivationDate`, `Description`, `Destroy
- **Process Start Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)); Get Attributes (the attribute).
- **Protect Stop Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)); Get Attributes (the attribute).
- **Protection Level**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectionLevel(Known(High))); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectionLevel(Known(High))); Get Attributes (the attribute).
- **Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: library error at Get Attributes: the response cannot be read: Protection Period must be a Interval, found a Long Integer
        - noted: read by hand, accepting the server's encoding, the value is the one that was set
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: library error at Get Attributes: the response cannot be read: Protection Period must be a Interval, found a Long Integer
        - noted: read by hand, accepting the server's encoding, the value is the one that was set
- **Protection Storage Mask**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
- **Quantum Safe**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)); Get Attributes (the attribute).
- **Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - noted: the server's value: RandomNumberGenerator(RngParameters { rng_algorithm: Known(Drbg), cryptographic_algorithm: Some(Known(Aes)), cryptographic_length: Some(256), hashing_algorithm: None, drbg_algorithm: Some(Known(Ctr)), recommended_curve: None, fips186_variation: None, prediction_resistance: Some(false) })
- **Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - noted: the server's value: RevocationReason(RevocationReason { code: Known(KeyCompromise), message: Some("kmipkit interoperability test") })
- **Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Add Attribute: Read Only Attribute: DENIED: this attribute is server-managed and cannot be added by the user
- **Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - KMIP 2.0, every transport: not in this version: Rotate Date does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
        - noted: the server's value: RotateDate(1796686700)
        - noted: the server's value: RotateDate(1796686705)
        - noted: the server's value: RotateDate(1796686708)
        - noted: the server's value: RotateDate(1796686847)
- **Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - KMIP 2.0, every transport: not in this version: Rotate Generation does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
        - noted: the server's value: RotateGeneration(1)
- **Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: library error at Get Attributes: the response cannot be read: Rotate Interval must be a Interval, found a Long Integer
        - noted: read by hand, accepting the server's encoding, the value is the one that was set
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: library error at Get Attributes: the response cannot be read: Rotate Interval must be a Interval, found a Long Integer
        - noted: read by hand, accepting the server's encoding, the value is the one that was set
- **Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
        - noted: the server's value: RotateLatest(true)
- **Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: Known(UninterpretedTextString) })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: server refuses Create: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: Known(UninterpretedTextString) })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Add Attribute: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS and JSON#/HTTPS: server refuses Add Attribute: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - every configuration: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('<id>') — set the key ID to the keyset name at creation time
- **Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: library error at Get Attributes: the response cannot be read: Rotate Offset must be a Interval, found a Long Integer
        - noted: read by hand, accepting the server's encoding, the value is the one that was set
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: library error at Get Attributes: the response cannot be read: Rotate Offset must be a Interval, found a Long Integer
        - noted: read by hand, accepting the server's encoding, the value is the one that was set
- **Sensitive**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Sensitive(true)); Get Attributes (the attribute).
    - *set by the server: Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Sensitive).
        - noted: the server's value: Sensitive(false)
    - *a sensitive key is not returned in the clear*: pass. Sent: Create (AES-256, Sensitive true); Get.
        - noted: Get is refused with Sensitive
- **Short Unique Identifier**
    - *set by the server, as the library reads it*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
        - every configuration: library error at Get Attributes: the response cannot be read: Short Unique Identifier must be a Byte String, found a Text String
    - *set by the server, accepting a Text String where the standard has a Byte String*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - noted: 64 bytes: "8215235432f21f12b3bce37c699f20d182055641f044f2e75933d1c3b50edc53"
        - noted: 64 bytes: "039c9a4f39848febab8e1ad27acda254db98b0d6c5de3ad9b8b093b087e44341"
        - noted: 64 bytes: "3c8ed4c241eec008de665c28a0d58ed894782ecf987b563dbec9120d42cca429"
        - noted: 64 bytes: "48ae20d0c5bfceb065be17ce61cace521b19bf2b1e934dfee5ec6ea8aa453a2d"
        - noted: 64 bytes: "50d1588ed699c1c418f4c86a4c9b22429f899b0f30480d4f02efd0737a0c24b9"
        - noted: 64 bytes: "5fd4ce80362f0fad15200c4c8d163befd89fc22ba956c8fa3bd014296c941d09"
        - noted: 64 bytes: "2cf767575e1cae99850a667889db5e5e3a8eba821240de730dc84fd9a562d5d5"
        - noted: 64 bytes: "2b90edc721c2e02b43bd1aebdd9dfbf6f24a30a87465080ee1876da9de05451c"
- **State**
    - *set by the server: State after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (State).
        - noted: the server's value: State(Known(Active))
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - noted: the server's value: State(Known(Destroyed))
- **Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - noted: the server's value: UniqueIdentifier(Id("<id>"))
- **Usage Limits**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Known(Object) })); Get Attributes (the attribute).
    - *the count goes down with use*: pass. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt three times; Get Attributes (Usage Limits).
        - noted: after three uses: Some(UsageLimits(UsageLimits { total: 2, count: Some(0), unit: Known(Object) }))
- **Vendor Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Get Attributes (the attribute).
- **X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (X.509 Certificate Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (X.509 Certificate Issuer).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Create Key Pair (RSA-2048); Certify (self-signed)*. Sent: Create Key Pair (RSA-2048); Certify (self-signed); Get Attributes (X.509 Certificate Subject).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Certify: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - KMIP 2.0 over JSON#/HTTPS; KMIP 2.1 over JSON#/HTTPS: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS and JSON#/HTTPS: wrong result: Get Attributes does not return the attribute
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
