# Cosmian KMS 5.30.0: KMIP interoperability results

> **Generated file.** Written by `kmipkit-verify` (`verifications/rust`), with KMIPKit 0.3.0, on 2026-12-12 07:50 UTC. Do not edit it: run the verification again.

| | |
|---|---|
| Server (from *Query*) | Cosmian KMS 5.30.0, vendor identification `cosmian` |
| KMIP versions the server offers (*Discover Versions*) | 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0 |
| Configurations run | 2.0 TTLV/TLS; 2.0 TTLV/HTTPS; 2.0 JSON/HTTPS; 2.1 TTLV/TLS; 2.1 TTLV/HTTPS; 2.1 JSON/HTTPS |
| Transports | TTLV/TLS (port 5696); TTLV/HTTPS (port 9998, path `/kmip`); JSON/HTTPS (port 9998, path `/kmip`) |
| Claims compared against | Cosmian KMS 5.30.0: `README.md` and `documentation/docs` of <https://github.com/Cosmian/kms> at tag `5.30.0`, read on 2026-12-07 |

To run it again (plus the options that say how to authenticate: `--ca`, `--cert`, `--key`...):

```bash
cargo run -p kmipkit-verify -- --host 127.0.0.1 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 --vendor cosmian --name cosmian-kms-5.30.0 --claims verifications/claims/cosmian-kms-5.30.0.claims
```

## Summary

A *check* is one thing tried in one configuration (KMIP version, transport and encoding). Its outcome is one of: **pass** (the server did it and the result was verified, with KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not pass that way, and passed with KMIPKit's options to adapt to a server turned on); **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit could not write the request or read the response); **wrong result** (everything was exchanged, and the result is not what it must be); **not in this version** (KMIPKit says the request does not exist in that KMIP version, so nothing was sent); **transport error**.

Every check is tried **the standard way** first. If it does not pass, it is tried again, from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values written as numbers in JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` (masks written as their numbers instead of the names of their bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as KMIP defines them, which are kept apart), and the tags and values Cosmian KMS adds to KMIP declared and written by name. Passing either way counts as compatible, and the outcome says which; a check fails only if both ways fail, and then the outcome shown is that of the flexible way, the furthest the check got, with the standard way's failure as a note ("the standard way: ...") when it was another.

| Configuration | Checks | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Not in this version | Transport error |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 585 | 408 | 3 | 66 | 0 | 46 | 62 | 0 |
| 2.0 TTLV/HTTPS | 585 | 408 | 3 | 66 | 0 | 46 | 62 | 0 |
| 2.0 JSON/HTTPS | 585 | 39 | 368 | 67 | 2 | 47 | 62 | 0 |
| 2.1 TTLV/TLS | 585 | 415 | 3 | 75 | 0 | 55 | 37 | 0 |
| 2.1 TTLV/HTTPS | 585 | 415 | 3 | 75 | 0 | 55 | 37 | 0 |
| 2.1 JSON/HTTPS | 585 | 41 | 373 | 76 | 2 | 56 | 37 | 0 |
| **Total** | 3510 | 1726 | 753 | 425 | 4 | 305 | 297 | 0 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both.

### How to read the tables

- **Claimed**: what the server's documentation says. ✅ supported, ❌ not implemented, N/A not defined in that KMIP version, — not mentioned. An empty cell: the documentation that was transcribed does not cover that KMIP version or that table, and nothing is compared.
- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over every transport; in brackets, how many of them only the flexible way.
- **≠**: what was measured is not what is claimed (or works without being documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

Claims from: README, "Operations by KMIP Version".

| Operation | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Activate | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Add Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Adjust Attribute | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Archive | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Cancel | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Certify | ✅ | ✅ | ⚠️ | ⚠️ | 6/12 (2 🔧) | 6/12 (2 🔧) | ≠ |
| Check | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Create | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Create Credential | — | — | N/A | N/A | – | – |  |
| Create Group | — | — | N/A | N/A | – | – |  |
| Create Key Pair | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Create Split Key | ✅ | ✅ | ⚠️ | ⚠️ | 6/15 (2 🔧) | 6/15 (2 🔧) | ≠ |
| Create User | — | — | N/A | N/A | – | – |  |
| Deactivate | — | — | N/A | N/A | – | – |  |
| Decapsulate | — | — | N/A | N/A | – | – |  |
| Decrypt | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Delegated Login | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Delete Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Derive Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Destroy | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Discover Versions | ✅ | ✅ | ✅ | ✅ | 6/6 | 6/6 |  |
| Encapsulate | — | — | N/A | N/A | – | – |  |
| Encrypt | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Export | ✅ | ✅ | 🔧 | 🔧 | 6/6 (4 🔧) | 6/6 (4 🔧) | ≠ |
| Get | ✅ | ✅ | ⚠️ | ⚠️ | 6/9 (2 🔧) | 6/9 (2 🔧) | ≠ |
| Get Attribute List | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Get Attributes | ✅ | ✅ | 🔧 | 🔧 | 9/9 (5 🔧) | 9/9 (5 🔧) | ≠ |
| Get Constraints | N/A | ✅ | N/A | ✅ | – | 3/3 |  |
| Get Usage Allocation | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Hash | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Import | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Interop | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Join Split Key | ✅ | ✅ | ⚠️ | ⚠️ | 3/12 (1 🔧) | 3/12 (1 🔧) | ≠ |
| Locate | ✅ | ✅ | ⚠️ | ⚠️ | 27/87 (8 🔧) | 27/99 (8 🔧) | ≠ |
| Log | — | — | ✅ | ✅ | 3/3 | 3/3 | ≠ |
| Login | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| Logout | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| MAC | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| MAC Verify | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Modify Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Notify | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Obliterate | — | — | N/A | N/A | – | – |  |
| Obtain Lease | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| PKCS#11 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Ping | — | — | N/A | ✅ | – | 3/3 | ≠ |
| Poll | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Process | — | — | N/A | ❌ | – | 0/6 |  |
| Put | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Query | ✅ | ✅ | ✅ | ✅ | 36/36 | 36/36 |  |
| Query Asynchronous Requests | — | — | N/A | ❌ | – | 0/6 |  |
| RNG Retrieve | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| RNG Seed | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| Re-Provision | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Re-certify | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Re-key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Re-key Key Pair | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Recover | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Register | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Revoke | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Set Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Set Constraints | N/A | ✅ | N/A | ❌ | – | 0/3 | ≠ |
| Set Defaults | — | — | N/A | ❌ | – | 0/6 |  |
| Set Endpoint Role | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Sign | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Signature Verify | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Validate | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |

- **Modify Attribute**: The README has one row, "Set Attribute (Modify)", for *Set Attribute* and *Modify Attribute*.
- **PKCS#11**: Not in the README table; the text under it says PKCS#11 needs an HSM and a Crypto Officer, which this server does not have.

## 2. Messages: batches and the Asynchronous Indicator

Claims from: `messages.md`, "Batch semantics".

| Feature | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Batch: several operations in one message | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Batch: ID Placeholder | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Batch Error Continuation Option: Stop (and the default) | ✅ | ✅ | ✅ | ✅ | 6/6 | 6/6 |  |
| Batch Error Continuation Option: Continue | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| Batch Error Continuation Option: Undo | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| Asynchronous Indicator: Prohibited | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Asynchronous Indicator: Optional | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Asynchronous Indicator: Mandatory | — | — | ❌ | ❌ | 0/3 | 0/3 |  |

- **Asynchronous Indicator: Mandatory**: A server without asynchronous operations cannot honour it; the check passes only if the answer is *Operation Pending*.

## 3. Connection: TLS and the network

| Connection | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| TLS 1.2 |  |  | ✅ | ✅ | 3/3 | 3/3 |  |
| TLS 1.3 |  |  | ✅ | ✅ | 3/3 | 3/3 |  |
| IPv6 |  |  | · | · | – | – |  |

## 4. Managed objects

Claims from: README, "Managed Objects"; `objects.md`.

| Managed object | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Certificate | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Certificate Request | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ |
| Symmetric Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Split Key | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ |
| Secret Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Opaque Object | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| PGP Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (1 🔧) | 6/6 (1 🔧) | ≠ |
| User | — | — | N/A | N/A | – | – |  |
| Group | — | — | N/A | N/A | – | – |  |
| Password Credential | — | — | N/A | N/A | – | – |  |
| Device Credential | — | — | N/A | N/A | – | – |  |
| One Time Password Credential | — | — | N/A | N/A | – | – |  |
| Hashed Password Credential | — | — | N/A | N/A | – | – |  |

- **Certificate Request**: Not in the README table; listed in `objects.md` and `formats.md`.
- **Opaque Object**: "Opaque Data" in the README.

## 5. Base objects

Claims from: README, "Base Objects".

| Base object | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Attribute | ❌ | ❌ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Credential | ❌ | ❌ | ✅ | ✅ | 12/12 | 12/12 | ≠ |
| Key Block | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Key Value | ❌ | ❌ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Key Wrapping Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Key Wrapping Specification | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Server Information | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| Extension Information | ✅ | ✅ | ✅ | ✅ | 6/6 | 6/6 |  |
| Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Data Length | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| Signature Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| MAC Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Nonce | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Correlation Value | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| Init Indicator | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| Final Indicator | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| RNG Parameters | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |
| Profile Information | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Validation Information | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Capability Information | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Authenticated Encryption Additional Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Authenticated Encryption Tag | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |

- **Attribute**: The README marks the *Attribute* structure ❌ and *Vendor Attribute* (which travels in it) ✅.
- **Nonce**: The README note says the nonce is "used by symmetric encryption paths": measured as *IV/Counter/Nonce*.

## 6. Transparent key structures

Claims from: README, "Transparent Key Structures".

| Structure | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Symmetric Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| DSA Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| DSA Public Key | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| RSA Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| RSA Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| DH Private Key | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| DH Public Key | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| EC Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| EC Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |

## 7. Key format types

Claims from: `formats.md`.

| Object: Key Format Type | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Symmetric Key: Raw | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Symmetric Key: Transparent Symmetric Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Symmetric Key: Opaque | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Secret Data: Raw | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Secret Data: Opaque | — | — | ✅ | ✅ | 3/3 | 3/3 | ≠ |
| RSA Private Key: PKCS#1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| RSA Private Key: PKCS#8 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| RSA Private Key: Transparent RSA Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| RSA Public Key: PKCS#1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| RSA Public Key: PKCS#8 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| RSA Public Key: Transparent RSA Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| RSA Public Key: X.509 | — | — | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| EC Private Key: Transparent EC Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| EC Private Key: PKCS#8 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| EC Private Key: ECPrivateKey | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| EC Public Key: Transparent EC Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| EC Public Key: PKCS#8 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| EC Public Key: X.509 | — | — | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| DSA Private Key: Transparent DSA Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| DSA Public Key: Transparent DSA Public Key | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| Certificate: X.509 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| Certificate Request: PKCS#10 | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ |
| Private Key: PKCS#12 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| ML-KEM Private Key: Seed Private Key | — | — | N/A | N/A | – | – |  |
| Key Compression Type: EC Public Key Type Uncompressed | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |

- **Symmetric Key: Transparent Symmetric Key**: `formats.md` lists only Raw for import and export; the README lists the transparent structure as supported.
- **RSA Public Key: PKCS#8**: `formats.md`: SubjectPublicKeyInfo is called PKCS#8 for public keys.
- **DSA Public Key: Transparent DSA Public Key**: `formats.md` names it as the default format; the README marks the structure ❌.
- **Private Key: PKCS#12**: `objects.md` and `_import.md`: a PKCS#12 file can be imported.
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**: `formats.md`: any other compression gives *Key Compression Type Not Supported*.

## 8. Algorithms: symmetric key generation (Create)

Claims from: `objects.md`, `algorithms.md`, `_mac.md`.

| Key | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES-128 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| AES-192 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| AES-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| AES-512 (for XTS) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| ChaCha20-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| ChaCha20-Poly1305-256 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HMAC-SHA1 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HMAC-SHA224 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HMAC-SHA256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HMAC-SHA384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HMAC-SHA512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HMAC-SHA3-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HMAC-SHA3-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| 3DES-168 | — | — | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | 2/3 | 2/3 | ≠ |
| Camellia-256 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| ARIA-256 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| SM4-128 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Twofish-256 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Secret Data (Create) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |

- **AES-512 (for XTS)**: `algorithms.md`: AES-XTS "requires 2 keys (e.g. a double-sized key)".
- **HMAC-SHA3-256**: `_mac.md`: "keys of algorithm HMACSHA3224 to HMACSHA3512 can be created".

## 9. Algorithms: key pairs (Create Key Pair)

Claims from: `objects.md`, `algorithms.md`.

| Key pair | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| RSA-1024 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| RSA-2048 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| RSA-3072 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| RSA-4096 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| EC P-192 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| EC P-224 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| EC P-256 | ✅ | ✅ | ⚠️ | ⚠️ | 9/12 (3 🔧) | 9/12 (3 🔧) | ≠ |
| EC P-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| EC P-521 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| EC secp256k1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| EC brainpoolP256r1 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| X25519 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| X448 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Ed25519 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Ed448 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| DSA-2048 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| DH-2048 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| ML-KEM-768 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| ML-DSA-65 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| SLH-DSA-SHA2-128s | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |

- **ML-KEM-768**: A KMIP 3.0 algorithm value: in a 2.x message it is outside the standard.
- **ML-DSA-65**: As ML-KEM.
- **SLH-DSA-SHA2-128s**: As ML-KEM.

## 10. Algorithms and modes: Encrypt and Decrypt

Claims from: `algorithms.md`, "Encryption schemes".

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES-GCM | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| AES-CBC (PKCS#5 padding) | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| AES-CBC (no padding) | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| AES-ECB | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| AES-CTR | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| AES-CFB | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| AES-OFB | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| AES-CCM | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| AES-XTS | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| AES-GCM-SIV | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| AES Key Wrap (RFC 3394) as a mode of Encrypt | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| ChaCha20-Poly1305 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| ChaCha20 | — | — | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| 3DES-CBC | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| RSA-OAEP | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 15/15 (5 🔧) | 15/15 (5 🔧) | ≠ |
| RSA PKCS#1 v1.5 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| RSA-OAEP with AES-128-GCM (hybrid) | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ |
| ECIES (NIST curves) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| Salsa sealed box (X25519) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |

- **AES-GCM-SIV**: Not a KMIP block cipher mode: sent as Cosmian's extension value.
- **RSA-OAEP with AES-128-GCM (hybrid)**: `algorithms.md`, "RSA OAEP AES 128 GCM": selected with an RSA key and *Cryptographic Algorithm* AES.

## 11. Algorithms: Sign and Signature Verify

Claims from: `algorithms.md`, "Signature schemes"; `_signature.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| RSASSA-PSS, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| RSASSA-PSS, SHA-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| RSASSA-PSS, SHA-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| RSA PKCS#1 v1.5, SHA-1 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| RSA PKCS#1 v1.5, SHA-256 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| RSA PKCS#1 v1.5, SHA-384 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| RSA PKCS#1 v1.5, SHA-512 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| ECDSA P-256, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| ECDSA P-384, SHA-384 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| ECDSA P-521, SHA-512 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| ECDSA secp256k1, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Ed25519 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Ed448 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Digested Data (RSASSA-PSS, SHA-256) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Digested Data (ECDSA P-256, SHA-256) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| ML-DSA-65 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |

- **ML-DSA-65**: A KMIP 3.0 algorithm value: in a 2.x message it is outside the standard.

## 12. Algorithms: MAC and MAC Verify

Claims from: `algorithms.md`, "Message authentication codes"; `_mac.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| HMAC-MD5 | — | — | ❌ | ❌ | 0/9 | 0/9 |  |
| HMAC-SHA1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| HMAC-SHA224 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| HMAC-SHA256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| HMAC-SHA384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| HMAC-SHA512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| HMAC-SHA3-224 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| HMAC-SHA3-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| HMAC-SHA3-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| HMAC-SHA3-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| AES-CMAC | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| AES-GMAC | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |

## 13. Algorithms: Hash

Claims from: `algorithms.md`, "Hash functions"; `_hash.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| MD5 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| SHA-1 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| SHA-224 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| SHA-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| SHA-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| SHA-512/224 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| SHA-512/256 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |
| SHA3-224 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| SHA3-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| SHA3-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| SHA3-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| RIPEMD-160 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  |

## 14. Algorithms: Derive Key

Claims from: `algorithms.md`, "Key derivation".

| Method | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| PBKDF2, SHA-1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| PBKDF2, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| PBKDF2, SHA-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HKDF, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HKDF, SHA-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HASH, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| HMAC, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| ENCRYPT | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| NIST 800-108-C | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| NIST 800-108-F | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| NIST 800-108-DPI | — | — | ❌ | ❌ | 0/3 | 0/3 |  |
| Asymmetric Key | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| AWS Signature Version 4 | — | — | ❌ | ❌ | 0/3 | 0/3 |  |

## 15. Algorithms: key wrapping (Get, Export, Register, Import)

Claims from: `algorithms.md`, "Key-wrapping schemes".

| Scheme | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES Key Wrap (RFC 3394) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ |
| AES Key Wrap with Padding (RFC 5649) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ |
| AES-GCM | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ |
| RSA-OAEP | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| RSA PKCS#1 v1.5 | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | 2/3 | 2/3 | ≠ |
| RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| ECIES (NIST curves) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Salsa sealed box (X25519) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Encoding Option: TTLV Encoding | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Wrapping Method: MAC/sign | — | — | ❌ | ❌ | 0/3 | 0/3 |  |

- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**: `algorithms.md`: selected with an RSA key and *Padding Method* None.

## 16. Attributes

Claims from: README, "Attributes".

| Attribute | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Activation Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ |
| Alternative Name | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Always Sensitive | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Application Specific Information | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Archive Date | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ |
| Certificate Attributes | ✅ | ✅ | ❌ | ❌ | 0/9 | 0/9 | ≠ |
| Certificate Length | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Certificate Type | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Certify Counter | — | — | N/A | N/A | – | – |  |
| Comment | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Compromise Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Compromise Occurrence Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Contact Information | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Credential Link | — | — | N/A | N/A | – | – |  |
| Cryptographic Algorithm | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Cryptographic Domain Parameters | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Cryptographic Length | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Cryptographic Parameters | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Cryptographic Usage Mask | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Deactivation Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| Deactivation Reason | — | — | N/A | N/A | – | – |  |
| Decrypt Counter | — | — | N/A | N/A | – | – |  |
| Description | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Destroy Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Digest | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Digital Signature Algorithm | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ |
| Encrypt Counter | — | — | N/A | N/A | – | – |  |
| Extractable | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| Fresh | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Group Link | — | — | N/A | N/A | – | – |  |
| Initial Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Key Format Type | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Key Value Location | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Key Value Present | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Last Change Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Lease Time | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ |
| Link | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ |
| Name | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Never Extractable | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| NIST Key Type | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| NIST Security Category | — | — | N/A | N/A | – | – |  |
| Object Class | — | — | N/A | N/A | – | – |  |
| Object Group | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Object Type | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Opaque Data Type | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ |
| Original Creation Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| PKCS#12 Friendly Name | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | 4/6 | 4/6 | ≠ |
| Process Start Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Protect Stop Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Protection Level | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Protection Period | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ |
| Protection Storage Mask | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Quantum Safe | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Random Number Generator | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Revocation Reason | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Rotate Automatic | N/A | ✅ | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 3/3 (1 🔧) | ≠ |
| Rotate Date | N/A | ✅ | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 3/3 (1 🔧) | ≠ |
| Rotate Generation | N/A | ✅ | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 3/3 (1 🔧) | ≠ |
| Rotate Interval | N/A | ✅ | N/A | ❌ | – | 0/6 | ≠ |
| Rotate Latest | N/A | ✅ | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 6/6 (2 🔧) | ≠ |
| Rotate Name | N/A | ✅ | N/A | ❌ | – | 0/9 | ≠ |
| Rotate Offset | N/A | ✅ | N/A | ❌ | – | 0/6 | ≠ |
| Sensitive | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ |
| Short Unique Identifier | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ |
| Sign Counter | — | — | N/A | N/A | – | – |  |
| Signature Verify Counter | — | — | N/A | N/A | – | – |  |
| State | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Unique Identifier | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Usage Limits | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ |
| Vendor Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ |
| X.509 Certificate Identifier | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ |
| X.509 Certificate Issuer | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ |
| X.509 Certificate Subject | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ |

## 17. What each KMIP version defines

| Rule | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Query Operations: only operations of the version |  |  | ✅ | ✅ | 3/3 | 3/3 |  |
| Query Objects: only object types of the version |  |  | ✅ | ✅ | 3/3 | 3/3 |  |
| Get Attributes: every attribute as the version defines it |  |  | 🔧 | 🔧 | 3/3 (3 🔧) | 3/3 (3 🔧) |  |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ |
| Unique Identifier: a Name Reference (3.0) |  |  | N/A | N/A | – | – |  |

## 18. Rows where measured and claimed differ

### Operations by KMIP version

- **Activate**
    - *a Pre-Active key*. Sent: Create; Activate; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
- **Add Attribute**
    - *a single-valued attribute not yet set*. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *another instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get; parse the certificate.
        - every configuration: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
    - *a public key, subject in Cosmian's Certificate Attributes structure*. Sent: Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension tag); Get; parse the certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 872
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; verify the signature with the issuer's certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 872
    - *a PKCS#10 certificate request, signed by an authority of the server*. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - every configuration: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
- **Check**
    - *Cryptographic Usage Mask*. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail or return the allowed mask).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Create**
    - *AES-256 symmetric key*. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
- **Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **Create Split Key**
    - *a new key, XOR*. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 852
    - *an existing key, XOR*. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
- **Decrypt**
    - *AES-256-GCM, encrypted here*. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Delete Attribute**
    - *by Attribute Reference*. Sent: Create; Add Attribute (Comment); Delete Attribute (Attribute Reference: Comment); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *by Current Attribute*. Sent: Create with two Names; Delete Attribute (Current Attribute: one Name); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Derive Key**
    - *PBKDF2 with HMAC-SHA256*. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **Destroy**
    - *a Pre-Active key*. Sent: Create; Destroy; Get (must fail); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *an Active key is refused*. Sent: Create; Activate; Destroy (must fail).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Encrypt**
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Export**
    - *a symmetric key with its attributes, as the library reads it*. Sent: Register (AES-256); Activate; Export.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Export: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *a symmetric key with its attributes, accepting a Text String as Short Unique Identifier*. Sent: Register (AES-256); Activate; Export.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Get**
    - *a Deactivated key*. Sent: Create; Activate; Revoke (Cessation of Operation); Get.
        - every configuration: server refuses Get: Permission Denied: DENIED
    - *a Compromised key*. Sent: Create; Activate; Revoke (Key Compromise); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Get Attribute List**
    - *a symmetric key*. Sent: Create; Get Attribute List.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Get Attributes**
    - *named attributes*. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *all attributes, as the library reads them*. Sent: Create; Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *all attributes, accepting a Text String as Short Unique Identifier*. Sent: Create; Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Hash**
    - *SHA-256*. Sent: Hash (SHA-256); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Replace Existing*. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Import: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 777
- **Join Split Key**
    - *the threshold of the parts of an existing key, XOR*. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
- **Locate**
    - *by Name*. Sent: Create with a Name; Locate (Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/TLS and TTLV/HTTPS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/TLS and TTLV/HTTPS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 853
    - *by several attributes*. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *Maximum Items and Offset Items*. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
    - *by State*. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *by Activation Date*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Application Specific Information*. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 883
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Cryptographic Usage Mask*. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Deactivation Date*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 854
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 756
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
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
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Add Attribute: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS: server refuses Add Attribute: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Vendor Attribute*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
- **Log**
    - *a message*: pass. Sent: Log with a Log Message.
- **MAC**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **MAC Verify**
    - *HMAC-SHA256, computed here*. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **Modify Attribute**
    - *a single-valued attribute*. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *one instance of a multi-valued attribute*. Sent: Create with a Name; Modify Attribute (Current Attribute: the Name, New Attribute: another Name); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Ping**
    - *plain*. Sent: Ping.
        - KMIP 2.0, every transport: not in this version: Operation Ping does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Re-certify**
    - *a certificate the server issued*. Sent: Certify; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Re-key**
    - *an Active AES key*. Sent: Create; Activate; Re-key; Get the new key; Export the old key; Get Attributes (Link) of both.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *with an Offset*. Sent: Create; Activate; Re-key (Offset 3600); Get Attributes (State, Activation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Re-key Key Pair**
    - *an Active RSA-2048 pair*. Sent: Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **Register**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Revoke**
    - *Cessation of Operation*. Sent: Create; Activate; Revoke (Cessation of Operation); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
    - *Key Compromise with a Compromise Occurrence Date*. Sent: Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Set Attribute**
    - *replace the value of an attribute*. Sent: Create; Set Attribute (Description) twice; Get Attributes (Description).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Set Constraints**
    - *a constraint every object of this suite satisfies, then none*. Sent: Set Constraints (Object Types: all eight); Get Constraints; Set Constraints (none); Get Constraints.
        - KMIP 2.0, every transport: not in this version: Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Constraints: Permission Denied: SetConstraints requires a configured Crypto Officer
- **Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **Validate**
    - *a certificate in the request*. Sent: Validate (Certificate: self-signed, made here).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Validate: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *a certificate on the server*. Sent: Certify; Validate (Unique Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
### Messages: batches and the Asynchronous Indicator

- **Batch: several operations in one message**
    - *Create, Create and Query*. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create (1st): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 945
- **Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 945
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 945
- **Asynchronous Indicator: Prohibited**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 944
- **Asynchronous Indicator: Optional**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 942
### Managed objects

- **Certificate**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Certificate Request**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
- **Symmetric Key**
    - *Create and Get*. Sent: Create (Symmetric Key, AES-256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *Register and Get*. Sent: Register (Symmetric Key, Raw); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Public Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
    - *Register and Get*. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **Private Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
    - *Register and Get*. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **Split Key**
    - *Get a part that Create Split Key made*. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
        - every configuration: server refuses Get: Sensitive: DENIED
    - *Register and Get*. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : SplitKey
- **Secret Data**
    - *Register and Get*. Sent: Register (Secret Data, Password, Raw); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 606
- **Opaque Object**
    - *Register and Get*. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: no enumeration names are known for this tag; write "Unknown" in hexadecimal (ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType: no enumeration names are known for this tag; write "Unknown" in hexadecimal)
- **PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: unknown value "OpenPgpSecretKey" (ResponseMessage/BatchItem/ResponsePayload/PGPKey/KeyBlock/KeyFormatType: unknown value "OpenPgpSecretKey")
### Base objects

- **Attribute**
    - *a vendor attribute, set with Create and read back*. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **Credential**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 32 bytes
    - *Username and Password in the request header*: pass. Sent: Query with a Credential (Username and Password).
    - *Device in the request header*: pass. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
- **Key Block**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Key Value**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **Data**
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **MAC Data**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **Nonce**
    - *IV/Counter/Nonce given by the client*. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Authenticated Encryption Additional Data**
    - *AES-GCM with additional data*. Sent: Register (AES-256); Encrypt (AES, GCM, Additional Data); open with OpenSSL; Decrypt with other Additional Data (must fail).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Authenticated Encryption Tag**
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
### Transparent key structures

- **Symmetric Key**
    - *Register in this structure, Get in it and in Raw*. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Get a key the server generated*. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **DSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- **RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **RSA Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
### Key format types

- **Symmetric Key: Raw**
    - *the default format of Get*. Sent: Create (AES-256); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *Get and Export asking for the format*. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Get a key the server generated*. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Secret Data: Raw**
    - *the default format of Get*. Sent: Register (Secret Data, Raw); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **Secret Data: Opaque**
    - *Register in the format and Get*: pass. Sent: Register (Secret Data, Opaque key block); Get.
        - noted: returned as Opaque
- **RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- **RSA Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- **RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: export: unsupported Key Format Type: X509
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **EC Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
- **EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
- **EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
- **EC Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: export: unsupported Key Format Type: X509
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
- **DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- **Certificate: X.509**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier.
        - every configuration: server refuses Signature Verify: Invalid Object Type: SignatureVerify: key \<id\> is not usable for this operation: Invalid_Object_Type
- **Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
- **Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
    - *Import with the password in the link, as Cosmian documents*. Sent: Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is the password itself); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Import: Unknown Enumeration: Unknown enumeration value: "PKCS_12PasswordLink" for LinkType
- **Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
### Algorithms: symmetric key generation (Create)

- **AES-128**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **AES-192**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **AES-256**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **ChaCha20-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 687
- **ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 695
- **HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 694
- **HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA384**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: unknown value "THREE_DES" (ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyValue/Attributes/CryptographicAlgorithm: unknown value "THREE_DES")
- **Secret Data (Create)**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 606
### Algorithms: key pairs (Create Key Pair)

- **RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 972
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 971
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: wrong result: the public key is Id(1034) on None
- **EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 973
- **X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 979
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 977
- **X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 977
- **Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 860
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 979
- **Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- **ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 804
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 803
- **SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 811
### Algorithms and modes: Encrypt and Decrypt

- **AES-GCM**
    - *AES-128*. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-192*. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-CBC (PKCS#5 padding)**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-128*. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-CBC (no padding)**
    - *AES-256, Padding Method None*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-ECB**
    - *AES-256, Padding Method None*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256, PKCS5*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-GCM-SIV**
    - *AES-256, Cosmian's Block Cipher Mode 0x80000002*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode 0x80000002, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 697
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 689
- **ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Invalid Request: Encrypt: invalid IV/nonce length: expected 8 bytes for Chacha20, got 12
    - *an 8-byte nonce (the original ChaCha20)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 689
- **RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-256*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-384*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-512*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *SHA-256, with Mask Generator MGF1 and its Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA-OAEP with AES-128-GCM (hybrid)**
    - *an RSA key, Cryptographic Algorithm AES*. Sent: Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key.
        - every configuration: server refuses Encrypt: General Failure: Unexpected server error: Unable to encrypt with RSA: algorithm not supported for encrypting: AES
- **ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 972
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 972
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 972
- **Salsa sealed box (X25519)**
    - *an X25519 pair*. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 979
### Algorithms: Sign and Signature Verify

- **RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-256 signature
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-384 signature
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-512 signature
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 860
- **Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- **Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 803
    - *with a Context String*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
        - KMIP 2.0, every transport: not in this version: Context String does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Context String does not exist in KMIP 2.1
### Algorithms: MAC and MAC Verify

- **HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- **HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- **HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- **HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- **AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
- **AES-GMAC**
    - *AES-256*. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
### Algorithms: Hash

- **SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_224" for HashingAlgorithm
- **SHA-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **SHA-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_384" for HashingAlgorithm
- **SHA-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- **SHA3-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_224" for HashingAlgorithm
- **SHA3-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_256" for HashingAlgorithm
- **SHA3-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_384" for HashingAlgorithm
- **SHA3-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_512" for HashingAlgorithm
### Algorithms: Derive Key

- **PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **HASH, SHA-256**
    - *the hash of the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: DeriveKey\|KeyAgreement (should start with 0x) at line 1 column 994
### Algorithms: key wrapping (Get, Export, Register, Import)

- **AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: unknown value "PKCS1v15" (ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyWrappingData/EncryptionKeyInformation/CryptographicParameters/PaddingMethod: unknown value "PKCS1v15")
- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 982
- **Salsa sealed box (X25519)**
    - *Get wrapped with a X25519 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 989
- **Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
### Attributes

- **Activation Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 761
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: Activation Date after Create (AES-256); Activate*. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *a date in the past at Create makes the key Active*. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 761
- **Alternative Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 892
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *true for a key created sensitive*. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
- **Application Specific Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 883
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
- **Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Comment**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 759
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Contact Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 769
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Cryptographic Parameters**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 848
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Cryptographic Usage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|WrapKey (should start with 0x) at line 1 column 682
- **Deactivation Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Description**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Digest**
    - *set by the server: Digest after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Digest).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Extractable**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
    - *set by the server: Extractable after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *a key that is not extractable is not returned*. Sent: Create (AES-256, Extractable false); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
- **Fresh**
    - *set by the server: Fresh after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Fresh).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *false once the key has been returned*. Sent: Create (AES-256); Get; Get Attributes (Fresh).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Initial Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Lease Time).
        - every configuration: server refuses Obtain Lease: Operation Not Supported: Operation not supported by this server: ObtainLease
- **Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 854
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: Link after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 853
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *true for a key created not extractable*. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
- **NIST Key Type**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
- **Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 756
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Object Type**
    - *set by the server: Object Type after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Add Attribute: Invalid Message: unknown variant \`PKCS_12FriendlyName\`, expected one of \`ActivationDate\`, \`AlternativeName\`, \`AlwaysSensitive\`, \`ApplicationSpecificInformation\`, \`ArchiveDate\`, \`AttributeIndex\`, \`CertificateAttributes\`, \`CertificateType\`, \`CertificateLength\`, \`Comment\`, \`CompromiseDate\`, \`CompromiseOccurrenceDate\`, \`ContactInformation\`, \`Critical\`, \`CryptographicAlgorithm\`, \`CryptographicDomainParameters\`, \`CryptographicLength\`, \`CryptographicParameters\`, \`CryptographicUsageMask\`, \`DeactivationDate\`, \`Description\`, \`Destroy
- **Process Start Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Protect Stop Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Protection Level**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 744
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Software\|OnSystem (should start with 0x) at line 1 column 683
- **Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 734
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 738
- **Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - KMIP 2.0, every transport: not in this version: Rotate Date does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - KMIP 2.0, every transport: not in this version: Rotate Generation does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
- **Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *not true on the key that was replaced*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of the first key.
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS: server refuses Create: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Add Attribute: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS: server refuses Add Attribute: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
- **Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
- **Sensitive**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Sensitive(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: Sensitive after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *a sensitive key is not returned in the clear*. Sent: Create (AES-256, Sensitive true); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
- **Short Unique Identifier**
    - *set by the server, as the library reads it*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
        - every configuration: wrong result: Get Attributes returns None
    - *set by the server, accepting a Text String where the standard has a Byte String*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **State**
    - *set by the server: State after Create (AES-256); Activate*. Sent: Create (AES-256); Activate; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Usage Limits**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 839
    - *the count goes down with use*. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt three times; Get Attributes (Usage Limits).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 836
- **Vendor Attribute**
    - *a vendor attribute, set with Create and read back*. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 913
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
### What each KMIP version defines

- **Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
## 19. Other checks that did not pass the standard way

Rows where the outcome is what the documentation says (not implemented, or not mentioned and refused) or the documentation does not cover, for the record of what was sent and what came back.

### Operations by KMIP version

- **Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Operation Not Supported: Operation not supported by this server: AdjustAttribute
- **Archive**
    - *an Active key*. Sent: Create; Archive.
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
- **Cancel**
    - *an unknown Asynchronous Correlation Value*. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: server refuses Cancel: Operation Not Supported: Operation not supported by this server: Cancel
- **Create Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- **Create Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
- **Create User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
- **Deactivate**
    - *an Active key*. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
        - KMIP 2.0, every transport: not in this version: Deactivate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivate does not exist in KMIP 2.1
- **Decapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
- **Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Operation Not Supported: Operation not supported by this server: DelegatedLogin
- **Encapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key; Get the new secret.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key; Get the new secret.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
- **Get Constraints**
    - *with no constraints set*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
        - every configuration: server refuses Get Usage Allocation: Operation Not Supported: Operation not supported by this server: GetUsageAllocation
- **Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Operation Not Supported: Interop is disabled
- **Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: Operation not supported by this server: Notify
- **Obliterate**
    - *a Pre-Active key*. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - KMIP 2.0, every transport: not in this version: Obliterate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Obliterate does not exist in KMIP 2.1
- **Obtain Lease**
    - *a key*. Sent: Create; Obtain Lease.
        - every configuration: server refuses Obtain Lease: Operation Not Supported: Operation not supported by this server: ObtainLease
- **PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: server refuses PKCS#11: Permission Denied: PKCS11 requires a configured Crypto Officer
- **Poll**
    - *an unknown Asynchronous Correlation Value*. Sent: Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: server refuses Poll: Operation Not Supported: Operation not supported by this server: Poll
- **Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - KMIP 2.0, every transport: not in this version: Operation Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Process: Operation Not Supported: Operation not supported by this server: Process
    - *a pending Create*. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, which must not answer Operation Pending.
        - KMIP 2.0, every transport: not in this version: Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: the server performed the request synchronously, with no Asynchronous Correlation Value
- **Put**
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Operation Not Supported: Operation not supported by this server: Put
- **Query**
    - *Query Credential Information*. Sent: Query with Query Credential Information.
        - KMIP 2.0, every transport: not in this version: Query Credential Information does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Query Credential Information does not exist in KMIP 2.1
- **Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - KMIP 2.0, every transport: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Query Asynchronous Requests: Operation Not Supported: Operation not supported by this server: QueryAsynchronousRequests
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll.
        - KMIP 2.0, every transport: not in this version: Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: the server performed the request synchronously, with no Asynchronous Correlation Value
- **Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Operation Not Supported: Operation not supported by this server: ReProvision
- **Recover**
    - *a key*. Sent: Create; Archive; Recover; Get.
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
- **Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Defaults: Operation Not Supported: Operation not supported by this server: SetDefaults
    - *Query Defaults Information returns them*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Defaults: Operation Not Supported: Operation not supported by this server: SetDefaults
- **Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Operation Not Supported: Operation not supported by this server: SetEndpointRole
### Messages: batches and the Asynchronous Indicator

- **Asynchronous Indicator: Mandatory**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - every configuration: wrong result: the server performed the request synchronously, with no Asynchronous Correlation Value
### Managed objects

- **User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
- **Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
- **Password Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- **Device Credential**
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- **One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- **Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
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
- **ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: Seed Private Key does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Seed Private Key does not exist in KMIP 2.1
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: server refuses Get: Key Compression Type Not Supported: Key Compression Type is not supported
### Algorithms: symmetric key generation (Create)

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
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: unsupported cryptographic algorithm: THREE_DES for a symmetric key
### Algorithms: Sign and Signature Verify

- **RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-1 signature
### Algorithms: MAC and MAC Verify

- **HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Bad Cryptographic Parameters: MAC: HMACMD5 is not an HMAC algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: Invalid Request: Cryptographic parameters are required or inferable from key's cryptographic algorithm or attributes
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
### Algorithms: Hash

- **MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
- **SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA1
- **SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512224
- **SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512256
- **RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: RIPEMD160
### Algorithms: Derive Key

- **ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: ENCRYPT
- **NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108C
- **NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108F
- **NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108DPI
- **AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: AWS_Signature_Version_4
### Algorithms: key wrapping (Get, Export, Register, Import)

- **Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information).
        - every configuration: server refuses Get: General Failure: Unexpected server error: unable to wrap key: wrapping key uid is missing
### Attributes

- **Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the private key.
        - KMIP 2.0, every transport: not in this version: Certify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Certify Counter does not exist in KMIP 2.1
- **Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - KMIP 2.0, every transport: not in this version: Credential Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Credential Link does not exist in KMIP 2.1
- **Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - KMIP 2.0, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.1
- **Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - KMIP 2.0, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.1
- **Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter).
        - KMIP 2.0, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.1
- **Group Link**
    - *set by the client when a key is created*. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
        - KMIP 2.0, every transport: not in this version: Group Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Group Link does not exist in KMIP 2.1
- **NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65); Get Attributes (NIST Security Category) of the private key.
        - KMIP 2.0, every transport: not in this version: NIST Security Category does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: NIST Security Category does not exist in KMIP 2.1
- **Object Class**
    - *User, for a key created without it*. Sent: Create (AES-256); Get Attributes (Object Class).
        - KMIP 2.0, every transport: not in this version: Object Class does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Object Class does not exist in KMIP 2.1
- **Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter).
        - KMIP 2.0, every transport: not in this version: Sign Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Sign Counter does not exist in KMIP 2.1
- **Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once; Get Attributes (Signature Verify Counter).
        - KMIP 2.0, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.1
### What each KMIP version defines

- **Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - KMIP 2.0, every transport: not in this version: Name Reference does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Name Reference does not exist in KMIP 2.1
## 20. Every check

One line per check: what was sent and, when the check noted something, what the server answered. "pass" without more means every configuration passed the standard way.

### Operations by KMIP version

- **Activate**
    - *a Pre-Active key*. Sent: Create; Activate; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
- **Add Attribute**
    - *a single-valued attribute not yet set*. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *another instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Operation Not Supported: Operation not supported by this server: AdjustAttribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **Archive**
    - *an Active key*. Sent: Create; Archive.
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Cancel**
    - *an unknown Asynchronous Correlation Value*. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: server refuses Cancel: Operation Not Supported: Operation not supported by this server: Cancel
- **Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get; parse the certificate.
        - every configuration: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 872
    - *a public key, subject in Cosmian's Certificate Attributes structure*. Sent: Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension tag); Get; parse the certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 872
        - noted: subject: [commonName = "\<name\>", countryName = "ES", organizationName = "KMIPKit interoperability"]
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; verify the signature with the issuer's certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 872
        - noted: subject: [countryName = "ES", organizationName = "KMIPKit interoperability", commonName = "\<name\>"]
    - *a PKCS#10 certificate request, signed by an authority of the server*. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - every configuration: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Check**
    - *Cryptographic Usage Mask*. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail or return the allowed mask).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - noted: Check (Sign) refused with Incompatible Cryptographic Usage Mask
- **Create**
    - *AES-256 symmetric key*. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
- **Create Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- **Create Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
- **Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **Create Split Key**
    - *a new key, XOR*. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 852
    - *an existing key, XOR*. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 872
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 876
- **Create User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
- **Deactivate**
    - *an Active key*. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
        - KMIP 2.0, every transport: not in this version: Deactivate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivate does not exist in KMIP 2.1
- **Decapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
- **Decrypt**
    - *AES-256-GCM, encrypted here*. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Operation Not Supported: Operation not supported by this server: DelegatedLogin
- **Delete Attribute**
    - *by Attribute Reference*. Sent: Create; Add Attribute (Comment); Delete Attribute (Attribute Reference: Comment); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *by Current Attribute*. Sent: Create with two Names; Delete Attribute (Current Attribute: one Name); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Derive Key**
    - *PBKDF2 with HMAC-SHA256*. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **Destroy**
    - *a Pre-Active key*. Sent: Create; Destroy; Get (must fail); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - noted: Get after Destroy: Object Destroyed
    - *an Active key is refused*. Sent: Create; Activate; Destroy (must fail).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - noted: refused with Wrong Key Lifecycle State
- **Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- **Encapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key; Get the new secret.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key; Get the new secret.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
- **Encrypt**
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Export**
    - *a symmetric key with its attributes, as the library reads it*. Sent: Register (AES-256); Activate; Export.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Export: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *a symmetric key with its attributes, accepting a Text String as Short Unique Identifier*. Sent: Register (AES-256); Activate; Export.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Get**
    - *a Deactivated key*. Sent: Create; Activate; Revoke (Cessation of Operation); Get.
        - every configuration: server refuses Get: Permission Denied: DENIED
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
    - *a Compromised key*. Sent: Create; Activate; Revoke (Key Compromise); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Get Attribute List**
    - *a symmetric key*. Sent: Create; Get Attribute List.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Length, Always Sensitive, Cryptographic Usage Mask, Digest, Extractable, Fresh, Initial Date, Last Change Date, Name, Never Extractable, Original Creation Date, Random Number Generator, Sensitive, State, Key Format Type, Short Unique Identifier
- **Get Attributes**
    - *named attributes*. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *all attributes, as the library reads them*. Sent: Create; Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - noted: attributes: Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Extractable, Fresh, Initial Date, Key Format Type, Last Change Date, Name, Never Extractable, Object Type, Original Creation Date, Random Number Generator, Sensitive, State, Unique Identifier
    - *all attributes, accepting a Text String as Short Unique Identifier*. Sent: Create; Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - noted: attributes: Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Extractable, Fresh, Initial Date, Key Format Type, Last Change Date, Name, Never Extractable, Object Type, Original Creation Date, Random Number Generator, Sensitive, Short Unique Identifier, State, Unique Identifier
- **Get Constraints**
    - *with no constraints set*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
        - every configuration: server refuses Get Usage Allocation: Operation Not Supported: Operation not supported by this server: GetUsageAllocation
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **Hash**
    - *SHA-256*. Sent: Hash (SHA-256); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Replace Existing*. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Import: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 777
        - noted: a second Import without Replace Existing: Object Already Exists
- **Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Operation Not Supported: Interop is disabled
- **Join Split Key**
    - *the threshold of the parts of an existing key, XOR*. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Locate**
    - *by Name*. Sent: Create with a Name; Locate (Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/TLS and TTLV/HTTPS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/TLS and TTLV/HTTPS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 853
    - *by several attributes*. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *Maximum Items and Offset Items*. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
        - noted: Located Items: None
    - *without Maximum Items: the server's own limit, and Offset Items past it*: pass. Sent: Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items.
        - noted: every object came back: 0
    - *by State*. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *by Activation Date*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 761
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 892
    - *by Application Specific Information*. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 883
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 759
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 769
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 848
    - *by Cryptographic Usage Mask*. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|WrapKey (should start with 0x) at line 1 column 682
    - *by Deactivation Date*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 854
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 756
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 744
    - *by Protection Period*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 741
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Software\|OnSystem (should start with 0x) at line 1 column 683
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 734
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 738
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 739
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Add Attribute: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS: server refuses Add Attribute: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - noted: the Rotate Name is the Unique Identifier of the object: a rule of the server
        - noted: the standard way: server refuses Create: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 873
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 736
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 839
    - *by Vendor Attribute*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 913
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
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **MAC Verify**
    - *HMAC-SHA256, computed here*. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **Modify Attribute**
    - *a single-valued attribute*. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *one instance of a multi-valued attribute*. Sent: Create with a Name; Modify Attribute (Current Attribute: the Name, New Attribute: another Name); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: Operation not supported by this server: Notify
- **Obliterate**
    - *a Pre-Active key*. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - KMIP 2.0, every transport: not in this version: Obliterate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Obliterate does not exist in KMIP 2.1
- **Obtain Lease**
    - *a key*. Sent: Create; Obtain Lease.
        - every configuration: server refuses Obtain Lease: Operation Not Supported: Operation not supported by this server: ObtainLease
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: server refuses PKCS#11: Permission Denied: PKCS11 requires a configured Crypto Officer
        - noted: the standard way: server refuses PKCS#11: Unknown Enumeration: Unknown enumeration value: "PKCS_11" for OperationEnumeration
- **Ping**
    - *plain*. Sent: Ping.
        - KMIP 2.0, every transport: not in this version: Operation Ping does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- **Poll**
    - *an unknown Asynchronous Correlation Value*. Sent: Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: server refuses Poll: Operation Not Supported: Operation not supported by this server: Poll
- **Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - KMIP 2.0, every transport: not in this version: Operation Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Process: Operation Not Supported: Operation not supported by this server: Process
    - *a pending Create*. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, which must not answer Operation Pending.
        - KMIP 2.0, every transport: not in this version: Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: the server performed the request synchronously, with no Asynchronous Correlation Value
        - noted: the standard way: server refuses Create (asynchronous): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 943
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
    - *Query Credential Information*. Sent: Query with Query Credential Information.
        - KMIP 2.0, every transport: not in this version: Query Credential Information does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Query Credential Information does not exist in KMIP 2.1
- **Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - KMIP 2.0, every transport: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Query Asynchronous Requests: Operation Not Supported: Operation not supported by this server: QueryAsynchronousRequests
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll.
        - KMIP 2.0, every transport: not in this version: Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: the server performed the request synchronously, with no Asynchronous Correlation Value
        - noted: the standard way: server refuses Create (asynchronous): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 943
- **RNG Retrieve**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **RNG Seed**
    - *32 bytes*: pass. Sent: RNG Seed (Data: 32 bytes).
        - noted: Data Length in the response: 32
- **Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Operation Not Supported: Operation not supported by this server: ReProvision
- **Re-certify**
    - *a certificate the server issued*. Sent: Certify; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: subject: [commonName = "\<name\>", countryName = "ES", organizationName = "KMIPKit interoperability"]
- **Re-key**
    - *an Active AES key*. Sent: Create; Activate; Re-key; Get the new key; Export the old key; Get Attributes (Link) of both.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - noted: State of the old key: Deactivated
    - *with an Offset*. Sent: Create; Activate; Re-key (Offset 3600); Get Attributes (State, Activation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
        - noted: State of the new key: Pre-Active
- **Re-key Key Pair**
    - *an Active RSA-2048 pair*. Sent: Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **Recover**
    - *a key*. Sent: Create; Archive; Recover; Get.
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Register**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Revoke**
    - *Cessation of Operation*. Sent: Create; Activate; Revoke (Cessation of Operation); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 868
    - *Key Compromise with a Compromise Occurrence Date*. Sent: Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Set Attribute**
    - *replace the value of an attribute*. Sent: Create; Set Attribute (Description) twice; Get Attributes (Description).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- **Set Constraints**
    - *a constraint every object of this suite satisfies, then none*. Sent: Set Constraints (Object Types: all eight); Get Constraints; Set Constraints (none); Get Constraints.
        - KMIP 2.0, every transport: not in this version: Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Constraints: Permission Denied: SetConstraints requires a configured Crypto Officer
- **Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Defaults: Operation Not Supported: Operation not supported by this server: SetDefaults
    - *Query Defaults Information returns them*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Defaults: Operation Not Supported: Operation not supported by this server: SetDefaults
- **Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Operation Not Supported: Operation not supported by this server: SetEndpointRole
- **Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **Validate**
    - *a certificate in the request*. Sent: Validate (Certificate: self-signed, made here).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Validate: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: Validity Indicator: Valid
    - *a certificate on the server*. Sent: Certify; Validate (Unique Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: Validity Indicator: Valid
### Messages: batches and the Asynchronous Indicator

- **Batch: several operations in one message**
    - *Create, Create and Query*. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create (1st): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 945
- **Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 945
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 945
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
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 944
        - noted: the server's answer: Success
- **Asynchronous Indicator: Optional**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 942
        - noted: the server's answer: Success
- **Asynchronous Indicator: Mandatory**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - every configuration: wrong result: the server performed the request synchronously, with no Asynchronous Correlation Value
        - noted: the server's answer: Success
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 943
### Connection: TLS and the network

- **TLS 1.2**
    - *nothing newer offered*: pass. Sent: Query (Server Information), offering TLS 1.2 at most.
- **TLS 1.3**
    - *nothing older accepted*: pass. Sent: Query (Server Information), accepting TLS 1.3 only.
- **IPv6**: nothing tried.
### Managed objects

- **Certificate**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Certificate Request**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Symmetric Key**
    - *Create and Get*. Sent: Create (Symmetric Key, AES-256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *Register and Get*. Sent: Register (Symmetric Key, Raw); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Public Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
    - *Register and Get*. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **Private Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
    - *Register and Get*. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **Split Key**
    - *Get a part that Create Split Key made*. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
        - every configuration: server refuses Get: Sensitive: DENIED
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *Register and Get*. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : SplitKey
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 680
- **Secret Data**
    - *Register and Get*. Sent: Register (Secret Data, Password, Raw); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 606
- **Opaque Object**
    - *Register and Get*. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: no enumeration names are known for this tag; write "Unknown" in hexadecimal (ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType: no enumeration names are known for this tag; write "Unknown" in hexadecimal)
- **PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: unknown value "OpenPgpSecretKey" (ResponseMessage/BatchItem/ResponsePayload/PGPKey/KeyBlock/KeyFormatType: unknown value "OpenPgpSecretKey")
        - noted: PGP Key Version 4, key block format 0x88800007
    - *Register a key block made here*: pass. Sent: Register (PGP Key, version 4, Raw key block with arbitrary bytes).
        - noted: refused as not an OpenPGP key: General Failure: failed to parse OpenPGP certificate: not enough bytes in buffer: armor header
- **User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
- **Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
- **Password Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- **Device Credential**
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- **One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- **Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
### Base objects

- **Attribute**
    - *a vendor attribute, set with Create and read back*. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **Credential**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 32 bytes
    - *Username and Password in the request header*: pass. Sent: Query with a Credential (Username and Password).
    - *Device in the request header*: pass. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
- **Key Block**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Key Value**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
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
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Data Length**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **MAC Data**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **Nonce**
    - *IV/Counter/Nonce given by the client*. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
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
    - *AES-GCM with additional data*. Sent: Register (AES-256); Encrypt (AES, GCM, Additional Data); open with OpenSSL; Decrypt with other Additional Data (must fail).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: Decrypt with other additional data: Cryptographic Failure
- **Authenticated Encryption Tag**
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
### Transparent key structures

- **Symmetric Key**
    - *Register in this structure, Get in it and in Raw*. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Get a key the server generated*. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **DSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- **DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - every configuration: server refuses Get: General Failure: Unexpected server error: Private Keys of type: Id(116), are not supported
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **RSA Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Cryptographic Failure: Unsupported key format type: TransparentDHPrivateKey, for a Transparent EC private key
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: KeyAgreement (should start with 0x) at line 1 column 679
- **DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Cryptographic Failure: Unsupported key format type: TransparentDHPublicKey, for transforming a PublicKey to openssl
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: KeyAgreement (should start with 0x) at line 1 column 678
- **EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
### Key format types

- **Symmetric Key: Raw**
    - *the default format of Get*. Sent: Create (AES-256); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *Get and Export asking for the format*. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Get a key the server generated*. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Symmetric Key: Opaque**
    - *Get asking for the format*. Sent: Create (AES-256); Get (Key Format Type Opaque).
        - every configuration: server refuses Get: Key Format Type Not Supported: export: unsupported requested Key Format Type for a symmetric key: Some(Opaque)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Secret Data: Raw**
    - *the default format of Get*. Sent: Register (Secret Data, Raw); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **Secret Data: Opaque**
    - *Register in the format and Get*: pass. Sent: Register (Secret Data, Opaque key block); Get.
        - noted: returned as Opaque
- **RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- **RSA Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- **RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: export: unsupported Key Format Type: X509
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **EC Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
- **EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
- **EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
- **EC Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: export: unsupported Key Format Type: X509
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
- **DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- **DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - every configuration: server refuses Get: General Failure: Unexpected server error: Private Keys of type: Id(116), are not supported
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- **Certificate: X.509**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier.
        - every configuration: server refuses Signature Verify: Invalid Object Type: SignatureVerify: key \<id\> is not usable for this operation: Invalid_Object_Type
        - noted: the standard way: server refuses Signature Verify: Invalid Object Type: SignatureVerify: key \<id\> is not usable for this operation: Invalid_Object_Type
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 547
- **Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
        - noted: links of the private key: [Link(Link { link_type: Pkcs12CertificateLink, linked_object: Id("\<name\>") })]
    - *Import with the password in the link, as Cosmian documents*. Sent: Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is the password itself); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Import: Unknown Enumeration: Unknown enumeration value: "PKCS_12PasswordLink" for LinkType
- **ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: Seed Private Key does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Seed Private Key does not exist in KMIP 2.1
- **Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: server refuses Get: Key Compression Type Not Supported: Key Compression Type is not supported
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
### Algorithms: symmetric key generation (Create)

- **AES-128**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **AES-192**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **AES-256**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **ChaCha20-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 687
- **ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 695
- **HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 694
- **HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA384**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: unknown value "THREE_DES" (ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyValue/Attributes/CryptographicAlgorithm: unknown value "THREE_DES")
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 683
- **Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: Camellia is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 687
- **ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: ARIA is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 683
- **SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: SM4 is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: Twofish is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 686
- **Secret Data (Create)**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 606
### Algorithms: key pairs (Create Key Pair)

- **RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 972
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 971
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: wrong result: the public key is Id(1034) on None
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 855
- **EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
- **EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 973
- **EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: Generation of Key Pair for curve: BRAINPOOLP256R1, is not supported
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 979
- **X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 979
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 977
- **X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 977
- **Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 860
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 979
- **Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- **DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: The creation of a keypair for algorithm: DSA is not supported
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: The creation of a keypair for algorithm: DH is not supported
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- **ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 804
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 803
- **SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 811
### Algorithms and modes: Encrypt and Decrypt

- **AES-GCM**
    - *AES-128*. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-192*. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-CBC (PKCS#5 padding)**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-128*. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-CBC (no padding)**
    - *AES-256, Padding Method None*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-ECB**
    - *AES-256, Padding Method None*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256, PKCS5*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-CTR**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CTR
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CFB
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-OFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: OFB
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CCM
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES-GCM-SIV**
    - *AES-256, Cosmian's Block Cipher Mode 0x80000002*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode 0x80000002, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: not compared with OpenSSL: only the round trip through the server is checked
- **AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- **ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 697
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 689
- **ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Invalid Request: Encrypt: invalid IV/nonce length: expected 8 bytes for Chacha20, got 12
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 689
    - *an 8-byte nonce (the original ChaCha20)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 689
- **3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: unsupported cryptographic algorithm: THREE_DES for a symmetric key
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 685
- **RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-256*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-384*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-512*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *SHA-256, with Mask Generator MGF1 and its Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA-OAEP with AES-128-GCM (hybrid)**
    - *an RSA key, Cryptographic Algorithm AES*. Sent: Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key.
        - every configuration: server refuses Encrypt: General Failure: Unexpected server error: Unable to encrypt with RSA: algorithm not supported for encrypting: AES
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 972
        - noted: 81 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 972
        - noted: 97 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 972
        - noted: 115 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
- **Salsa sealed box (X25519)**
    - *an X25519 pair*. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 979
        - noted: 80 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
### Algorithms: Sign and Signature Verify

- **RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-1 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-256 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-384 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-512 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 860
        - noted: a signature of 64 bytes
- **Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
        - noted: a signature of 114 bytes
- **Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 803
        - noted: a signature of 3309 bytes
    - *with a Context String*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
        - KMIP 2.0, every transport: not in this version: Context String does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Context String does not exist in KMIP 2.1
### Algorithms: MAC and MAC Verify

- **HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Bad Cryptographic Parameters: MAC: HMACMD5 is not an HMAC algorithm
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 695
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: Invalid Request: Cryptographic parameters are required or inferable from key's cryptographic algorithm or attributes
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 695
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 695
- **HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- **HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- **HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- **HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- **HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- **HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- **AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
- **AES-GMAC**
    - *AES-256*. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
### Algorithms: Hash

- **MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
- **SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA1
        - noted: the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_1" for HashingAlgorithm
- **SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_224" for HashingAlgorithm
- **SHA-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- **SHA-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_384" for HashingAlgorithm
- **SHA-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- **SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512224
        - noted: the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512_224" for HashingAlgorithm
- **SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512256
        - noted: the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512_256" for HashingAlgorithm
- **SHA3-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_224" for HashingAlgorithm
- **SHA3-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_256" for HashingAlgorithm
- **SHA3-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_384" for HashingAlgorithm
- **SHA3-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_512" for HashingAlgorithm
- **RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: RIPEMD160
        - noted: the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "RIPEMD_160" for HashingAlgorithm
### Algorithms: Derive Key

- **PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- **HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **HASH, SHA-256**
    - *the hash of the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: ENCRYPT
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108C
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108F
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108DPI
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- **Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: DeriveKey\|KeyAgreement (should start with 0x) at line 1 column 994
- **AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: AWS_Signature_Version_4
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
### Algorithms: key wrapping (Get, Export, Register, Import)

- **AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
        - noted: no IV/Counter/Nonce in Key Wrapping Data: the wrapped key is IV \|\| ciphertext \|\| tag
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
        - noted: no IV/Counter/Nonce in Key Wrapping Data: the wrapped key is IV \|\| ciphertext \|\| tag
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- **RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: unknown value "PKCS1v15" (ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyWrappingData/EncryptionKeyInformation/CryptographicParameters/PaddingMethod: unknown value "PKCS1v15")
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- **ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 982
- **Salsa sealed box (X25519)**
    - *Get wrapped with a X25519 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 989
- **Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
        - noted: Encoding Option in the response: Some(TtlvEncoding)
        - noted: the unwrapped data is a TTLV-encoded Key Value
- **Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information).
        - every configuration: server refuses Get: General Failure: Unexpected server error: unable to wrap key: wrapping key uid is missing
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
### Attributes

- **Activation Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 761
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: Activation Date after Create (AES-256); Activate*. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: ActivationDate(1797061804)
        - noted: the server's value: ActivationDate(1797061811)
        - noted: the server's value: ActivationDate(1797061822)
        - noted: the server's value: ActivationDate(1797061829)
        - noted: the server's value: ActivationDate(1797061836)
        - noted: the server's value: ActivationDate(1797061848)
    - *a date in the past at Create makes the key Active*. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 761
- **Alternative Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 892
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: AlwaysSensitive(false)
    - *true for a key created sensitive*. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
- **Application Specific Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 883
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- **Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: the server's value: CertificateLength(810)
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: the server's value: CertificateLength(841)
- **Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: the server's value: CertificateType(X509)
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: the server's value: CertificateType(X509)
- **Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the private key.
        - KMIP 2.0, every transport: not in this version: Certify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Certify Counter does not exist in KMIP 2.1
- **Comment**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 759
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: CompromiseDate(1797061805)
        - noted: the server's value: CompromiseDate(1797061812)
        - noted: the server's value: CompromiseDate(1797061823)
        - noted: the server's value: CompromiseDate(1797061830)
        - noted: the server's value: CompromiseDate(1797061838)
        - noted: the server's value: CompromiseDate(1797061849)
- **Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: CompromiseOccurrenceDate(1700000000)
- **Contact Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 769
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - KMIP 2.0, every transport: not in this version: Credential Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Credential Link does not exist in KMIP 2.1
- **Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: CryptographicAlgorithm(Aes)
- **Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
        - noted: the server's value: CryptographicDomainParameters(CryptographicDomainParameters { qlength: Some(256), recommended_curve: Some(P256) })
- **Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: CryptographicLength(256)
- **Cryptographic Parameters**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 848
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Cryptographic Usage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|WrapKey (should start with 0x) at line 1 column 682
- **Deactivation Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: DeactivationDate(1797061805)
        - noted: the server's value: DeactivationDate(1797061812)
        - noted: the server's value: DeactivationDate(1797061823)
        - noted: the server's value: DeactivationDate(1797061830)
        - noted: the server's value: DeactivationDate(1797061838)
        - noted: the server's value: DeactivationDate(1797061849)
- **Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - KMIP 2.0, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.1
- **Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - KMIP 2.0, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.1
- **Description**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: DestroyDate(1797061805)
        - noted: the server's value: DestroyDate(1797061812)
        - noted: the server's value: DestroyDate(1797061823)
        - noted: the server's value: DestroyDate(1797061830)
        - noted: the server's value: DestroyDate(1797061838)
        - noted: the server's value: DestroyDate(1797061849)
- **Digest**
    - *set by the server: Digest after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Digest).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([25, 105, 85, 200, 126, 142, 162, 148, 99, 242, 241, 223, 18, 40, 200, 94, 121, 160, 141, 106, 110, 34, 177, 32, 229, 161, 250, 116, 104, 28, 127, 213]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([117, 185, 112, 219, 227, 183, 93, 223, 253, 165, 219, 155, 236, 128, 61, 228, 178, 151, 180, 230, 204, 53, 153, 234, 253, 2, 181, 210, 15, 166, 240, 2]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([186, 170, 105, 205, 113, 149, 252, 140, 36, 62, 194, 134, 169, 17, 212, 55, 130, 243, 198, 118, 254, 162, 144, 41, 13, 128, 155, 179, 197, 157, 137, 13]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([114, 233, 238, 106, 230, 123, 33, 41, 171, 253, 57, 102, 227, 26, 42, 155, 28, 81, 21, 183, 204, 12, 123, 212, 15, 208, 253, 248, 104, 251, 44, 116]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([142, 233, 205, 191, 136, 165, 82, 219, 247, 142, 142, 32, 124, 209, 80, 149, 7, 78, 42, 245, 221, 245, 198, 201, 137, 203, 91, 239, 112, 160, 246, 179]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([91, 244, 157, 25, 179, 43, 33, 71, 117, 35, 98, 102, 53, 38, 74, 221, 157, 107, 56, 13, 64, 232, 89, 184, 192, 200, 142, 240, 115, 201, 201, 244]), key_format_type: Some(Raw) })
- **Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter).
        - KMIP 2.0, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.1
- **Extractable**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
    - *set by the server: Extractable after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: Extractable(true)
    - *a key that is not extractable is not returned*. Sent: Create (AES-256, Extractable false); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
        - noted: Get is refused with Not Extractable
- **Fresh**
    - *set by the server: Fresh after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Fresh).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: Fresh(true)
    - *false once the key has been returned*. Sent: Create (AES-256); Get; Get Attributes (Fresh).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Group Link**
    - *set by the client when a key is created*. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
        - KMIP 2.0, every transport: not in this version: Group Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Group Link does not exist in KMIP 2.1
- **Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Initial Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: InitialDate(1797061805)
        - noted: the server's value: InitialDate(1797061812)
        - noted: the server's value: InitialDate(1797061823)
        - noted: the server's value: InitialDate(1797061830)
        - noted: the server's value: InitialDate(1797061838)
        - noted: the server's value: InitialDate(1797061849)
- **Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: KeyFormatType(Raw)
- **Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: the server's value: KeyValueLocation(KeyValueLocation { value: "kmipkit-interop-elsewhere", location_type: UninterpretedTextString })
- **Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: the server's value: KeyValuePresent(false)
- **Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: LastChangeDate(1797061805)
        - noted: the server's value: LastChangeDate(1797061812)
        - noted: the server's value: LastChangeDate(1797061823)
        - noted: the server's value: LastChangeDate(1797061830)
        - noted: the server's value: LastChangeDate(1797061838)
        - noted: the server's value: LastChangeDate(1797061849)
- **Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Lease Time).
        - every configuration: server refuses Obtain Lease: Operation Not Supported: Operation not supported by this server: ObtainLease
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 854
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: Link after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: the server's value: Link(Link { link_type: CertificateLink, linked_object: Id("\<id\>") })
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 969
        - noted: the server's value: Link(Link { link_type: PublicKeyLink, linked_object: Id("\<id\>") })
- **Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 853
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: NeverExtractable(false)
    - *true for a key created not extractable*. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
- **NIST Key Type**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
- **NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65); Get Attributes (NIST Security Category) of the private key.
        - KMIP 2.0, every transport: not in this version: NIST Security Category does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: NIST Security Category does not exist in KMIP 2.1
- **Object Class**
    - *User, for a key created without it*. Sent: Create (AES-256); Get Attributes (Object Class).
        - KMIP 2.0, every transport: not in this version: Object Class does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Object Class does not exist in KMIP 2.1
- **Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 756
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Object Type**
    - *set by the server: Object Type after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: ObjectType(SymmetricKey)
- **Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: OriginalCreationDate(1797061805)
        - noted: the server's value: OriginalCreationDate(1797061812)
        - noted: the server's value: OriginalCreationDate(1797061823)
        - noted: the server's value: OriginalCreationDate(1797061830)
        - noted: the server's value: OriginalCreationDate(1797061838)
        - noted: the server's value: OriginalCreationDate(1797061849)
- **PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Add Attribute: Invalid Message: unknown variant \`PKCS_12FriendlyName\`, expected one of \`ActivationDate\`, \`AlternativeName\`, \`AlwaysSensitive\`, \`ApplicationSpecificInformation\`, \`ArchiveDate\`, \`AttributeIndex\`, \`CertificateAttributes\`, \`CertificateType\`, \`CertificateLength\`, \`Comment\`, \`CompromiseDate\`, \`CompromiseOccurrenceDate\`, \`ContactInformation\`, \`Critical\`, \`CryptographicAlgorithm\`, \`CryptographicDomainParameters\`, \`CryptographicLength\`, \`CryptographicParameters\`, \`CryptographicUsageMask\`, \`DeactivationDate\`, \`Description\`, \`Destroy
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Process Start Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Protect Stop Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Protection Level**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 744
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Protection Period) (Protection Period must be a Interval, found a Long Integer)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 741
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Protection Period) (Protection Period must be a Interval, found a Long Integer)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Software\|OnSystem (should start with 0x) at line 1 column 683
- **Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 734
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: RandomNumberGenerator(RngParameters { rng_algorithm: Drbg, cryptographic_algorithm: Some(Aes), cryptographic_length: Some(256), hashing_algorithm: None, drbg_algorithm: Some(Ctr), recommended_curve: None, fips186_variation: None, prediction_resistance: Some(false) })
- **Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: RevocationReason(RevocationReason { code: KeyCompromise, message: Some("kmipkit interoperability test") })
- **Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 738
- **Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - KMIP 2.0, every transport: not in this version: Rotate Date does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: RotateDate(1797061830)
        - noted: the server's value: RotateDate(1797061838)
        - noted: the server's value: RotateDate(1797061849)
- **Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - KMIP 2.0, every transport: not in this version: Rotate Generation does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: RotateGeneration(1)
- **Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Rotate Interval) (Rotate Interval must be a Interval, found a Long Integer)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 739
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Rotate Interval) (Rotate Interval must be a Interval, found a Long Integer)
- **Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: RotateLatest(true)
    - *not true on the key that was replaced*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of the first key.
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the replaced key has the attribute
- **Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS: server refuses Create: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 873
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Add Attribute: Invalid Message: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - KMIP 2.1 over JSON/HTTPS: server refuses Add Attribute: Invalid Message: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
        - noted: the Rotate Name is the Unique Identifier of the object: a rule of the server
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - noted: the standard way: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 757
- **Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Rotate Offset) (Rotate Offset must be a Interval, found a Long Integer)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 736
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Rotate Offset) (Rotate Offset must be a Interval, found a Long Integer)
- **Sensitive**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Sensitive(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server: Sensitive after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: Sensitive(false)
    - *a sensitive key is not returned in the clear*. Sent: Create (AES-256, Sensitive true); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
        - noted: Get is refused with Sensitive
- **Short Unique Identifier**
    - *set by the server, as the library reads it*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
        - every configuration: wrong result: Get Attributes returns None
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *set by the server, accepting a Text String where the standard has a Byte String*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: 64 bytes: "07afa1591bb3e9af2f5886f88b4cb1286d24633a78a59f68d622a4fcfc91f0c0"
        - noted: 64 bytes: "afc17f6017c840cc0e7823c6188c9ddba88910fd4b90efa1c3f45b9d45d26753"
        - noted: 64 bytes: "6540aa198e31df6f4a767616e79c838a3ce74cef080c56b6693329b35e5de7eb"
        - noted: 64 bytes: "f8b1e877ed8c9d63c6fa94944f3f8221eb5a28a056ea36bf5a2a72907b8a5a4c"
        - noted: 64 bytes: "b290cf97207ef80410be7c2b33a7a595195f7a9466f71deb06d20af99a9c9cbd"
        - noted: 64 bytes: "e56149ef13cd4865abee3d7e800cd9633f6ec99ca24cb48da1e6ca4ac8bc2096"
- **Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter).
        - KMIP 2.0, every transport: not in this version: Sign Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Sign Counter does not exist in KMIP 2.1
- **Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once; Get Attributes (Signature Verify Counter).
        - KMIP 2.0, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.1
- **State**
    - *set by the server: State after Create (AES-256); Activate*. Sent: Create (AES-256); Activate; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: State(Active)
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: State(Destroyed)
- **Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: the server's value: UniqueIdentifier(Id("\<id\>"))
- **Usage Limits**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 839
    - *the count goes down with use*. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt three times; Get Attributes (Usage Limits).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 836
        - noted: after three uses: Some(UsageLimits(UsageLimits { total: 2, count: Some(0), unit: Object }))
- **Vendor Attribute**
    - *a vendor attribute, set with Create and read back*. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 913
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- **X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- **X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
### What each KMIP version defines

- **Query Operations: only operations of the version**
    - *the answer in this version*: pass. Sent: Query (Query Operations).
        - noted: 39 operations listed
        - noted: 42 operations listed
- **Query Objects: only object types of the version**
    - *the answer in this version*: pass. Sent: Query (Query Objects).
        - noted: 8 object types listed
- **Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: could not be read: Short Unique Identifier
        - noted: 18 attributes read
- **Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- **Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- **Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - KMIP 2.0, every transport: not in this version: Name Reference does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Name Reference does not exist in KMIP 2.1
