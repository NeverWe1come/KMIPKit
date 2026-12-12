# KMIP server: KMIP interoperability results

> **Generated file.** Written by `kmipkit-verify` (`verifications/rust`), with KMIPKit 0.3.0, on 2026-12-12 07:28 UTC. Do not edit it: run the verification again.

| | |
|---|---|
| Server (from *Query*) |  , vendor identification `Utimaco Inc.` |
| KMIP versions the server offers (*Discover Versions*) | 3.0, 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0 |
| Configurations run | 2.0 TTLV/TLS; 2.1 TTLV/TLS; 3.0 TTLV/TLS |
| Transports | TTLV/TLS (port 5696) |
| Claims compared against | Utimaco ESKM 8.54.9: *ESKM User Guide*, Document No. 2021-0046, document version 8.54.0, read on 2026-12-12 |

To run it again (plus the options that say how to authenticate: `--ca`, `--cert`, `--key`...):

```bash
cargo run -p kmipkit-verify -- --host 192.168.1.200 --transports ttlv-tls --versions 2.0,2.1,3.0 --name utimaco-eskm-8.54.9 --claims verifications/claims/utimaco-eskm-8.54.9.claims
```

## Summary

A *check* is one thing tried in one configuration (KMIP version, transport and encoding). Its outcome is one of: **pass** (the server did it and the result was verified, with KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not pass that way, and passed with KMIPKit's options to adapt to a server turned on); **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit could not write the request or read the response); **wrong result** (everything was exchanged, and the result is not what it must be); **not in this version** (KMIPKit says the request does not exist in that KMIP version, so nothing was sent); **transport error**.

Every check is tried **the standard way** first. If it does not pass, it is tried again, from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values written as numbers in JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` (masks written as their numbers instead of the names of their bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as KMIP defines them, which are kept apart). Passing either way counts as compatible, and the outcome says which; a check fails only if both ways fail, and then the outcome shown is that of the flexible way, the furthest the check got, with the standard way's failure as a note ("the standard way: ...") when it was another.

| Configuration | Checks | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Not in this version | Transport error |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 582 | 367 | 0 | 134 | 2 | 16 | 62 | 1 |
| 2.1 TTLV/TLS | 582 | 389 | 0 | 134 | 2 | 19 | 37 | 1 |
| 3.0 TTLV/TLS | 582 | 384 | 0 | 163 | 2 | 23 | 9 | 1 |
| **Total** | 1746 | 1140 | 0 | 431 | 6 | 58 | 108 | 3 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both.

### How to read the tables

- **Claimed**: what the server's documentation says. ✅ supported, ❌ not implemented, N/A not defined in that KMIP version, — not mentioned. An empty cell: the documentation that was transcribed does not cover that KMIP version or that table, and nothing is compared.
- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over every transport; in brackets, how many of them only the flexible way.
- **≠**: what was measured is not what is claimed (or works without being documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

Claims from: User Guide, table 165 (operations by the KMIP version that brings them).

| Operation | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Activate | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Add Attribute | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Adjust Attribute | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Archive | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Cancel | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Certify | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 | ≠ |
| Check | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Create | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Create Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/5 |  |
| Create Group | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Create Key Pair | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Create Split Key | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 1/5 | 1/5 | 1/5 | ≠ |
| Create User | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Deactivate | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Decapsulate | — | — |  | N/A | N/A | ❌ | – | – | 0/2 |  |
| Decrypt | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Delegated Login | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Delete Attribute | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 | ≠ |
| Derive Key | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Destroy | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Discover Versions | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Encapsulate | — | — |  | N/A | N/A | ❌ | – | – | 0/2 |  |
| Encrypt | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Export | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Get | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |
| Get Attribute List | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Get Attributes | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |
| Get Constraints | N/A | ✅ |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 |  |
| Get Usage Allocation | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Hash | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Import | ✅ | ✅ |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 | ≠ |
| Interop | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Join Split Key | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 2/4 | 2/4 | 2/4 | ≠ |
| Locate | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 26/29 | 30/33 | 28/31 | ≠ |
| Log | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Login | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Logout | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| MAC | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| MAC Verify | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Modify Attribute | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Notify | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Obliterate | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Obtain Lease | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| PKCS#11 | N/A | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 | ≠ |
| Ping | N/A | ✅ |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 |  |
| Poll | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Process | N/A | ✅ |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 |  |
| Put | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Query | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 11/12 | 11/12 | 12/13 | ≠ |
| Query Asynchronous Requests | N/A | ✅ |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 |  |
| RNG Retrieve | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RNG Seed | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Re-Provision | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Re-certify | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Re-key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Re-key Key Pair | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Recover | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Register | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Revoke | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Set Attribute | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Set Constraints | N/A | ✅ |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 |  |
| Set Defaults | N/A | ✅ |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 |  |
| Set Endpoint Role | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Sign | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Signature Verify | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Validate | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |

- **Certify**: Off by default: it needs a Local CA chosen in the KMIP server settings and the Certify permission of the group.
- **Create Split Key**: The guide does not say that only an existing key can be split.
- **Locate**: Returns 100 items by default (10 to 1000), at most 1000 (up to 10000).
- **Re-certify**: Off by default, as Certify.

## 2. Messages: batches and the Asynchronous Indicator

Claims from: User Guide: the KMIP log records each operation of a batch; Cancel, Poll, Query Asynchronous Requests and Process are documented.

| Feature | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Batch: several operations in one message | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Batch: ID Placeholder | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 1/1 | ≠ |
| Batch Error Continuation Option: Stop (and the default) | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 | ≠ |
| Batch Error Continuation Option: Continue | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Batch Error Continuation Option: Undo | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Asynchronous Indicator: Prohibited | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Asynchronous Indicator: Optional | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Asynchronous Indicator: Mandatory | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |

## 3. Connection: TLS and the network

Claims from: User Guide, the settings of the KMIP server (`kmip ssl protocol`).

| Connection | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| TLS 1.2 | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| TLS 1.3 | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| IPv6 | ✅ | ✅ |  | · | · | · | – | – | – |  |

- **TLS 1.2**: TLS 1.0 and 1.1 can be turned on too; KMIP allows neither, and KMIPKit offers neither.
- **TLS 1.3**: Not mentioned.

## 4. Managed objects

Claims from: User Guide, table 166.

| Managed object | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Certificate | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Certificate Request | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Symmetric Key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Public Key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Private Key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Split Key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Secret Data | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Opaque Object | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| PGP Key | N/A | N/A |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 | ≠ |
| User | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Group | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Password Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Device Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| One Time Password Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Hashed Password Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |

## 5. Base objects

Claims from: User Guide, authentication.

| Base object | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Attribute | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Credential | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 2/4 | 2/4 | 2/4 | ≠ |
| Key Block | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Key Value | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Key Wrapping Data | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Key Wrapping Specification | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Server Information | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Extension Information | — | — |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 | ≠ |
| Data | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Data Length | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Signature Data | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| MAC Data | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Nonce | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Correlation Value | — | — |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 | ≠ |
| Init Indicator | — | — |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 | ≠ |
| Final Indicator | — | — |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 | ≠ |
| RNG Parameters | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Profile Information | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Validation Information | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Capability Information | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| Authenticated Encryption Additional Data | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Authenticated Encryption Tag | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |

- **Credential**: Username and Password, and Device. Query needs no authentication.

## 6. Transparent key structures

| Structure | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Symmetric Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| DSA Private Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| DSA Public Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RSA Private Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| RSA Public Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| DH Private Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| DH Public Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| EC Private Key |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  |
| EC Public Key |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  |

## 7. Key format types

| Object: Key Format Type | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Symmetric Key: Raw |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Symmetric Key: Transparent Symmetric Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Symmetric Key: Opaque |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Secret Data: Raw |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Secret Data: Opaque |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RSA Private Key: PKCS#1 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 2/3 | 2/3 | 2/3 |  |
| RSA Private Key: PKCS#8 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| RSA Private Key: Transparent RSA Private Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| RSA Public Key: PKCS#1 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 2/3 | 2/3 | 2/3 |  |
| RSA Public Key: PKCS#8 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| RSA Public Key: Transparent RSA Public Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| RSA Public Key: X.509 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| EC Private Key: Transparent EC Private Key |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| EC Private Key: PKCS#8 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| EC Private Key: ECPrivateKey |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  |
| EC Public Key: Transparent EC Public Key |  |  |  | ⚠️ | ⚠️ | ⚠️ | 2/3 | 2/3 | 2/3 |  |
| EC Public Key: PKCS#8 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  |
| EC Public Key: X.509 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| DSA Private Key: Transparent DSA Private Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| DSA Public Key: Transparent DSA Public Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Certificate: X.509 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  |
| Certificate Request: PKCS#10 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Private Key: PKCS#12 |  |  |  | ❌ | ❌ | N/A | 0/1 | 0/1 | – |  |
| ML-KEM Private Key: Seed Private Key |  |  |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Key Compression Type: EC Public Key Type Uncompressed |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |

## 8. Algorithms: symmetric key generation (Create)

| Key | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES-128 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| AES-192 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| AES-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| AES-512 (for XTS) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| ChaCha20-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| ChaCha20-Poly1305-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| HMAC-SHA1 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| HMAC-SHA224 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| HMAC-SHA256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| HMAC-SHA384 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| HMAC-SHA512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| HMAC-SHA3-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| HMAC-SHA3-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| 3DES-168 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Camellia-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| ARIA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SM4-128 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Twofish-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Secret Data (Create) |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |

## 9. Algorithms: key pairs (Create Key Pair)

| Key pair | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| RSA-1024 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| RSA-2048 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RSA-3072 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RSA-4096 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| EC P-192 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| EC P-224 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| EC P-256 |  |  |  | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  |
| EC P-384 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| EC P-521 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| EC secp256k1 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| EC brainpoolP256r1 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| X25519 |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  |
| X448 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Ed25519 |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  |
| Ed448 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| DSA-2048 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| DH-2048 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| ML-KEM-768 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/2 |  |
| ML-DSA-65 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/2 |  |
| SLH-DSA-SHA2-128s |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/2 |  |

## 10. Algorithms and modes: Encrypt and Decrypt

| Algorithm | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES-GCM |  |  |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |
| AES-CBC (PKCS#5 padding) |  |  |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |
| AES-CBC (no padding) |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| AES-ECB |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| AES-CTR |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| AES-CFB |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| AES-OFB |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| AES-CCM |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| AES-XTS |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  |
| AES-GCM-SIV |  |  |  | · | · | · | – | – | – |  |
| AES Key Wrap (RFC 3394) as a mode of Encrypt |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| ChaCha20-Poly1305 |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  |
| ChaCha20 |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  |
| 3DES-CBC |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| RSA-OAEP |  |  |  | ✅ | ✅ | ✅ | 5/5 | 5/5 | 5/5 |  |
| RSA PKCS#1 v1.5 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RSA-OAEP with AES-128-GCM (hybrid) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| ECIES (NIST curves) |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  |
| Salsa sealed box (X25519) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |

## 11. Algorithms: Sign and Signature Verify

| Algorithm | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| RSASSA-PSS, SHA-256 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  |
| RSASSA-PSS, SHA-384 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RSASSA-PSS, SHA-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RSA PKCS#1 v1.5, SHA-1 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| RSA PKCS#1 v1.5, SHA-256 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| RSA PKCS#1 v1.5, SHA-384 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| RSA PKCS#1 v1.5, SHA-512 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| ECDSA P-256, SHA-256 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 2/3 | 2/3 | 2/3 |  |
| ECDSA P-384, SHA-384 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| ECDSA P-521, SHA-512 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| ECDSA secp256k1, SHA-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Ed25519 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Ed448 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Digested Data (RSASSA-PSS, SHA-256) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Digested Data (ECDSA P-256, SHA-256) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| ML-DSA-65 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/3 |  |

## 12. Algorithms: MAC and MAC Verify

| Algorithm | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| HMAC-MD5 |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  |
| HMAC-SHA1 |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  |
| HMAC-SHA224 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| HMAC-SHA256 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| HMAC-SHA384 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| HMAC-SHA512 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| HMAC-SHA3-224 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| HMAC-SHA3-256 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| HMAC-SHA3-384 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| HMAC-SHA3-512 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  |
| AES-CMAC |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  |
| AES-GMAC |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |

## 13. Algorithms: Hash

| Algorithm | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| MD5 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| SHA-1 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SHA-224 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SHA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SHA-384 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SHA-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SHA-512/224 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| SHA-512/256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| SHA3-224 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SHA3-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SHA3-384 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| SHA3-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| RIPEMD-160 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |

## 14. Algorithms: Derive Key

| Method | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| PBKDF2, SHA-1 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| PBKDF2, SHA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| PBKDF2, SHA-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| HKDF, SHA-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| HKDF, SHA-512 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| HASH, SHA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| HMAC, SHA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| ENCRYPT |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| NIST 800-108-C |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| NIST 800-108-F |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| NIST 800-108-DPI |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Asymmetric Key |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| AWS Signature Version 4 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |

## 15. Algorithms: key wrapping (Get, Export, Register, Import)

| Scheme | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| AES Key Wrap (RFC 3394) |  |  |  | ⚠️ | ⚠️ | ⚠️ | 3/4 | 3/4 | 3/4 |  |
| AES Key Wrap with Padding (RFC 5649) |  |  |  | ⚠️ | ⚠️ | ⚠️ | 3/4 | 3/4 | 3/4 |  |
| AES-GCM |  |  |  | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  |
| RSA-OAEP |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  |
| RSA PKCS#1 v1.5 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| ECIES (NIST curves) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Salsa sealed box (X25519) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Encoding Option: TTLV Encoding |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Wrapping Method: MAC/sign |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |

## 16. Attributes

Claims from: User Guide, table 43 (KMIP Attributes) and section 3.3.2.

| Attribute | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Activation Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |
| Alternative Name | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Always Sensitive | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Application Specific Information | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Archive Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Certificate Attributes | — | — |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 | ≠ |
| Certificate Length | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Certificate Type | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Certify Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Comment | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Compromise Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Compromise Occurrence Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Contact Information | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Credential Link | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Cryptographic Algorithm | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Cryptographic Domain Parameters | ✅ | ✅ |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 | ≠ |
| Cryptographic Length | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Cryptographic Parameters | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Cryptographic Usage Mask | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Deactivation Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |
| Deactivation Reason | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Decrypt Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Description | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Destroy Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Digest | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Digital Signature Algorithm | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Encrypt Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Extractable | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |
| Fresh | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Group Link | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Initial Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Key Format Type | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Key Value Location | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Key Value Present | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Last Change Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Lease Time | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Link | ✅ | ✅ |  | ⚠️ | ⚠️ | ❌ | 2/4 | 2/4 | 0/1 | ≠ |
| Name | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Never Extractable | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| NIST Key Type | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |
| NIST Security Category | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Object Class | — | — |  | N/A | N/A | ✅ | – | – | 1/1 |  |
| Object Group | ✅ | ✅ |  | ✅ | ✅ | N/A | 2/2 | 2/2 | – |  |
| Object Type | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Opaque Data Type | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Original Creation Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| PKCS#12 Friendly Name | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Process Start Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Protect Stop Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Protection Level | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 | ≠ |
| Protection Period | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 | ≠ |
| Protection Storage Mask | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Quantum Safe | — | — |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 | ≠ |
| Random Number Generator | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Revocation Reason | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Rotate Automatic | N/A | — |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 | ≠ |
| Rotate Date | N/A | — |  | N/A | ❌ | ❌ | – | 0/1 | 0/1 |  |
| Rotate Generation | N/A | — |  | N/A | ❌ | ❌ | – | 0/1 | 0/1 |  |
| Rotate Interval | N/A | — |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 | ≠ |
| Rotate Latest | N/A | — |  | N/A | ⚠️ | ⚠️ | – | 1/2 | 1/2 | ≠ |
| Rotate Name | N/A | — |  | N/A | ✅ | ✅ | – | 3/3 | 3/3 | ≠ |
| Rotate Offset | N/A | — |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 | ≠ |
| Sensitive | ✅ | ✅ |  | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |
| Short Unique Identifier | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 | ≠ |
| Sign Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| Signature Verify Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  |
| State | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Unique Identifier | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Usage Limits | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| Vendor Attribute | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |
| X.509 Certificate Identifier | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| X.509 Certificate Issuer | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |
| X.509 Certificate Subject | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |

- **Vendor Attribute**: Stored, not interpreted.

## 17. What each KMIP version defines

| Rule | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 | |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Query Operations: only operations of the version |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Query Objects: only object types of the version |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Get Attributes: every attribute as the version defines it |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  |
| Unique Identifier: a Name Reference (3.0) |  |  |  | N/A | N/A | ❌ | – | – | 0/1 |  |

## 18. Rows where measured and claimed differ

### Operations by KMIP version

- **Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get; parse the certificate.
        - every configuration: server refuses Certify: Permission Denied: DENIED
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; verify the signature with the issuer's certificate.
        - every configuration: server refuses Certify: Permission Denied: DENIED
- **Create Split Key**
    - *a new key, XOR*. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: NO_BYTES
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: NO_BYTES
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_GF2_16
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_PRIME_FIELD
- **Delete Attribute**
    - *by Current Attribute*. Sent: Create with two Names; Delete Attribute (Current Attribute: one Name); Get Attributes.
        - every configuration: server refuses Delete Attribute: Item Not Found: NOT_FOUND
- **Derive Key**
    - *PBKDF2 with HMAC-SHA256*: pass. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
- **Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - every configuration: wrong result: Import stored the object as \<id\> instead of \<name\>
    - *Replace Existing*. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - every configuration: wrong result: Import over an existing identifier without Replace Existing succeeded
- **Interop**
    - *Begin*: pass. Sent: Interop (Begin, an identifier).
- **Join Split Key**
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_GF2_16
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_PRIME_FIELD
- **Locate**
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Protection Storage Unavailable: KERR4048:ProtectionStorageMask:Unavailable
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: General Failure: KERR4049:QuantumSafe:Unavailable
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
- **Log**
    - *a message*: pass. Sent: Log with a Log Message.
- **Login**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 36 bytes
- **Logout**
    - *the ticket stops working*: pass. Sent: Login; Logout (Ticket); Query with the Ticket as a Credential (must fail).
        - noted: after Logout the ticket is refused with Invalid Ticket
- **Notify**
    - *sent by the client*: pass. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
- **PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: server refuses PKCS#11: Feature Not Supported: NOT_SUPPORTED
- **Put**
    - *sent by the client*: pass. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
- **Query**
    - *Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *Query Credential Information*. Sent: Query with Query Credential Information.
        - KMIP 2.0, every transport: not in this version: Query Credential Information does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Query Credential Information does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- **Set Attribute**
    - *replace the value of an attribute*: pass. Sent: Create; Set Attribute (Description) twice; Get Attributes (Description).
### Messages: batches and the Asynchronous Indicator

- **Batch: ID Placeholder**
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: KMIP 3.0 requires the Unique Identifier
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
        - noted: the server's answer: Operation Pending
- **Asynchronous Indicator: Mandatory**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - noted: the server's answer: Operation Pending
### Managed objects

- **PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - every configuration: server refuses Create: Feature Not Supported: OBJECT_TYPE must be SYMMETRIC_KEY or SECRET_DATA
### Base objects

- **Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
- **Credential**
    - *Username and Password in the request header*. Sent: Query with a Credential (Username and Password).
        - every configuration: server refuses Query: Permission Denied: DENIED
    - *Device in the request header*. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
        - every configuration: server refuses Query: Permission Denied: DENIED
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
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, PGP Key, Certificate Request
        - noted: vendor: Some("Utimaco Inc.")
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping, Obliterate, Deactivate, Create User, Create Group, Create Credential
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, Certificate Request, Device Credential, Group, User, Hashed Password Credential, Password Credential, One Time Password Credential
- **Extension Information**
    - *returned by Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
- **Data**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- **Data Length**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*: pass. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
- **MAC Data**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- **Nonce**
    - *IV/Counter/Nonce given by the client*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
- **Correlation Value**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **Init Indicator**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **Final Indicator**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **RNG Parameters**
    - *returned by Query RNGs*: pass. Sent: Query with Query RNGs.
- **Profile Information**
    - *returned by Query Profiles*: pass. Sent: Query with Query Profiles.
- **Capability Information**
    - *returned by Query Capabilities*: pass. Sent: Query with Query Capabilities.
- **Authenticated Encryption Tag**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
### Attributes

- **Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - noted: the server's value: CertificateIssuerCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
- **Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *set by the server: Link after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **NIST Key Type**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
- **Protection Level**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Protection Period**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - every configuration: server refuses Create: General Failure: KERR4049:QuantumSafe:Unavailable
- **Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
    - *not true on the key that was replaced*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of the first key.
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Short Unique Identifier**
    - *set by the server, as the library reads it*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
    - *set by the server, accepting a Text String where the standard has a Byte String*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - noted: 32 bytes: "\\u{6}�sh�\\n��\\u{11}�A\\u{14}������мƟ��\\u{8}\`Y�\\u{1}U�"
        - noted: 32 bytes: "5�o\\u{7}�FlHYqo\\u{5}\\u{15}\\u{17}E�w#7�'�U�#�U5�v�"
        - noted: 32 bytes: "��u���\|仌��b\\u{c}+\\u{16}���\\u{605}��{\\u{15}�c�=��\\""
## 19. Other checks that did not pass the standard way

Rows where the outcome is what the documentation says (not implemented, or not mentioned and refused) or the documentation does not cover, for the record of what was sent and what came back.

### Operations by KMIP version

- **Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Permission Denied: DENIED
- **Create Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Create Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- **Create User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Deactivate**
    - *an Active key*. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
        - KMIP 2.0, every transport: not in this version: Deactivate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Deactivate: Permission Denied: DENIED
- **Decapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Encapsulate: Feature Not Supported: NOT_SUPPORTED
- **Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Permission Denied: RIGHTS:0:0:0:Operation_Get:
- **Encapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key; Get the new secret.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key; Get the new secret.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Encapsulate: Feature Not Supported: NOT_SUPPORTED
- **Get Constraints**
    - *with no constraints set*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Obliterate**
    - *a Pre-Active key*. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - KMIP 2.0, every transport: not in this version: Obliterate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Obliterate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Obliterate: Permission Denied: DENIED
- **Ping**
    - *plain*. Sent: Ping.
        - KMIP 2.0, every transport: not in this version: Operation Ping does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - KMIP 2.0, every transport: not in this version: Operation Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *a pending Create*. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, which must not answer Operation Pending.
        - KMIP 2.0, every transport: not in this version: Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - KMIP 2.0, every transport: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll.
        - KMIP 2.0, every transport: not in this version: Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Feature Not Supported: NOT_SUPPORTED
- **Set Constraints**
    - *a constraint every object of this suite satisfies, then none*. Sent: Set Constraints (Object Types: all eight); Get Constraints; Set Constraints (none); Get Constraints.
        - KMIP 2.0, every transport: not in this version: Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *Query Defaults Information returns them*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Permission Denied: DENIED
### Connection: TLS and the network

- **TLS 1.3**
    - *nothing older accepted*. Sent: Query (Server Information), accepting TLS 1.3 only.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (tlsv1 alert protocol version)
### Managed objects

- **User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- **Password Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Device Credential**
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
### Base objects

- **Validation Information**
    - *returned by Query Validations*. Sent: Query with Query Validations.
        - every configuration: wrong result: the response has no Validation Information
- **Authenticated Encryption Additional Data**
    - *AES-GCM with additional data*. Sent: Register (AES-256); Encrypt (AES, GCM, Additional Data); open with OpenSSL; Decrypt with other Additional Data (must fail).
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
### Transparent key structures

- **EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Register: General Failure: KERR4042:PARAM_PUB_KEY
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
### Key format types

- **RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected PKCS#1
- **RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected PKCS#1
- **EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Register: General Failure: KERR4042:PARAM_PUB_KEY
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected Transparent EC Private Key
- **EC Private Key: ECPrivateKey**
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - every configuration: server refuses Register: General Failure: FAILED
- **EC Public Key: Transparent EC Public Key**
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected Transparent EC Public Key
- **EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Get: General Failure: KERR4042:INVALID-KEY_FORMAT
- **Certificate: X.509**
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier.
        - every configuration: server refuses Signature Verify: General Failure: BAD_DATA
- **Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Import: Feature Not Supported: NOT_SUPPORTED
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
- **ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: Seed Private Key does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Seed Private Key does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: wrong result: the point is not a compressed P-256 point
### Algorithms: symmetric key generation (Create)

- **AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: General Failure: KERR4003:CryptographicLength Invalid
- **ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: NOT_SUPPORTED
- **HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- **3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- **Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- **Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
### Algorithms: key pairs (Create Key Pair)

- **RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: GENERATE_FAILED
- **EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: GENERATE_FAILED
- **EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: KERR4035:EVP_PKEY_keygen
- **EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: KERR4035:EVP_PKEY_keygen
- **X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- **X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- **Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
- **Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED448
- **DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:DSA
- **DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:DH
- **ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- **SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
### Algorithms and modes: Encrypt and Decrypt

- **AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- **AES-OFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- **AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- **AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: KERR4003:CryptographicLength Invalid
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- **AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
- **AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
- **ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: FAILED
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: FAILED
- **ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Cryptographic Failure: CRYPTO
    - *an 8-byte nonce (the original ChaCha20)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Cryptographic Failure: CRYPTO
- **3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- **RSA-OAEP with AES-128-GCM (hybrid)**
    - *an RSA key, Cryptographic Algorithm AES*. Sent: Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key.
        - every configuration: wrong result: no Data
- **ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **Salsa sealed box (X25519)**
    - *an X25519 pair*. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
### Algorithms: Sign and Signature Verify

- **RSASSA-PSS, SHA-256**
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Feature Not Supported: NOT_SUPPORTED
- **RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Cryptographic Failure: CRYPTO
- **ECDSA P-256, SHA-256**
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Feature Not Supported: NOT_SUPPORTED
- **ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Register: General Failure: FAILED
- **Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
- **Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED448
- **Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- **Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *with a Context String*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
        - KMIP 2.0, every transport: not in this version: Context String does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Context String does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
### Algorithms: MAC and MAC Verify

- **HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- **HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- **HMAC-SHA224**
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA256**
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA384**
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA512**
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA3-224**
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA3-256**
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA3-384**
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA3-512**
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
- **AES-GMAC**
    - *AES-256*. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Feature Not Supported: NOT_SUPPORTED
### Algorithms: Hash

- **MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- **SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- **SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- **RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
### Algorithms: Derive Key

- **HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- **AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
### Algorithms: key wrapping (Get, Export, Register, Import)

- **AES Key Wrap (RFC 3394)**
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
- **AES Key Wrap with Padding (RFC 5649)**
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
- **AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Feature Not Supported: NOT_SUPPORTED
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Export: Feature Not Supported: NOT_SUPPORTED
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Feature Not Supported: NOT_SUPPORTED
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Feature Not Supported: NOT_SUPPORTED
- **RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - every configuration: server refuses Register: Feature Not Supported: NOT_SUPPORTED
- **RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
- **ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **Salsa sealed box (X25519)**
    - *Get wrapped with a X25519 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- **Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information).
        - every configuration: server refuses Get: Feature Not Supported: NOT_SUPPORTED
### Attributes

- **Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the private key.
        - KMIP 2.0, every transport: not in this version: Certify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Certify Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- **Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - KMIP 2.0, every transport: not in this version: Credential Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Credential Link does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - KMIP 2.0, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Deactivate: Permission Denied: DENIED
- **Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - KMIP 2.0, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- **Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter).
        - KMIP 2.0, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- **Group Link**
    - *set by the client when a key is created*. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
        - KMIP 2.0, every transport: not in this version: Group Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Group Link does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- **NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65); Get Attributes (NIST Security Category) of the private key.
        - KMIP 2.0, every transport: not in this version: NIST Security Category does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: NIST Security Category does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- **Object Class**
    - *User, for a key created without it*. Sent: Create (AES-256); Get Attributes (Object Class).
        - KMIP 2.0, every transport: not in this version: Object Class does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Object Class does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- **Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
- **Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
        - every configuration: server refuses Create: Protection Storage Unavailable: KERR4048:ProtectionStorageMask:Unavailable
- **Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - KMIP 2.0, every transport: not in this version: Rotate Date does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
- **Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - KMIP 2.0, every transport: not in this version: Rotate Generation does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
- **Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter).
        - KMIP 2.0, every transport: not in this version: Sign Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Sign Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- **Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once; Get Attributes (Signature Verify Counter).
        - KMIP 2.0, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
### What each KMIP version defines

- **Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create: Permission Denied: DENIED
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- **Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - KMIP 2.0, every transport: not in this version: Name Reference does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Name Reference does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Get: Object Not Found: OBJECT_NOT_FOUND
## 20. Every check

One line per check: what was sent and, when the check noted something, what the server answered. "pass" without more means every configuration passed the standard way.

### Operations by KMIP version

- **Activate**
    - *a Pre-Active key*: pass. Sent: Create; Activate; Get Attributes (State).
- **Add Attribute**
    - *a single-valued attribute not yet set*: pass. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
    - *another instance of a multi-valued attribute*: pass. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
- **Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Permission Denied: DENIED
- **Archive**
    - *an Active key*: pass. Sent: Create; Archive.
- **Cancel**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
- **Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get; parse the certificate.
        - every configuration: server refuses Certify: Permission Denied: DENIED
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; verify the signature with the issuer's certificate.
        - every configuration: server refuses Certify: Permission Denied: DENIED
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an authority of the server*: pass. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - noted: subject: [countryName = "ES", organizationName = "KMIPKit interoperability", commonName = "\<name\>"]
        - noted: issuer: [countryName = "US", stateOrProvinceName = "CA", localityName = "Campbell", organizationName = "Organization", organizationalUnitName = "Information Security", commonName = "KMIPKit Test CA", emailAddress = "infosec@organization.com"]
- **Check**
    - *Cryptographic Usage Mask*: pass. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail or return the allowed mask).
        - noted: Check (Sign) refused with Incompatible Cryptographic Usage Mask
- **Create**
    - *AES-256 symmetric key*: pass. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
- **Create Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Create Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- **Create Key Pair**
    - *RSA-2048*: pass. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
- **Create Split Key**
    - *a new key, XOR*. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: NO_BYTES
    - *an existing key, XOR*: pass. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: NO_BYTES
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_GF2_16
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_PRIME_FIELD
- **Create User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Deactivate**
    - *an Active key*. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
        - KMIP 2.0, every transport: not in this version: Deactivate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Deactivate: Permission Denied: DENIED
- **Decapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Encapsulate: Feature Not Supported: NOT_SUPPORTED
- **Decrypt**
    - *AES-256-GCM, encrypted here*: pass. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
- **Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Permission Denied: RIGHTS:0:0:0:Operation_Get:
- **Delete Attribute**
    - *by Attribute Reference*: pass. Sent: Create; Add Attribute (Comment); Delete Attribute (Attribute Reference: Comment); Get Attributes.
    - *by Current Attribute*. Sent: Create with two Names; Delete Attribute (Current Attribute: one Name); Get Attributes.
        - every configuration: server refuses Delete Attribute: Item Not Found: NOT_FOUND
- **Derive Key**
    - *PBKDF2 with HMAC-SHA256*: pass. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
- **Destroy**
    - *a Pre-Active key*: pass. Sent: Create; Destroy; Get (must fail); Get Attributes (State).
        - noted: Get after Destroy: Object Destroyed
    - *an Active key is refused*: pass. Sent: Create; Activate; Destroy (must fail).
        - noted: refused with Wrong Key Lifecycle State
- **Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 3.0, 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- **Encapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key; Get the new secret.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key; Get the new secret.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Encapsulate: Feature Not Supported: NOT_SUPPORTED
- **Encrypt**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- **Export**
    - *a symmetric key with its attributes, as the library reads it*: pass. Sent: Register (AES-256); Activate; Export.
    - *a symmetric key with its attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Register (AES-256); Activate; Export.
- **Get**
    - *a Deactivated key*: pass. Sent: Create; Activate; Revoke (Cessation of Operation); Get.
    - *a Compromised key*: pass. Sent: Create; Activate; Revoke (Key Compromise); Get.
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- **Get Attribute List**
    - *a symmetric key*: pass. Sent: Create; Get Attribute List.
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, y:OWNER
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Object Class, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, y:OWNER
- **Get Attributes**
    - *named attributes*: pass. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
    - *all attributes, as the library reads them*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, Attribute
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Object Class, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, Attribute
    - *all attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, Attribute
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Object Class, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, Attribute
- **Get Constraints**
    - *with no constraints set*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Get Usage Allocation**
    - *a key with Usage Limits*: pass. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
- **Hash**
    - *SHA-256*: pass. Sent: Hash (SHA-256); compare with OpenSSL.
- **Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - every configuration: wrong result: Import stored the object as \<id\> instead of \<name\>
        - noted: the standard way: wrong result: Import stored the object as \<id\> instead of \<name\>
    - *Replace Existing*. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - every configuration: wrong result: Import over an existing identifier without Replace Existing succeeded
- **Interop**
    - *Begin*: pass. Sent: Interop (Begin, an identifier).
- **Join Split Key**
    - *the threshold of the parts of an existing key, XOR*: pass. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*: pass. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_GF2_16
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_PRIME_FIELD
- **Locate**
    - *by Name*: pass. Sent: Create with a Name; Locate (Name).
    - *by several attributes*: pass. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length).
    - *Maximum Items and Offset Items*: pass. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - noted: Located Items: None
    - *without Maximum Items: the server's own limit, and Offset Items past it*: pass. Sent: Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items.
        - noted: 100 identifiers, without Located Items: a limit of the server cannot be seen
    - *by State*: pass. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
    - *by Activation Date*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
    - *by Alternative Name*: pass. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
    - *by Application Specific Information*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
    - *by Comment*: pass. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
    - *by Contact Information*: pass. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
    - *by Cryptographic Parameters*: pass. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
    - *by Cryptographic Usage Mask*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
    - *by Deactivation Date*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
    - *by Description*: pass. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
    - *by Extractable*: pass. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *by NIST Key Type*: pass. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
    - *by PKCS#12 Friendly Name*: pass. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
    - *by Process Start Date*: pass. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
    - *by Protect Stop Date*: pass. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
    - *by Protection Level*: pass. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
    - *by Protection Period*: pass. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Protection Storage Unavailable: KERR4048:ProtectionStorageMask:Unavailable
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: General Failure: KERR4049:QuantumSafe:Unavailable
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Sensitive*: pass. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Vendor Attribute*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Create another without it; Locate (the attribute).
- **Log**
    - *a message*: pass. Sent: Log with a Log Message.
- **Login**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 36 bytes
- **Logout**
    - *the ticket stops working*: pass. Sent: Login; Logout (Ticket); Query with the Ticket as a Credential (must fail).
        - noted: after Logout the ticket is refused with Invalid Ticket
- **MAC**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- **MAC Verify**
    - *HMAC-SHA256, computed here*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
- **Modify Attribute**
    - *a single-valued attribute*: pass. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
    - *one instance of a multi-valued attribute*: pass. Sent: Create with a Name; Modify Attribute (Current Attribute: the Name, New Attribute: another Name); Get Attributes.
- **Notify**
    - *sent by the client*: pass. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
- **Obliterate**
    - *a Pre-Active key*. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - KMIP 2.0, every transport: not in this version: Obliterate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Obliterate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Obliterate: Permission Denied: DENIED
- **Obtain Lease**
    - *a key*: pass. Sent: Create; Obtain Lease.
- **PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: server refuses PKCS#11: Feature Not Supported: NOT_SUPPORTED
- **Ping**
    - *plain*. Sent: Ping.
        - KMIP 2.0, every transport: not in this version: Operation Ping does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Poll**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
- **Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - KMIP 2.0, every transport: not in this version: Operation Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
        - noted: the server says the value is not one of its own, as KMIP has it say
    - *a pending Create*. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, which must not answer Operation Pending.
        - KMIP 2.0, every transport: not in this version: Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Put**
    - *sent by the client*: pass. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
- **Query**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, PGP Key, Certificate Request
        - noted: vendor: Some("Utimaco Inc.")
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping, Obliterate, Deactivate, Create User, Create Group, Create Credential
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, Certificate Request, Device Credential, Group, User, Hashed Password Credential, Password Credential, One Time Password Credential
    - *Query Application Namespaces*: pass. Sent: Query with Query Application Namespaces.
    - *Query Extension List*: pass. Sent: Query with Query Extension List.
    - *Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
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
        - KMIP 3.0, every transport: pass
- **Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - KMIP 2.0, every transport: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll.
        - KMIP 2.0, every transport: not in this version: Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **RNG Retrieve**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **RNG Seed**
    - *32 bytes*: pass. Sent: RNG Seed (Data: 32 bytes).
        - noted: Data Length in the response: 32
- **Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Feature Not Supported: NOT_SUPPORTED
- **Re-certify**
    - *a certificate the server issued*: pass. Sent: Certify; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get; Get Attributes (Link).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server renews the certificate with its request sent again
        - noted: subject: [countryName = "ES", organizationName = "KMIPKit interoperability", commonName = "\<name\>"]
- **Re-key**
    - *an Active AES key*: pass. Sent: Create; Activate; Re-key; Get the new key; Export the old key; Get Attributes (Link) of both.
        - noted: State of the old key: Active
    - *with an Offset*: pass. Sent: Create; Activate; Re-key (Offset 3600); Get Attributes (State, Activation Date).
        - noted: State of the new key: Pre-Active
- **Re-key Key Pair**
    - *an Active RSA-2048 pair*: pass. Sent: Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys.
- **Recover**
    - *a key*: pass. Sent: Create; Archive; Recover; Get.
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
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *Query Defaults Information returns them*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Permission Denied: DENIED
- **Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*: pass. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
- **Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*: pass. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
- **Validate**
    - *a certificate in the request*: pass. Sent: Validate (Certificate: self-signed, made here).
        - noted: Validity Indicator: Invalid
        - noted: the server does not hold valid a self-signed certificate it does not know, which KMIP leaves to its policy: the certificate sent is one the server issued, read with Get
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: Validity Indicator: Valid
    - *a certificate on the server*: pass. Sent: Certify; Validate (Unique Identifier).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: Validity Indicator: Valid
### Messages: batches and the Asynchronous Indicator

- **Batch: several operations in one message**
    - *Create, Create and Query*: pass. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
- **Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*: pass. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: KMIP 3.0 requires the Unique Identifier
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
        - noted: the server's answer: Operation Pending
- **Asynchronous Indicator: Mandatory**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - noted: the server's answer: Operation Pending
### Connection: TLS and the network

- **TLS 1.2**
    - *nothing newer offered*: pass. Sent: Query (Server Information), offering TLS 1.2 at most.
- **TLS 1.3**
    - *nothing older accepted*. Sent: Query (Server Information), accepting TLS 1.3 only.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (tlsv1 alert protocol version)
- **IPv6**: nothing tried.
### Managed objects

- **Certificate**
    - *Register and Get*: pass. Sent: Register (Certificate, X.509 DER); Get.
- **Certificate Request**
    - *Register and Get*: pass. Sent: Register (Certificate Request, PKCS#10 DER); Get.
- **Symmetric Key**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES-256); Get.
    - *Register and Get*: pass. Sent: Register (Symmetric Key, Raw); Get.
- **Public Key**
    - *Create Key Pair and Get*: pass. Sent: Create Key Pair (RSA 2048); Get the private key.
    - *Register and Get*: pass. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get.
- **Private Key**
    - *Create Key Pair and Get*: pass. Sent: Create Key Pair (RSA 2048); Get the private key.
    - *Register and Get*: pass. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
- **Split Key**
    - *Get a part that Create Split Key made*: pass. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
    - *Register and Get*: pass. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
- **Secret Data**
    - *Register and Get*: pass. Sent: Register (Secret Data, Password, Raw); Get.
    - *Create and Get*: pass. Sent: Create (Secret Data, Cryptographic Length 256); Get.
- **Opaque Object**
    - *Register and Get*: pass. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
- **PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - every configuration: server refuses Create: Feature Not Supported: OBJECT_TYPE must be SYMMETRIC_KEY or SECRET_DATA
    - *Register a key block made here*: pass. Sent: Register (PGP Key, version 4, Raw key block with arbitrary bytes).
- **User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- **Password Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Device Credential**
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
### Base objects

- **Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
- **Credential**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 36 bytes
    - *Username and Password in the request header*. Sent: Query with a Credential (Username and Password).
        - every configuration: server refuses Query: Permission Denied: DENIED
    - *Device in the request header*. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
        - every configuration: server refuses Query: Permission Denied: DENIED
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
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
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, PGP Key, Certificate Request
        - noted: vendor: Some("Utimaco Inc.")
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping, Obliterate, Deactivate, Create User, Create Group, Create Credential
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, Certificate Request, Device Credential, Group, User, Hashed Password Credential, Password Credential, One Time Password Credential
- **Extension Information**
    - *returned by Query Extension List*: pass. Sent: Query with Query Extension List.
    - *returned by Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
- **Data**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- **Data Length**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*: pass. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
- **MAC Data**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- **Nonce**
    - *IV/Counter/Nonce given by the client*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
- **Correlation Value**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **Init Indicator**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **Final Indicator**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- **RNG Parameters**
    - *returned by Query RNGs*: pass. Sent: Query with Query RNGs.
- **Profile Information**
    - *returned by Query Profiles*: pass. Sent: Query with Query Profiles.
- **Validation Information**
    - *returned by Query Validations*. Sent: Query with Query Validations.
        - every configuration: wrong result: the response has no Validation Information
- **Capability Information**
    - *returned by Query Capabilities*: pass. Sent: Query with Query Capabilities.
- **Authenticated Encryption Additional Data**
    - *AES-GCM with additional data*. Sent: Register (AES-256); Encrypt (AES, GCM, Additional Data); open with OpenSSL; Decrypt with other Additional Data (must fail).
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
- **Authenticated Encryption Tag**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
### Transparent key structures

- **Symmetric Key**
    - *Register in this structure, Get in it and in Raw*: pass. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
    - *Get a key the server generated*: pass. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
- **DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- **DSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
- **RSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
    - *Get a key the server generated*: pass. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
- **RSA Public Key**
    - *Get a key the server generated*: pass. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
- **DH Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
- **DH Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
- **EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Register: General Failure: KERR4042:PARAM_PUB_KEY
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
### Key format types

- **Symmetric Key: Raw**
    - *the default format of Get*: pass. Sent: Create (AES-256); Get without Key Format Type.
    - *Get and Export asking for the format*: pass. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
- **Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*: pass. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
    - *Get a key the server generated*: pass. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
- **Symmetric Key: Opaque**
    - *Get asking for the format*: pass. Sent: Create (AES-256); Get (Key Format Type Opaque).
- **Secret Data: Raw**
    - *the default format of Get*: pass. Sent: Register (Secret Data, Raw); Get without Key Format Type.
- **Secret Data: Opaque**
    - *Register in the format and Get*: pass. Sent: Register (Secret Data, Opaque key block); Get.
        - noted: returned as Opaque
- **RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected PKCS#1
    - *Get and Export asking for the format*: pass. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#1); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8).
- **RSA Private Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8).
- **RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
    - *Get and Export asking for the format*: pass. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
- **RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected PKCS#1
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (PKCS#8).
- **RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
- **RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
- **RSA Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
- **EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Register: General Failure: KERR4042:PARAM_PUB_KEY
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected Transparent EC Private Key
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
- **EC Private Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
- **EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - every configuration: server refuses Register: General Failure: FAILED
- **EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected Transparent EC Public Key
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
- **EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Get: General Failure: KERR4042:INVALID-KEY_FORMAT
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
- **EC Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (Transparent EC Public Key).
- **DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- **DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
- **Certificate: X.509**
    - *Register and Get*: pass. Sent: Register (Certificate, X.509 DER); Get.
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier.
        - every configuration: server refuses Signature Verify: General Failure: BAD_DATA
- **Certificate Request: PKCS#10**
    - *Register and Get*: pass. Sent: Register (Certificate Request, PKCS#10 DER); Get.
- **Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Import: Feature Not Supported: NOT_SUPPORTED
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
- **ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: Seed Private Key does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Seed Private Key does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- **Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*: pass. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: wrong result: the point is not a compressed P-256 point
### Algorithms: symmetric key generation (Create)

- **AES-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-192**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: General Failure: KERR4003:CryptographicLength Invalid
- **ChaCha20-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: NOT_SUPPORTED
- **HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- **HMAC-SHA224**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA384**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA512**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA3-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA3-512**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- **Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- **ARIA-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **SM4-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- **Secret Data (Create)**
    - *Create and Get*: pass. Sent: Create (Secret Data, Cryptographic Length 256); Get.
### Algorithms: key pairs (Create Key Pair)

- **RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: GENERATE_FAILED
- **RSA-2048**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
- **RSA-3072**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
- **RSA-4096**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
- **EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: GENERATE_FAILED
- **EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: KERR4035:EVP_PKEY_keygen
- **EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: KERR4035:EVP_PKEY_keygen
- **X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- **X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- **Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
- **Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED448
- **DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:DSA
- **DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:DH
- **ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- **SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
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
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- **AES-OFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- **AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- **AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: KERR4003:CryptographicLength Invalid
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- **AES-GCM-SIV**: nothing tried.
- **AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
- **AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
- **ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: FAILED
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: FAILED
- **ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Cryptographic Failure: CRYPTO
    - *an 8-byte nonce (the original ChaCha20)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Cryptographic Failure: CRYPTO
- **3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- **RSA-OAEP**
    - *Hashing Algorithm SHA-1*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-256*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-384*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-512*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *SHA-256, with Mask Generator MGF1 and its Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
- **RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
- **RSA-OAEP with AES-128-GCM (hybrid)**
    - *an RSA key, Cryptographic Algorithm AES*. Sent: Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key.
        - every configuration: wrong result: no Data
- **ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **Salsa sealed box (X25519)**
    - *an X25519 pair*. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
### Algorithms: Sign and Signature Verify

- **RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Feature Not Supported: NOT_SUPPORTED
- **RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Cryptographic Failure: CRYPTO
- **RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm ECDSA with SHA256*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Feature Not Supported: NOT_SUPPORTED
- **ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm ECDSA with SHA384*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm ECDSA with SHA512*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Register: General Failure: FAILED
- **Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
- **Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED448
- **Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- **Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *with a Context String*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
        - KMIP 2.0, every transport: not in this version: Context String does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Context String does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
### Algorithms: MAC and MAC Verify

- **HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- **HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- **HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- **AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
- **AES-GMAC**
    - *AES-256*. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Feature Not Supported: NOT_SUPPORTED
### Algorithms: Hash

- **MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- **SHA-1**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-224**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-256**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-384**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-512**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- **SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- **SHA3-224**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA3-256**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA3-384**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA3-512**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
### Algorithms: Derive Key

- **PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- **PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- **PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- **HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **HASH, SHA-256**
    - *the hash of the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
- **HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
- **ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- **Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- **AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
### Algorithms: key wrapping (Get, Export, Register, Import)

- **AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
- **AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
- **AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Feature Not Supported: NOT_SUPPORTED
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Export: Feature Not Supported: NOT_SUPPORTED
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Feature Not Supported: NOT_SUPPORTED
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Feature Not Supported: NOT_SUPPORTED
- **RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - every configuration: server refuses Register: Feature Not Supported: NOT_SUPPORTED
- **RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
- **ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **Salsa sealed box (X25519)**
    - *Get wrapped with a X25519 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- **Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - noted: Encoding Option in the response: None
        - noted: the unwrapped data is a TTLV-encoded Key Value
- **Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information).
        - every configuration: server refuses Get: Feature Not Supported: NOT_SUPPORTED
### Attributes

- **Activation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Activation Date after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - noted: the server's value: ActivationDate(1797060321)
        - noted: the server's value: ActivationDate(1797060415)
        - noted: the server's value: ActivationDate(1797060510)
    - *a date in the past at Create makes the key Active*: pass. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
- **Alternative Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - noted: the server's value: AlwaysSensitive(false)
    - *true for a key created sensitive*: pass. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
- **Application Specific Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Archive Date**
    - *set by the server: Archive Date after Archive*: pass. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
- **Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - noted: the server's value: CertificateIssuerCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
- **Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - noted: the server's value: CertificateLength(810)
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: CertificateLength(897)
- **Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: CertificateType(X509)
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - noted: the server's value: CertificateType(X509)
- **Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the private key.
        - KMIP 2.0, every transport: not in this version: Certify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Certify Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- **Comment**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - noted: the server's value: CompromiseDate(1797060326)
        - noted: the server's value: CompromiseDate(1797060421)
        - noted: the server's value: CompromiseDate(1797060515)
- **Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - noted: the server's value: CompromiseOccurrenceDate(1700000000)
- **Contact Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - KMIP 2.0, every transport: not in this version: Credential Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Credential Link does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- **Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - noted: the server's value: CryptographicAlgorithm(Aes)
- **Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - noted: the server's value: CryptographicLength(256)
- **Cryptographic Parameters**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Cryptographic Usage Mask**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
- **Deactivation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - noted: the server's value: DeactivationDate(1797060327)
        - noted: the server's value: DeactivationDate(1797060421)
        - noted: the server's value: DeactivationDate(1797060516)
- **Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - KMIP 2.0, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Deactivate: Permission Denied: DENIED
- **Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - KMIP 2.0, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- **Description**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - noted: the server's value: DestroyDate(1797060327)
        - noted: the server's value: DestroyDate(1797060421)
        - noted: the server's value: DestroyDate(1797060516)
- **Digest**
    - *set by the server: Digest after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Digest).
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([243, 189, 115, 192, 156, 159, 148, 177, 107, 238, 231, 245, 23, 73, 164, 180, 210, 239, 139, 71, 57, 100, 14, 5, 231, 166, 23, 127, 117, 36, 32, 57]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([162, 9, 142, 10, 202, 158, 60, 107, 136, 192, 154, 121, 34, 251, 163, 108, 89, 205, 24, 75, 242, 87, 12, 224, 97, 214, 132, 237, 78, 201, 162, 116]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([239, 40, 204, 51, 87, 236, 110, 214, 17, 189, 161, 79, 120, 197, 123, 252, 112, 249, 30, 210, 249, 2, 222, 55, 24, 240, 246, 67, 149, 224, 103, 31]), key_format_type: Some(Raw) })
- **Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: DigitalSignatureAlgorithm(Sha256WithRsaEncryption)
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - noted: the server's value: DigitalSignatureAlgorithm(Sha256WithRsaEncryption)
- **Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter).
        - KMIP 2.0, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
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
- **Group Link**
    - *set by the client when a key is created*. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
        - KMIP 2.0, every transport: not in this version: Group Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Group Link does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- **Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Initial Date).
        - noted: the server's value: InitialDate(1797060328)
        - noted: the server's value: InitialDate(1797060422)
        - noted: the server's value: InitialDate(1797060517)
- **Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - noted: the server's value: KeyFormatType(Raw)
- **Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*: pass. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - noted: the server's value: KeyValueLocation(KeyValueLocation { value: "kmipkit-interop-elsewhere", location_type: UninterpretedTextString })
- **Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*: pass. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - noted: the server's value: KeyValuePresent(false)
- **Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - noted: the server's value: LastChangeDate(1797060328)
        - noted: the server's value: LastChangeDate(1797060422)
        - noted: the server's value: LastChangeDate(1797060517)
- **Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Lease Time).
        - noted: the server's value: LeaseTime(3600)
- **Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *set by the server: Link after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- **Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - noted: the server's value: NeverExtractable(false)
    - *true for a key created not extractable*: pass. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
- **NIST Key Type**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
- **NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65); Get Attributes (NIST Security Category) of the private key.
        - KMIP 2.0, every transport: not in this version: NIST Security Category does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: NIST Security Category does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- **Object Class**
    - *User, for a key created without it*. Sent: Create (AES-256); Get Attributes (Object Class).
        - KMIP 2.0, every transport: not in this version: Object Class does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Object Class does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- **Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
- **Object Type**
    - *set by the server: Object Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Object Type).
        - noted: the server's value: ObjectType(SymmetricKey)
- **Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - noted: the server's value: OriginalCreationDate(1797060329)
        - noted: the server's value: OriginalCreationDate(1797060423)
        - noted: the server's value: OriginalCreationDate(1797060518)
- **PKCS#12 Friendly Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Process Start Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Protect Stop Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Protection Level**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Protection Period**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
        - every configuration: server refuses Create: Protection Storage Unavailable: KERR4048:ProtectionStorageMask:Unavailable
- **Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - every configuration: server refuses Create: General Failure: KERR4049:QuantumSafe:Unavailable
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - noted: the server's value: RandomNumberGenerator(RngParameters { rng_algorithm: Drbg, cryptographic_algorithm: Some(Aes), cryptographic_length: Some(256), hashing_algorithm: None, drbg_algorithm: None, recommended_curve: None, fips186_variation: None, prediction_resistance: None })
- **Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - noted: the server's value: RevocationReason(RevocationReason { code: KeyCompromise, message: Some("kmipkit interoperability test") })
- **Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - KMIP 2.0, every transport: not in this version: Rotate Date does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
- **Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - KMIP 2.0, every transport: not in this version: Rotate Generation does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
- **Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
    - *not true on the key that was replaced*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of the first key.
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
        - noted: the replaced key has no Rotate Latest
- **Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- **Sensitive**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Sensitive(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - noted: the object had the attribute: set with Modify Attribute
    - *set by the server: Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Sensitive).
        - noted: the server's value: Sensitive(false)
    - *a sensitive key is not returned in the clear*: pass. Sent: Create (AES-256, Sensitive true); Get.
        - noted: Get is refused with Sensitive
- **Short Unique Identifier**
    - *set by the server, as the library reads it*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
    - *set by the server, accepting a Text String where the standard has a Byte String*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - noted: 32 bytes: "\\u{6}�sh�\\n��\\u{11}�A\\u{14}������мƟ��\\u{8}\`Y�\\u{1}U�"
        - noted: 32 bytes: "5�o\\u{7}�FlHYqo\\u{5}\\u{15}\\u{17}E�w#7�'�U�#�U5�v�"
        - noted: 32 bytes: "��u���\|仌��b\\u{c}+\\u{16}���\\u{605}��{\\u{15}�c�=��\\""
- **Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter).
        - KMIP 2.0, every transport: not in this version: Sign Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Sign Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- **Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once; Get Attributes (Signature Verify Counter).
        - KMIP 2.0, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- **State**
    - *set by the server: State after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (State).
        - noted: the server's value: State(Active)
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - noted: the server's value: State(Destroyed)
- **Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - noted: the server's value: UniqueIdentifier(Id("\<id\>"))
- **Usage Limits**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
    - *the count goes down with use*: pass. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt three times; Get Attributes (Usage Limits).
        - noted: after three uses: Some(UsageLimits(UsageLimits { total: 2, count: None, unit: Object }))
- **Vendor Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 129, 166, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 67, 65, 49, 17, 48, 15, 6, 3, 85, 4, 7, 19, 8, 67, 97, 109, 112, 98, 101, 108, 108, 49, 21, 48, 19, 6, 3, 85, 4, 10, 19, 12, 79, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 49, 29, 48, 27, 6, 3, 85, 4, 11, 19, 20, 73, 110, 102, 111, 114, 109, 97, 116, 105, 111, 110, 32, 83, 101, 99, 117, 114, 105, 116, 121, 49, 24, 48, 22, 6, 3, 85, 4, 3, 19, 15, 75, 77, 73, 80, 75, 105, 116, 32, 84, 101, 115, 116, 32, 67, 65, 49, 39, 48, 37, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 1, 22, 24, 105, 110, 102, 111, 115, 101, 99, 64, 111, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 46, 99, 111, 109], certificate_serial_number: [2, 9, 0, 208, 155, 32, 52, 154, 26, 197, 43] })
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 129, 166, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 67, 65, 49, 17, 48, 15, 6, 3, 85, 4, 7, 19, 8, 67, 97, 109, 112, 98, 101, 108, 108, 49, 21, 48, 19, 6, 3, 85, 4, 10, 19, 12, 79, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 49, 29, 48, 27, 6, 3, 85, 4, 11, 19, 20, 73, 110, 102, 111, 114, 109, 97, 116, 105, 111, 110, 32, 83, 101, 99, 117, 114, 105, 116, 121, 49, 24, 48, 22, 6, 3, 85, 4, 3, 19, 15, 75, 77, 73, 80, 75, 105, 116, 32, 84, 101, 115, 116, 32, 67, 65, 49, 39, 48, 37, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 1, 22, 24, 105, 110, 102, 111, 115, 101, 99, 64, 111, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 46, 99, 111, 109], certificate_serial_number: [2, 9, 0, 248, 83, 145, 59, 22, 139, 146, 216] })
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 129, 166, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 67, 65, 49, 17, 48, 15, 6, 3, 85, 4, 7, 19, 8, 67, 97, 109, 112, 98, 101, 108, 108, 49, 21, 48, 19, 6, 3, 85, 4, 10, 19, 12, 79, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 49, 29, 48, 27, 6, 3, 85, 4, 11, 19, 20, 73, 110, 102, 111, 114, 109, 97, 116, 105, 111, 110, 32, 83, 101, 99, 117, 114, 105, 116, 121, 49, 24, 48, 22, 6, 3, 85, 4, 3, 19, 15, 75, 77, 73, 80, 75, 105, 116, 32, 84, 101, 115, 116, 32, 67, 65, 49, 39, 48, 37, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 1, 22, 24, 105, 110, 102, 111, 115, 101, 99, 64, 111, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 46, 99, 111, 109], certificate_serial_number: [2, 9, 0, 132, 68, 209, 151, 208, 233, 2, 213] })
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], certificate_serial_number: [2, 4, 18, 52, 86, 120] })
- **X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: X509CertificateIssuer(X509CertificateIssuer { issuer_distinguished_name: [48, 129, 166, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 67, 65, 49, 17, 48, 15, 6, 3, 85, 4, 7, 19, 8, 67, 97, 109, 112, 98, 101, 108, 108, 49, 21, 48, 19, 6, 3, 85, 4, 10, 19, 12, 79, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 49, 29, 48, 27, 6, 3, 85, 4, 11, 19, 20, 73, 110, 102, 111, 114, 109, 97, 116, 105, 111, 110, 32, 83, 101, 99, 117, 114, 105, 116, 121, 49, 24, 48, 22, 6, 3, 85, 4, 3, 19, 15, 75, 77, 73, 80, 75, 105, 116, 32, 84, 101, 115, 116, 32, 67, 65, 49, 39, 48, 37, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 1, 22, 24, 105, 110, 102, 111, 115, 101, 99, 64, 111, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 46, 99, 111, 109], issuer_alternative_names: [] })
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - noted: the server's value: X509CertificateIssuer(X509CertificateIssuer { issuer_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], issuer_alternative_names: [] })
- **X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: X509CertificateSubject(X509CertificateSubject { subject_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], subject_alternative_names: [] })
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - noted: the server's value: X509CertificateSubject(X509CertificateSubject { subject_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], subject_alternative_names: [] })
### What each KMIP version defines

- **Query Operations: only operations of the version**
    - *the answer in this version*: pass. Sent: Query (Query Operations).
        - noted: 50 operations listed
        - noted: 55 operations listed
        - noted: 60 operations listed
- **Query Objects: only object types of the version**
    - *the answer in this version*: pass. Sent: Query (Query Objects).
        - noted: 9 object types listed
        - noted: 14 object types listed
- **Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*: pass. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - noted: 22 attributes read
        - noted: 23 attributes read
- **Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*: pass. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
- **Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create: Permission Denied: DENIED
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- **Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - KMIP 2.0, every transport: not in this version: Name Reference does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Name Reference does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Get: Object Not Found: OBJECT_NOT_FOUND
