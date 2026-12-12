# KMIP server: KMIP interoperability results

> **Generated file.** Written by `kmipkit-verify` (`verifications/rust`), with KMIPKit 0.3.0, on 2026-12-12 10:14 UTC. Do not edit it: run the verification again.

| | |
|---|---|
| Server (from *Query*) |  0.17.0, vendor identification `pqctoday-hsm` |
| KMIP versions the server offers (*Discover Versions*) | 3.0 |
| Configurations run | 3.0 TTLV/TLS |
| Transports | TTLV/TLS (port 5696) |
| Claims compared against | None: the tables show only what was measured |

To run it again (plus the options that say how to authenticate: `--ca`, `--cert`, `--key`...):

```bash
cargo run -p kmipkit-verify -- --host 127.0.0.1 --versions 3.0 --connection per-request --name pqctoday-kmip-0.17.0
```

## Summary

A *check* is one thing tried in one configuration (KMIP version, transport and encoding). Its outcome is one of: **pass** (the server did it and the result was verified, with KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not pass that way, and passed with KMIPKit's options to adapt to a server turned on); **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit could not write the request or read the response); **wrong result** (everything was exchanged, and the result is not what it must be); **not in this version** (KMIPKit says the request does not exist in that KMIP version, so nothing was sent); **transport error**.

Every check is tried **the standard way** first. If it does not pass, it is tried again, from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values written as numbers in JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` (masks written as their numbers instead of the names of their bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as KMIP defines them, which are kept apart). Passing either way counts as compatible, and the outcome says which; a check fails only if both ways fail, and then the outcome shown is that of the flexible way, the furthest the check got, with the standard way's failure as a note ("the standard way: ...") when it was another.

| Configuration | Checks | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Not in this version | Transport error |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3.0 TTLV/TLS | 582 | 276 | 0 | 201 | 6 | 90 | 8 | 1 |
| **Total** | 582 | 276 | 0 | 201 | 6 | 90 | 8 | 1 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both.

### How to read the tables

- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over every transport; in brackets, how many of them only the flexible way.
- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

| Operation | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| Activate | ✅ | 1/1 |  |
| Add Attribute | ⚠️ | 1/2 |  |
| Adjust Attribute | ❌ | 0/1 |  |
| Archive | ✅ | 1/1 |  |
| Cancel | ✅ | 1/1 |  |
| Certify | ❌ | 0/3 |  |
| Check | ✅ | 1/1 |  |
| Create | ✅ | 1/1 |  |
| Create Credential | ⚠️ | 2/5 |  |
| Create Group | ✅ | 1/1 |  |
| Create Key Pair | ❌ | 0/1 |  |
| Create Split Key | ✅ | 5/5 |  |
| Create User | ✅ | 1/1 |  |
| Deactivate | ✅ | 1/1 |  |
| Decapsulate | ⚠️ | 1/2 |  |
| Decrypt | ✅ | 1/1 |  |
| Delegated Login | ❌ | 0/1 |  |
| Delete Attribute | ❌ | 0/2 |  |
| Derive Key | ✅ | 1/1 |  |
| Destroy | ✅ | 2/2 |  |
| Discover Versions | ✅ | 2/2 |  |
| Encapsulate | ⚠️ | 1/2 |  |
| Encrypt | ✅ | 1/1 |  |
| Export | ✅ | 2/2 |  |
| Get | ✅ | 3/3 |  |
| Get Attribute List | ✅ | 1/1 |  |
| Get Attributes | ✅ | 3/3 |  |
| Get Constraints | ❌ | 0/1 |  |
| Get Usage Allocation | ❌ | 0/1 |  |
| Hash | ✅ | 1/1 |  |
| Import | ⚠️ | 1/2 |  |
| Interop | ❌ | 0/1 |  |
| Join Split Key | ❌ | 0/4 |  |
| Locate | ⚠️ | 12/31 |  |
| Log | ✅ | 1/1 |  |
| Login | ✅ | 1/1 |  |
| Logout | ❌ | 0/1 |  |
| MAC | ✅ | 1/1 |  |
| MAC Verify | ✅ | 1/1 |  |
| Modify Attribute | ✅ | 2/2 |  |
| Notify | ❌ | 0/1 |  |
| Obliterate | ✅ | 1/1 |  |
| Obtain Lease | ✅ | 1/1 |  |
| PKCS#11 | ❌ | 0/1 |  |
| Ping | ✅ | 1/1 |  |
| Poll | ✅ | 1/1 |  |
| Process | ✅ | 2/2 |  |
| Put | ❌ | 0/1 |  |
| Query | ⚠️ | 10/13 |  |
| Query Asynchronous Requests | ⚠️ | 1/2 |  |
| RNG Retrieve | ✅ | 1/1 |  |
| RNG Seed | ✅ | 1/1 |  |
| Re-Provision | ❌ | 0/1 |  |
| Re-certify | ❌ | 0/1 |  |
| Re-key | ⚠️ | 1/2 |  |
| Re-key Key Pair | ✅ | 1/1 |  |
| Recover | ✅ | 1/1 |  |
| Register | ✅ | 1/1 |  |
| Revoke | ✅ | 2/2 |  |
| Set Attribute | ✅ | 1/1 |  |
| Set Constraints | ❌ | 0/1 |  |
| Set Defaults | ⚠️ | 1/2 |  |
| Set Endpoint Role | ✅ | 1/1 |  |
| Sign | ❌ | 0/1 |  |
| Signature Verify | ✅ | 1/1 |  |
| Validate | ⚠️ | 1/2 |  |

## 2. Messages: batches and the Asynchronous Indicator

| Feature | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| Batch: several operations in one message | ✅ | 1/1 |  |
| Batch: ID Placeholder | ✅ | 1/1 |  |
| Batch Error Continuation Option: Stop (and the default) | ✅ | 2/2 |  |
| Batch Error Continuation Option: Continue | ✅ | 1/1 |  |
| Batch Error Continuation Option: Undo | ✅ | 1/1 |  |
| Asynchronous Indicator: Prohibited | ✅ | 1/1 |  |
| Asynchronous Indicator: Optional | ✅ | 1/1 |  |
| Asynchronous Indicator: Mandatory | ✅ | 1/1 |  |

## 3. Connection: TLS and the network

| Connection | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| TLS 1.2 | ❌ | 0/1 |  |
| TLS 1.3 | ✅ | 1/1 |  |
| IPv6 | · | – |  |

## 4. Managed objects

| Managed object | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| Certificate | ❌ | 0/1 |  |
| Certificate Request | ❌ | 0/1 |  |
| Symmetric Key | ✅ | 2/2 |  |
| Public Key | ⚠️ | 1/2 |  |
| Private Key | ⚠️ | 1/2 |  |
| Split Key | ❌ | 0/2 |  |
| Secret Data | ⚠️ | 1/2 |  |
| Opaque Object | ✅ | 1/1 |  |
| PGP Key | ⚠️ | 1/2 |  |
| User | ✅ | 1/1 |  |
| Group | ✅ | 1/1 |  |
| Password Credential | ✅ | 1/1 |  |
| Device Credential | ✅ | 1/1 |  |
| One Time Password Credential | ❌ | 0/1 |  |
| Hashed Password Credential | ❌ | 0/1 |  |

## 5. Base objects

| Base object | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| Attribute | ✅ | 1/1 |  |
| Credential | ✅ | 4/4 |  |
| Key Block | ✅ | 1/1 |  |
| Key Value | ✅ | 1/1 |  |
| Key Wrapping Data | ❌ | 0/1 |  |
| Key Wrapping Specification | ❌ | 0/1 |  |
| Server Information | ✅ | 1/1 |  |
| Extension Information | ❌ | 0/2 |  |
| Data | ✅ | 1/1 |  |
| Data Length | ✅ | 1/1 |  |
| Signature Data | ❌ | 0/1 |  |
| MAC Data | ✅ | 1/1 |  |
| Nonce | ✅ | 1/1 |  |
| Correlation Value | ❌ | 0/3 |  |
| Init Indicator | ❌ | 0/3 |  |
| Final Indicator | ❌ | 0/3 |  |
| RNG Parameters | ✅ | 1/1 |  |
| Profile Information | ✅ | 1/1 |  |
| Validation Information | ❌ | 0/1 |  |
| Capability Information | ✅ | 1/1 |  |
| Authenticated Encryption Additional Data | ❌ | 0/1 |  |
| Authenticated Encryption Tag | ✅ | 1/1 |  |

## 6. Transparent key structures

| Structure | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| Symmetric Key | ✅ | 2/2 |  |
| DSA Private Key | ✅ | 1/1 |  |
| DSA Public Key | ✅ | 1/1 |  |
| RSA Private Key | ❌ | 0/2 |  |
| RSA Public Key | ❌ | 0/2 |  |
| DH Private Key | ❌ | 0/1 |  |
| DH Public Key | ❌ | 0/1 |  |
| EC Private Key | ❌ | 0/2 |  |
| EC Public Key | ⚠️ | 1/2 |  |

## 7. Key format types

| Object: Key Format Type | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| Symmetric Key: Raw | ✅ | 2/2 |  |
| Symmetric Key: Transparent Symmetric Key | ✅ | 2/2 |  |
| Symmetric Key: Opaque | ❌ | 0/1 |  |
| Secret Data: Raw | ✅ | 1/1 |  |
| Secret Data: Opaque | ✅ | 1/1 |  |
| RSA Private Key: PKCS#1 | ⚠️ | 2/3 |  |
| RSA Private Key: PKCS#8 | ✅ | 2/2 |  |
| RSA Private Key: Transparent RSA Private Key | ❌ | 0/2 |  |
| RSA Public Key: PKCS#1 | ❌ | 0/3 |  |
| RSA Public Key: PKCS#8 | ⚠️ | 1/2 |  |
| RSA Public Key: Transparent RSA Public Key | ❌ | 0/2 |  |
| RSA Public Key: X.509 | ⚠️ | 1/2 |  |
| EC Private Key: Transparent EC Private Key | ❌ | 0/3 |  |
| EC Private Key: PKCS#8 | ✅ | 2/2 |  |
| EC Private Key: ECPrivateKey | ❌ | 0/2 |  |
| EC Public Key: Transparent EC Public Key | ⚠️ | 1/3 |  |
| EC Public Key: PKCS#8 | ⚠️ | 1/2 |  |
| EC Public Key: X.509 | ⚠️ | 1/2 |  |
| DSA Private Key: Transparent DSA Private Key | ✅ | 1/1 |  |
| DSA Public Key: Transparent DSA Public Key | ✅ | 1/1 |  |
| Certificate: X.509 | ❌ | 0/2 |  |
| Certificate Request: PKCS#10 | ❌ | 0/1 |  |
| Private Key: PKCS#12 | N/A | – |  |
| ML-KEM Private Key: Seed Private Key | ❌ | 0/1 |  |
| Key Compression Type: EC Public Key Type Uncompressed | ❌ | 0/1 |  |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime | ❌ | 0/1 |  |

## 8. Algorithms: symmetric key generation (Create)

| Key | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| AES-128 | ✅ | 1/1 |  |
| AES-192 | ✅ | 1/1 |  |
| AES-256 | ✅ | 1/1 |  |
| AES-512 (for XTS) | ❌ | 0/1 |  |
| ChaCha20-256 | ❌ | 0/1 |  |
| ChaCha20-Poly1305-256 | ❌ | 0/1 |  |
| HMAC-SHA1 | ❌ | 0/1 |  |
| HMAC-SHA224 | ❌ | 0/1 |  |
| HMAC-SHA256 | ✅ | 1/1 |  |
| HMAC-SHA384 | ✅ | 1/1 |  |
| HMAC-SHA512 | ✅ | 1/1 |  |
| HMAC-SHA3-256 | ❌ | 0/1 |  |
| HMAC-SHA3-512 | ❌ | 0/1 |  |
| 3DES-168 | ❌ | 0/1 |  |
| Camellia-256 | ❌ | 0/1 |  |
| ARIA-256 | ❌ | 0/1 |  |
| SM4-128 | ❌ | 0/1 |  |
| Twofish-256 | ❌ | 0/1 |  |
| Secret Data (Create) | ❌ | 0/1 |  |

## 9. Algorithms: key pairs (Create Key Pair)

| Key pair | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| RSA-1024 | ❌ | 0/1 |  |
| RSA-2048 | ❌ | 0/1 |  |
| RSA-3072 | ❌ | 0/1 |  |
| RSA-4096 | ❌ | 0/1 |  |
| EC P-192 | ❌ | 0/1 |  |
| EC P-224 | ❌ | 0/1 |  |
| EC P-256 | ❌ | 0/4 |  |
| EC P-384 | ❌ | 0/1 |  |
| EC P-521 | ❌ | 0/1 |  |
| EC secp256k1 | ❌ | 0/1 |  |
| EC brainpoolP256r1 | ❌ | 0/1 |  |
| X25519 | ❌ | 0/2 |  |
| X448 | ❌ | 0/1 |  |
| Ed25519 | ❌ | 0/2 |  |
| Ed448 | ❌ | 0/1 |  |
| DSA-2048 | ❌ | 0/1 |  |
| DH-2048 | ❌ | 0/1 |  |
| ML-KEM-768 | ❌ | 0/2 |  |
| ML-DSA-65 | ❌ | 0/2 |  |
| SLH-DSA-SHA2-128s | ❌ | 0/2 |  |

## 10. Algorithms and modes: Encrypt and Decrypt

| Algorithm | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| AES-GCM | ✅ | 3/3 |  |
| AES-CBC (PKCS#5 padding) | ⚠️ | 2/3 |  |
| AES-CBC (no padding) | ✅ | 1/1 |  |
| AES-ECB | ✅ | 2/2 |  |
| AES-CTR | ✅ | 1/1 |  |
| AES-CFB | ❌ | 0/1 |  |
| AES-OFB | ✅ | 1/1 |  |
| AES-CCM | ✅ | 1/1 |  |
| AES-XTS | ❌ | 0/2 |  |
| AES-GCM-SIV | · | – |  |
| AES Key Wrap (RFC 3394) as a mode of Encrypt | ❌ | 0/1 |  |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt | ❌ | 0/1 |  |
| ChaCha20-Poly1305 | ⚠️ | 1/2 |  |
| ChaCha20 | ✅ | 2/2 |  |
| 3DES-CBC | ❌ | 0/1 |  |
| RSA-OAEP | ⚠️ | 4/5 |  |
| RSA PKCS#1 v1.5 | ❌ | 0/1 |  |
| RSA-OAEP with AES-128-GCM (hybrid) | ✅ | 1/1 |  |
| ECIES (NIST curves) | ❌ | 0/3 |  |
| Salsa sealed box (X25519) | ❌ | 0/1 |  |

## 11. Algorithms: Sign and Signature Verify

| Algorithm | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| RSASSA-PSS, SHA-256 | ⚠️ | 1/2 |  |
| RSASSA-PSS, SHA-384 | ✅ | 1/1 |  |
| RSASSA-PSS, SHA-512 | ✅ | 1/1 |  |
| RSA PKCS#1 v1.5, SHA-1 | ❌ | 0/1 |  |
| RSA PKCS#1 v1.5, SHA-256 | ✅ | 2/2 |  |
| RSA PKCS#1 v1.5, SHA-384 | ⚠️ | 1/2 |  |
| RSA PKCS#1 v1.5, SHA-512 | ⚠️ | 1/2 |  |
| ECDSA P-256, SHA-256 | ❌ | 0/3 |  |
| ECDSA P-384, SHA-384 | ❌ | 0/2 |  |
| ECDSA P-521, SHA-512 | ❌ | 0/2 |  |
| ECDSA secp256k1, SHA-256 | ❌ | 0/1 |  |
| Ed25519 | ❌ | 0/1 |  |
| Ed448 | ❌ | 0/1 |  |
| Digested Data (RSASSA-PSS, SHA-256) | ❌ | 0/1 |  |
| Digested Data (ECDSA P-256, SHA-256) | ❌ | 0/1 |  |
| ML-DSA-65 | ✅ | 3/3 |  |

## 12. Algorithms: MAC and MAC Verify

| Algorithm | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| HMAC-MD5 | ❌ | 0/3 |  |
| HMAC-SHA1 | ❌ | 0/3 |  |
| HMAC-SHA224 | ❌ | 0/3 |  |
| HMAC-SHA256 | ✅ | 3/3 |  |
| HMAC-SHA384 | ✅ | 3/3 |  |
| HMAC-SHA512 | ✅ | 3/3 |  |
| HMAC-SHA3-224 | ❌ | 0/3 |  |
| HMAC-SHA3-256 | ✅ | 3/3 |  |
| HMAC-SHA3-384 | ❌ | 0/3 |  |
| HMAC-SHA3-512 | ✅ | 3/3 |  |
| AES-CMAC | ❌ | 0/3 |  |
| AES-GMAC | ❌ | 0/1 |  |

## 13. Algorithms: Hash

| Algorithm | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| MD5 | ❌ | 0/1 |  |
| SHA-1 | ❌ | 0/1 |  |
| SHA-224 | ❌ | 0/1 |  |
| SHA-256 | ✅ | 1/1 |  |
| SHA-384 | ✅ | 1/1 |  |
| SHA-512 | ✅ | 1/1 |  |
| SHA-512/224 | ✅ | 1/1 |  |
| SHA-512/256 | ✅ | 1/1 |  |
| SHA3-224 | ✅ | 1/1 |  |
| SHA3-256 | ✅ | 1/1 |  |
| SHA3-384 | ✅ | 1/1 |  |
| SHA3-512 | ✅ | 1/1 |  |
| RIPEMD-160 | ❌ | 0/1 |  |

## 14. Algorithms: Derive Key

| Method | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| PBKDF2, SHA-1 | ❌ | 0/1 |  |
| PBKDF2, SHA-256 | ✅ | 1/1 |  |
| PBKDF2, SHA-512 | ✅ | 1/1 |  |
| HKDF, SHA-256 | ❌ | 0/1 |  |
| HKDF, SHA-512 | ❌ | 0/1 |  |
| HASH, SHA-256 | ✅ | 1/1 |  |
| HMAC, SHA-256 | ✅ | 1/1 |  |
| ENCRYPT | ❌ | 0/1 |  |
| NIST 800-108-C | ✅ | 1/1 |  |
| NIST 800-108-F | ❌ | 0/1 |  |
| NIST 800-108-DPI | ✅ | 1/1 |  |
| Asymmetric Key | ❌ | 0/1 |  |
| AWS Signature Version 4 | ❌ | 0/1 |  |

## 15. Algorithms: key wrapping (Get, Export, Register, Import)

| Scheme | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| AES Key Wrap (RFC 3394) | ❌ | 0/4 |  |
| AES Key Wrap with Padding (RFC 5649) | ❌ | 0/4 |  |
| AES-GCM | ❌ | 0/4 |  |
| RSA-OAEP | ❌ | 0/3 |  |
| RSA PKCS#1 v1.5 | ❌ | 0/1 |  |
| RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP) | ❌ | 0/1 |  |
| ECIES (NIST curves) | ❌ | 0/1 |  |
| Salsa sealed box (X25519) | ❌ | 0/1 |  |
| Encoding Option: TTLV Encoding | ✅ | 2/2 |  |
| Wrapping Method: MAC/sign | ❌ | 0/1 |  |

## 16. Attributes

| Attribute | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| Activation Date | ✅ | 4/4 |  |
| Alternative Name | ✅ | 2/2 |  |
| Always Sensitive | ⚠️ | 1/2 |  |
| Application Specific Information | ✅ | 2/2 |  |
| Archive Date | ❌ | 0/1 |  |
| Certificate Attributes | ⚠️ | 2/3 |  |
| Certificate Length | ⚠️ | 1/2 |  |
| Certificate Type | ⚠️ | 1/2 |  |
| Certify Counter | ❌ | 0/1 |  |
| Comment | ⚠️ | 1/2 |  |
| Compromise Date | ✅ | 1/1 |  |
| Compromise Occurrence Date | ❌ | 0/1 |  |
| Contact Information | ⚠️ | 1/2 |  |
| Credential Link | ❌ | 0/1 |  |
| Cryptographic Algorithm | ✅ | 1/1 |  |
| Cryptographic Domain Parameters | ❌ | 0/1 |  |
| Cryptographic Length | ✅ | 1/1 |  |
| Cryptographic Parameters | ❌ | 0/2 |  |
| Cryptographic Usage Mask | ✅ | 1/1 |  |
| Deactivation Date | ⚠️ | 2/3 |  |
| Deactivation Reason | ❌ | 0/1 |  |
| Decrypt Counter | ❌ | 0/1 |  |
| Description | ⚠️ | 1/2 |  |
| Destroy Date | ✅ | 1/1 |  |
| Digest | ✅ | 1/1 |  |
| Digital Signature Algorithm | ❌ | 0/2 |  |
| Encrypt Counter | ❌ | 0/1 |  |
| Extractable | ⚠️ | 1/3 |  |
| Fresh | ✅ | 2/2 |  |
| Group Link | ✅ | 1/1 |  |
| Initial Date | ✅ | 1/1 |  |
| Key Format Type | ✅ | 1/1 |  |
| Key Value Location | ❌ | 0/1 |  |
| Key Value Present | ❌ | 0/1 |  |
| Last Change Date | ✅ | 1/1 |  |
| Lease Time | ✅ | 1/1 |  |
| Link | ❌ | 0/2 |  |
| Name | ⚠️ | 1/2 |  |
| Never Extractable | ⚠️ | 1/2 |  |
| NIST Key Type | ❌ | 0/1 |  |
| NIST Security Category | ❌ | 0/1 |  |
| Object Class | ✅ | 1/1 |  |
| Object Group | N/A | – |  |
| Object Type | ✅ | 1/1 |  |
| Opaque Data Type | ❌ | 0/1 |  |
| Original Creation Date | ✅ | 1/1 |  |
| PKCS#12 Friendly Name | ❌ | 0/2 |  |
| Process Start Date | ⚠️ | 1/2 |  |
| Protect Stop Date | ⚠️ | 1/2 |  |
| Protection Level | ❌ | 0/2 |  |
| Protection Period | ❌ | 0/2 |  |
| Protection Storage Mask | ❌ | 0/1 |  |
| Quantum Safe | ⚠️ | 1/2 |  |
| Random Number Generator | ✅ | 1/1 |  |
| Revocation Reason | ❌ | 0/1 |  |
| Rotate Automatic | ✅ | 1/1 |  |
| Rotate Date | ❌ | 0/1 |  |
| Rotate Generation | ❌ | 0/1 |  |
| Rotate Interval | ✅ | 2/2 |  |
| Rotate Latest | ⚠️ | 1/2 |  |
| Rotate Name | ✅ | 3/3 |  |
| Rotate Offset | ❌ | 0/2 |  |
| Sensitive | ⚠️ | 2/4 |  |
| Short Unique Identifier | ✅ | 2/2 |  |
| Sign Counter | ❌ | 0/1 |  |
| Signature Verify Counter | ❌ | 0/1 |  |
| State | ✅ | 2/2 |  |
| Unique Identifier | ✅ | 1/1 |  |
| Usage Limits | ⚠️ | 1/2 |  |
| Vendor Attribute | ✅ | 3/3 |  |
| X.509 Certificate Identifier | ❌ | 0/2 |  |
| X.509 Certificate Issuer | ❌ | 0/2 |  |
| X.509 Certificate Subject | ❌ | 0/2 |  |

## 17. What each KMIP version defines

| Rule | Measured 3.0 | Passed 3.0 | |
|---|:---:|:---:|:---:|
| Query Operations: only operations of the version | ✅ | 1/1 |  |
| Query Objects: only object types of the version | ✅ | 1/1 |  |
| Get Attributes: every attribute as the version defines it | ✅ | 1/1 |  |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) | ✅ | 1/1 |  |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) | ✅ | 1/1 |  |
| Unique Identifier: a Name Reference (3.0) | ❌ | 0/1 |  |

## 18. Rows where the transports disagree

None.

## 19. Other checks that did not pass the standard way

What was sent and what came back.

### Operations by KMIP version

- **Add Attribute**
    - *another instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
        - every configuration: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
- **Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x420162 (Adjustment Value): expected Integer or LongInteger
- **Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get; parse the certificate.
        - every configuration: server refuses Certify: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; verify the signature with the issuer's certificate.
        - every configuration: server refuses Certify: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
    - *a PKCS#10 certificate request, signed by an authority of the server*. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
- **Create Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Invalid Field: KMIP InvalidField (0x00000007): Credential Type 0x4 unknown
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Missing Data: KMIP MissingData (0x00000006): CredentialType 0x5 requires PasswordCredential structure
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - every configuration: wrong result: the Object Type is not Certificate
- **Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- **Decapsulate**
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - every configuration: server refuses Encapsulate: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Encapsulate requires an ML-KEM, composite ML-KEM, hybrid KEM, classical ECDH/X25519/X448, FrodoKEM, or Classic McEliece key; Rsa is not
- **Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation DelegatedLogin is not supported by this server
- **Delete Attribute**
    - *by Attribute Reference*. Sent: Create; Add Attribute (Comment); Delete Attribute (Attribute Reference: Comment); Get Attributes.
        - every configuration: server refuses Delete Attribute: Item Not Found: KMIP ItemNotFound (0x00000001): attribute Comment not present on urn:pqctoday:obj:\<id\>
    - *by Current Attribute*. Sent: Create with two Names; Delete Attribute (Current Attribute: one Name); Get Attributes.
        - every configuration: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
- **Encapsulate**
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key; Get the new secret.
        - every configuration: server refuses Encapsulate: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Encapsulate requires an ML-KEM, composite ML-KEM, hybrid KEM, classical ECDH/X25519/X448, FrodoKEM, or Classic McEliece key; Rsa is not
- **Get Constraints**
    - *with no constraints set*. Sent: Get Constraints.
        - every configuration: wrong result: Get Constraints returned Some(Constraints { constraints: [Constraint { object_types: Some(ObjectTypes { object_types: [Certificate, SymmetricKey, PublicKey, PrivateKey, SplitKey, SecretData, OpaqueObject, PgpKey, CertificateRequest] }), object_groups: None, attributes: None }] })
- **Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
        - every configuration: server refuses Get Usage Allocation: Attribute Not Found: KMIP AttributeNotFound (0x00000021): UID "urn:pqctoday:obj:\<id\>" has no Usage Limits attribute
- **Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - every configuration: wrong result: the State is Pre-Active, expected Active
- **Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Interop is disabled; §6.1.32 forbids it on a production server (start with --enable-interop for conformance runs)
- **Join Split Key**
    - *the threshold of the parts of an existing key, XOR*. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
- **Locate**
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by AlternativeName is not supported by this server; refusing rather than returning over-broad results
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Comment is not supported by this server; refusing rather than returning over-broad results
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by ContactInformation is not supported by this server; refusing rather than returning over-broad results
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by CryptographicParameters is not supported by this server; refusing rather than returning over-broad results
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Description is not supported by this server; refusing rather than returning over-broad results
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Extractable is not supported by this server; refusing rather than returning over-broad results
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Pkcs12FriendlyName is not supported by this server; refusing rather than returning over-broad results
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate does not find the object (0 others found)
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate does not find the object (0 others found)
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Period*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: General Failure: KMIP GeneralFailure (0x00000100): QuantumSafe=true claimed for non-PQC algorithm Aes
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by RotateAutomatic is not supported by this server; refusing rather than returning over-broad results
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by RotateInterval is not supported by this server; refusing rather than returning over-broad results
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Sensitive is not supported by this server; refusing rather than returning over-broad results
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by UsageLimits is not supported by this server; refusing rather than returning over-broad results
- **Logout**
    - *the ticket stops working*. Sent: Login; Logout (Ticket); Query with the Ticket as a Credential (must fail).
        - every configuration: wrong result: the ticket still works after Logout
- **Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation Notify is not supported by this server
- **PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: library error at PKCS#11: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: PKCS#11 Return Code must be a Enumeration, found a Integer
- **Put**
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation Put is not supported by this server
- **Query**
    - *Query Extension List*. Sent: Query with Query Extension List.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *Query Storage Protection Masks*. Sent: Query with Query Storage Protection Masks.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: unexpected Protection Storage Mask in Response Payload
- **Query Asynchronous Requests**
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll.
        - every configuration: wrong result: 0 requests are listed, none of them the pending Create
- **Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation ReProvision is not supported by this server
- **Re-certify**
    - *a certificate the server issued*. Sent: Certify; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get; Get Attributes (Link).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
- **Re-key**
    - *an Active AES key*. Sent: Create; Activate; Re-key; Get the new key; Export the old key; Get Attributes (Link) of both.
        - every configuration: wrong result: Export: the response has no object
- **Set Constraints**
    - *a constraint every object of this suite satisfies, then none*. Sent: Set Constraints (Object Types: all eight); Get Constraints; Set Constraints (none); Get Constraints.
        - every configuration: server refuses Set Constraints (none): Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x420168 (Constraints)
- **Set Defaults**
    - *Query Defaults Information returns them*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (none).
        - every configuration: wrong result: Query Defaults Information does not return the default that was set
- **Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Validate**
    - *a certificate on the server*. Sent: Certify; Validate (Unique Identifier).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
### Messages: batches and the Asynchronous Indicator

- **Batch: ID Placeholder**
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - every configuration: not in this version: KMIP 3.0 requires the Unique Identifier
### Connection: TLS and the network

- **TLS 1.2**
    - *nothing newer offered*. Sent: Query (Server Information), offering TLS 1.2 at most.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (tlsv1 alert protocol version)
### Managed objects

- **Certificate**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - every configuration: wrong result: Get returned a Symmetric Key with a X.509 key block
- **Certificate Request**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Missing Data: KMIP MissingData (0x00000006): Register requires CryptographicAlgorithm (in Attributes or KeyBlock)
- **Public Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- **Private Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- **Split Key**
    - *Get a part that Create Split Key made*. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
        - every configuration: wrong result: part 1 is a Symmetric Key with a Raw key block
    - *Register and Get*. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
- **Secret Data**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Missing Data: KMIP MissingData (0x00000006): no CryptographicAlgorithm in template and policy supplied no default
- **PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create supports SymmetricKey \| SecretData only; got PgpKey
- **One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Invalid Field: KMIP InvalidField (0x00000007): Credential Type 0x4 unknown
- **Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Missing Data: KMIP MissingData (0x00000006): CredentialType 0x5 requires PasswordCredential structure
### Base objects

- **Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps (48 bytes) is not the key
- **Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps (48 bytes) is not the key
- **Extension Information**
    - *returned by Query Extension List*. Sent: Query with Query Extension List.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *returned by Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
- **Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
- **Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
- **Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
- **Validation Information**
    - *returned by Query Validations*. Sent: Query with Query Validations.
        - every configuration: wrong result: the response has no Validation Information
- **Authenticated Encryption Additional Data**
    - *AES-GCM with additional data*. Sent: Register (AES-256); Encrypt (AES, GCM, Additional Data); open with OpenSSL; Decrypt with other Additional Data (must fail).
        - every configuration: server refuses Encrypt: Invalid Message: KMIP InvalidMessage (0x00000004): missing-iv
### Transparent key structures

- **RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPrivateKey material to requested Pkcs8
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- **RSA Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPublicKey material to requested Pkcs8
- **DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- **DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- **EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentEcPrivateKey material to requested Pkcs8
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
### Key format types

- **Symmetric Key: Opaque**
    - *Get asking for the format*. Sent: Create (AES-256); Get (Key Format Type Opaque).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested OpaqueObject
- **RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected PKCS#1
- **RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPrivateKey material to requested Pkcs8
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested TransparentRsaPrivateKey
- **RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected PKCS#1
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs1
    - *Register in the format and Get*. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (PKCS#8).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs1 material to requested Pkcs8
- **RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8
- **RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPublicKey material to requested Pkcs8
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentRsaPublicKey
- **RSA Public Key: X.509**
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8
- **EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentEcPrivateKey material to requested Pkcs8
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected Transparent EC Private Key
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested TransparentEcPrivateKey
- **EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested EcPrivateKey
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored EcPrivateKey material to requested Pkcs8
- **EC Public Key: Transparent EC Public Key**
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected Transparent EC Public Key
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
- **EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8
- **EC Public Key: X.509**
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (Transparent EC Public Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
- **Certificate: X.509**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - every configuration: wrong result: Get returned a Symmetric Key with a X.509 key block
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier.
        - every configuration: server refuses Signature Verify: Permission Denied: KMIP PermissionDenied (0x0000000c): Verify: CKA_SIGN/CKA_ENCAPSULATE/etc. denied
- **Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Missing Data: KMIP MissingData (0x00000006): Register requires CryptographicAlgorithm (in Attributes or KeyBlock)
- **Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
- **ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- **Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
### Algorithms: symmetric key generation (Create)

- **AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: KMIP InvalidField (0x00000007): Create: bad arguments
- **ChaCha20-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "ChaCha20" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- **ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "ChaCha20-Poly1305" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- **HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
- **HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
- **HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "HMAC-SHA3-256" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- **HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "HMAC-SHA3-512" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- **3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2 for Cryptographic Algorithm
- **Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x11 for Cryptographic Algorithm
- **ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x29 for Cryptographic Algorithm
- **SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2d for Cryptographic Algorithm
- **Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x19 for Cryptographic Algorithm
- **Secret Data (Create)**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Missing Data: KMIP MissingData (0x00000006): no CryptographicAlgorithm in template and policy supplied no default
### Algorithms: key pairs (Create Key Pair)

- **RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): RSA CryptographicLength 1024 out of supported range 2048..=4096
- **RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "DSA"
- **DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- **ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
### Algorithms and modes: Encrypt and Decrypt

- **AES-CBC (PKCS#5 padding)**
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: wrong result: the ciphertext (2e93860f4bddcc42…a79e5f308baeb73c (48 bytes)) is not the one OpenSSL computes (2e93860f4bddcc42…9b2fedb17afaa2eb (64 bytes))
- **AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode CFB (0x04) is not supported
- **AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode XTS (0x0b) is not supported
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode XTS (0x0b) is not supported
- **AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode NISTKeyWrap (0x0d) is not supported
- **AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode AESKeyWrapPadding (0x0c) is not supported
- **ChaCha20-Poly1305**
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: wrong result: no Authenticated Encryption Tag in the response
- **3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2 for Cryptographic Algorithm
- **RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA-OAEP: Hashing Algorithm Sha1 is not supported (supported: SHA-256, SHA-384, SHA-512)
- **RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA Encrypt/Decrypt: Padding Method PKCS1 v1.5 (0x08) is not supported (engine implements RSAES-OAEP only)
- **ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **Salsa sealed box (X25519)**
    - *an X25519 pair*. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Encrypt: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Ecdh has no Encrypt mechanism
### Algorithms: Sign and Signature Verify

- **RSASSA-PSS, SHA-256**
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
- **RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA Sign/Verify: Hashing Algorithm Sha1 is not supported (supported: SHA-256, SHA-384, SHA-512)
- **RSA PKCS#1 v1.5, SHA-384**
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
- **RSA PKCS#1 v1.5, SHA-512**
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
- **ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- **Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
### Algorithms: MAC and MAC Verify

- **HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
- **HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
- **HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
- **HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
- **HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
- **AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
- **AES-GMAC**
    - *AES-256*. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
### Algorithms: Hash

- **MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Md5 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
- **SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Sha1 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
- **SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Sha224 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
- **RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Ripemd160 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
### Algorithms: Derive Key

- **PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): PBKDF2 PRF hash Sha1 not supported (SHA-256/384/512)
- **HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Hkdf is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- **HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Hkdf is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- **ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Encrypt is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- **NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Nist800_108F is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- **Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare.
        - every configuration: server refuses Derive Key: Invalid Field: KMIP InvalidField (0x00000007): DeriveKey: additional base object urn:pqctoday:obj:\<id\> must be SecretData (implicit Derivation Data per §7.13); got PublicKey
- **AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method AwsSigV4 is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
### Algorithms: key wrapping (Get, Export, Register, Import)

- **AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps (48 bytes) is not the key
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps is not the key
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- **AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps (48 bytes) is not the key
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps is not the key
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- **AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Block Cipher Mode 0x9 not supported for wrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Export: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Block Cipher Mode 0x9 not supported for wrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): Block Cipher Mode 0x9 not supported for unwrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- **RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - every configuration: server refuses Register: Invalid Field: KMIP InvalidField (0x00000007): Register:unwrap: key type inconsistent with mechanism
- **RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
- **ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **Salsa sealed box (X25519)**
    - *Get wrapped with a X25519 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- **Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information).
        - every configuration: server refuses Get: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x420094 (Encryption Key Information / Unique Identifier)
### Attributes

- **Always Sensitive**
    - *true for a key created sensitive*. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
        - every configuration: wrong result: Get Attributes returns Some(AlwaysSensitive(false))
- **Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Certificate Attributes**
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
- **Certificate Length**
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
- **Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
- **Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the private key.
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Comment**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - every configuration: wrong result: the attribute is CompromiseOccurrenceDate(1797070449)
- **Contact Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - every configuration: wrong result: Get Attributes does not return the link to the credential
- **Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **Cryptographic Parameters**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Deactivation Date**
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - every configuration: wrong result: Get Attributes does not return the Deactivation Reason that was given
- **Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Description**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Extractable**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes returns [Extractable(true)]
    - *a key that is not extractable is not returned*. Sent: Create (AES-256, Extractable false); Get.
        - every configuration: wrong result: Get returns Symmetric Key with a Raw key block
- **Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *set by the server: Link after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Link).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **Name**
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Non Unique Name Attribute: KMIP NonUniqueNameAttribute (0x00000035): Name "kmipkit-interop-named" already assigned to another managed object
- **Never Extractable**
    - *true for a key created not extractable*. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
        - every configuration: wrong result: Get Attributes returns Some(NeverExtractable(false))
- **NIST Key Type**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65); Get Attributes (NIST Security Category) of the private key.
        - every configuration: wrong result: Get Attributes does not return the category 3
- **Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
- **Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Process Start Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Protect Stop Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Protection Level**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x42013d (New Attribute)
- **Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x42013d (New Attribute)
- **Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - every configuration: server refuses Create: General Failure: KMIP GeneralFailure (0x00000100): QuantumSafe=true claimed for non-PQC algorithm Aes
- **Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
- **Sensitive**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes returns [Sensitive(false)]
    - *a sensitive key is not returned in the clear*. Sent: Create (AES-256, Sensitive true); Get.
        - every configuration: wrong result: Get returns Symmetric Key with a Raw key block
- **Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once; Get Attributes (Signature Verify Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Usage Limits**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
### What each KMIP version defines

- **Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - every configuration: server refuses Get: Object Not Found: KMIP ObjectNotFound (0x00000037): UID "\<name\>" not found
## 20. Every check

One line per check: what was sent and, when the check noted something, what the server answered. "pass" without more means every configuration passed the standard way.

### Operations by KMIP version

- **Activate**
    - *a Pre-Active key*: pass. Sent: Create; Activate; Get Attributes (State).
- **Add Attribute**
    - *a single-valued attribute not yet set*: pass. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
    - *another instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
        - every configuration: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
- **Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x420162 (Adjustment Value): expected Integer or LongInteger
- **Archive**
    - *an Active key*: pass. Sent: Create; Archive.
- **Cancel**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
- **Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get; parse the certificate.
        - every configuration: server refuses Certify: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; verify the signature with the issuer's certificate.
        - every configuration: server refuses Certify: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an authority of the server*. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- **Check**
    - *Cryptographic Usage Mask*: pass. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail or return the allowed mask).
        - noted: Check (Sign) refused with Incompatible Cryptographic Usage Mask
- **Create**
    - *AES-256 symmetric key*: pass. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
- **Create Credential**
    - *a password*: pass. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
    - *a device*: pass. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Invalid Field: KMIP InvalidField (0x00000007): Credential Type 0x4 unknown
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Missing Data: KMIP MissingData (0x00000006): CredentialType 0x5 requires PasswordCredential structure
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - every configuration: wrong result: the Object Type is not Certificate
- **Create Group**
    - *with a Name*: pass. Sent: Create Group (Name); Get Attributes (Object Type).
- **Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- **Create Split Key**
    - *a new key, XOR*: pass. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
    - *an existing key, XOR*: pass. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
    - *a new key, Polynomial Sharing GF(2^8)*: pass. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
    - *a new key, Polynomial Sharing GF(2^16)*: pass. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
    - *a new key, Polynomial Sharing Prime Field*: pass. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
- **Create User**
    - *with a password*: pass. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
- **Deactivate**
    - *an Active key*: pass. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
- **Decapsulate**
    - *ML-KEM-768*: pass. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both secrets, which must be the same.
        - every configuration: server refuses Encapsulate: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Encapsulate requires an ML-KEM, composite ML-KEM, hybrid KEM, classical ECDH/X25519/X448, FrodoKEM, or Classic McEliece key; Rsa is not
- **Decrypt**
    - *AES-256-GCM, encrypted here*: pass. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
- **Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation DelegatedLogin is not supported by this server
- **Delete Attribute**
    - *by Attribute Reference*. Sent: Create; Add Attribute (Comment); Delete Attribute (Attribute Reference: Comment); Get Attributes.
        - every configuration: server refuses Delete Attribute: Item Not Found: KMIP ItemNotFound (0x00000001): attribute Comment not present on urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Delete Attribute: Item Not Found: KMIP ItemNotFound (0x00000001): attribute Comment not present on urn:pqctoday:obj:\<id\>
    - *by Current Attribute*. Sent: Create with two Names; Delete Attribute (Current Attribute: one Name); Get Attributes.
        - every configuration: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
- **Derive Key**
    - *PBKDF2 with HMAC-SHA256*: pass. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
- **Destroy**
    - *a Pre-Active key*: pass. Sent: Create; Destroy; Get (must fail); Get Attributes (State).
        - noted: Get after Destroy: Object Destroyed
    - *an Active key is refused*: pass. Sent: Create; Activate; Destroy (must fail).
        - noted: refused with Wrong Key Lifecycle State
- **Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 3.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- **Encapsulate**
    - *ML-KEM-768*: pass. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key; Get the new secret.
        - noted: 1088 bytes encapsulated
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key; Get the new secret.
        - every configuration: server refuses Encapsulate: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Encapsulate requires an ML-KEM, composite ML-KEM, hybrid KEM, classical ECDH/X25519/X448, FrodoKEM, or Classic McEliece key; Rsa is not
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
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Usage Mask, State, Initial Date, Cryptographic Length, Name, Sensitive, Always Sensitive, Extractable, Never Extractable, Fresh, Object Class, Key Format Type, Digest, Random Number Generator, Last Change Date, Original Creation Date, Short Unique Identifier, Protection Storage Mask, Lease Time
- **Get Attributes**
    - *named attributes*: pass. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
    - *all attributes, as the library reads them*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Usage Mask, State, Initial Date, Cryptographic Length, Name, Last Change Date, Original Creation Date, Sensitive, Extractable, Always Sensitive, Never Extractable, Fresh, Short Unique Identifier, Object Class, Key Format Type, Lease Time, Protection Storage Mask, Digest, Random Number Generator
    - *all attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Usage Mask, State, Initial Date, Cryptographic Length, Name, Last Change Date, Original Creation Date, Sensitive, Extractable, Always Sensitive, Never Extractable, Fresh, Short Unique Identifier, Object Class, Key Format Type, Lease Time, Protection Storage Mask, Digest, Random Number Generator
- **Get Constraints**
    - *with no constraints set*. Sent: Get Constraints.
        - every configuration: wrong result: Get Constraints returned Some(Constraints { constraints: [Constraint { object_types: Some(ObjectTypes { object_types: [Certificate, SymmetricKey, PublicKey, PrivateKey, SplitKey, SecretData, OpaqueObject, PgpKey, CertificateRequest] }), object_groups: None, attributes: None }] })
- **Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
        - every configuration: server refuses Get Usage Allocation: Attribute Not Found: KMIP AttributeNotFound (0x00000021): UID "urn:pqctoday:obj:\<id\>" has no Usage Limits attribute
        - noted: the standard way: server refuses Get Usage Allocation: Attribute Not Found: KMIP AttributeNotFound (0x00000021): UID "urn:pqctoday:obj:\<id\>" has no Usage Limits attribute
- **Hash**
    - *SHA-256*: pass. Sent: Hash (SHA-256); compare with OpenSSL.
- **Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - every configuration: wrong result: the State is Pre-Active, expected Active
    - *Replace Existing*: pass. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - noted: a second Import without Replace Existing: Object Already Exists
- **Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Interop is disabled; §6.1.32 forbids it on a production server (start with --enable-interop for conformance runs)
- **Join Split Key**
    - *the threshold of the parts of an existing key, XOR*. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
        - noted: the standard way: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
        - noted: the standard way: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
        - noted: the standard way: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
        - noted: the standard way: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
- **Locate**
    - *by Name*: pass. Sent: Create with a Name; Locate (Name).
    - *by several attributes*: pass. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length).
    - *Maximum Items and Offset Items*: pass. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - noted: Located Items: None
    - *without Maximum Items: the server's own limit, and Offset Items past it*: pass. Sent: Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items.
        - noted: 0 identifiers, without Located Items: a limit of the server cannot be seen
    - *by State*: pass. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
    - *by Activation Date*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by AlternativeName is not supported by this server; refusing rather than returning over-broad results
    - *by Application Specific Information*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Comment is not supported by this server; refusing rather than returning over-broad results
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by ContactInformation is not supported by this server; refusing rather than returning over-broad results
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by CryptographicParameters is not supported by this server; refusing rather than returning over-broad results
    - *by Cryptographic Usage Mask*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
    - *by Deactivation Date*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Description is not supported by this server; refusing rather than returning over-broad results
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Extractable is not supported by this server; refusing rather than returning over-broad results
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Pkcs12FriendlyName is not supported by this server; refusing rather than returning over-broad results
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate does not find the object (0 others found)
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate does not find the object (0 others found)
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Period*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: General Failure: KMIP GeneralFailure (0x00000100): QuantumSafe=true claimed for non-PQC algorithm Aes
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by RotateAutomatic is not supported by this server; refusing rather than returning over-broad results
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by RotateInterval is not supported by this server; refusing rather than returning over-broad results
    - *by Rotate Name*: pass. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Sensitive is not supported by this server; refusing rather than returning over-broad results
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by UsageLimits is not supported by this server; refusing rather than returning over-broad results
    - *by Vendor Attribute*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Create another without it; Locate (the attribute).
- **Log**
    - *a message*: pass. Sent: Log with a Log Message.
- **Login**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 16 bytes
- **Logout**
    - *the ticket stops working*. Sent: Login; Logout (Ticket); Query with the Ticket as a Credential (must fail).
        - every configuration: wrong result: the ticket still works after Logout
- **MAC**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- **MAC Verify**
    - *HMAC-SHA256, computed here*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
- **Modify Attribute**
    - *a single-valued attribute*: pass. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
    - *one instance of a multi-valued attribute*: pass. Sent: Create with a Name; Modify Attribute (Current Attribute: the Name, New Attribute: another Name); Get Attributes.
- **Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation Notify is not supported by this server
- **Obliterate**
    - *a Pre-Active key*: pass. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - noted: Get Attributes after Obliterate: Item Not Found
- **Obtain Lease**
    - *a key*: pass. Sent: Create; Obtain Lease.
- **PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: library error at PKCS#11: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: PKCS#11 Return Code must be a Enumeration, found a Integer
- **Ping**
    - *plain*: pass. Sent: Ping.
- **Poll**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
- **Process**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
    - *a pending Create*: pass. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, which must not answer Operation Pending.
- **Put**
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation Put is not supported by this server
- **Query**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Query, Create, Create Key Pair, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Set Attribute, Adjust Attribute, Locate, Activate, Revoke, Destroy, Encrypt, Decrypt, Sign, Signature Verify, Encapsulate, Decapsulate, Interop, Register, Import, Export, Deactivate, Check, Obtain Lease, Archive, Recover, Create Split Key, Join Split Key, Obliterate, Discover Versions, Ping, MAC, MAC Verify, Hash, Create Credential, Create Group, Create User, Log, Login, Logout, RNG Retrieve, RNG Seed, PKCS#11, Get Usage Allocation, Get Constraints, Set Constraints, Set Defaults, Set Endpoint Role, Derive Key, Re-key, Re-key Key Pair, Validate, Certify, Re-certify, Poll, Cancel, Process, Query Asynchronous Requests
        - noted: object types: Certificate, Symmetric Key, Public Key, Private Key, Secret Data, Opaque Object, Split Key, User, Group, Password Credential, Device Credential, One Time Password Credential, Hashed Password Credential
        - noted: vendor: Some("pqctoday-hsm")
    - *Query Application Namespaces*: pass. Sent: Query with Query Application Namespaces.
    - *Query Extension List*. Sent: Query with Query Extension List.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *Query Attestation Types*: pass. Sent: Query with Query Attestation Types.
    - *Query RNGs*: pass. Sent: Query with Query RNGs.
    - *Query Validations*: pass. Sent: Query with Query Validations.
    - *Query Profiles*: pass. Sent: Query with Query Profiles.
    - *Query Capabilities*: pass. Sent: Query with Query Capabilities.
    - *Query Client Registration Methods*: pass. Sent: Query with Query Client Registration Methods.
    - *Query Defaults Information*: pass. Sent: Query with Query Defaults Information.
    - *Query Storage Protection Masks*. Sent: Query with Query Storage Protection Masks.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: unexpected Protection Storage Mask in Response Payload
    - *Query Credential Information*: pass. Sent: Query with Query Credential Information.
- **Query Asynchronous Requests**
    - *all requests*: pass. Sent: Query Asynchronous Requests with no filter.
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll.
        - every configuration: wrong result: 0 requests are listed, none of them the pending Create
- **RNG Retrieve**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **RNG Seed**
    - *32 bytes*: pass. Sent: RNG Seed (Data: 32 bytes).
        - noted: Data Length in the response: 32
- **Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation ReProvision is not supported by this server
- **Re-certify**
    - *a certificate the server issued*. Sent: Certify; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get; Get Attributes (Link).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- **Re-key**
    - *an Active AES key*. Sent: Create; Activate; Re-key; Get the new key; Export the old key; Get Attributes (Link) of both.
        - every configuration: wrong result: Export: the response has no object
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
        - every configuration: server refuses Set Constraints (none): Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x420168 (Constraints)
- **Set Defaults**
    - *a default Cryptographic Length for symmetric keys*: pass. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (none).
    - *Query Defaults Information returns them*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (none).
        - every configuration: wrong result: Query Defaults Information does not return the default that was set
- **Set Endpoint Role**
    - *the client asks to be the server*: pass. Sent: Set Endpoint Role (Server).
- **Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*: pass. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
- **Validate**
    - *a certificate in the request*: pass. Sent: Validate (Certificate: self-signed, made here).
        - noted: Validity Indicator: Valid
    - *a certificate on the server*. Sent: Certify; Validate (Unique Identifier).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
### Messages: batches and the Asynchronous Indicator

- **Batch: several operations in one message**
    - *Create, Create and Query*: pass. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
- **Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*: pass. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder.
        - every configuration: not in this version: KMIP 3.0 requires the Unique Identifier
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
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header.
        - noted: the server's answer: Operation Pending
### Connection: TLS and the network

- **TLS 1.2**
    - *nothing newer offered*. Sent: Query (Server Information), offering TLS 1.2 at most.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (tlsv1 alert protocol version)
- **TLS 1.3**
    - *nothing older accepted*: pass. Sent: Query (Server Information), accepting TLS 1.3 only.
- **IPv6**: nothing tried.
### Managed objects

- **Certificate**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - every configuration: wrong result: Get returned a Symmetric Key with a X.509 key block
- **Certificate Request**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Missing Data: KMIP MissingData (0x00000006): Register requires CryptographicAlgorithm (in Attributes or KeyBlock)
- **Symmetric Key**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES-256); Get.
    - *Register and Get*: pass. Sent: Register (Symmetric Key, Raw); Get.
- **Public Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *Register and Get*: pass. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get.
- **Private Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *Register and Get*: pass. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
- **Split Key**
    - *Get a part that Create Split Key made*. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
        - every configuration: wrong result: part 1 is a Symmetric Key with a Raw key block
    - *Register and Get*. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
- **Secret Data**
    - *Register and Get*: pass. Sent: Register (Secret Data, Password, Raw); Get.
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Missing Data: KMIP MissingData (0x00000006): no CryptographicAlgorithm in template and policy supplied no default
- **Opaque Object**
    - *Register and Get*: pass. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
- **PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create supports SymmetricKey \| SecretData only; got PgpKey
    - *Register a key block made here*: pass. Sent: Register (PGP Key, version 4, Raw key block with arbitrary bytes).
        - noted: refused as not an OpenPGP key: Missing Data: KMIP MissingData (0x00000006): Register requires CryptographicAlgorithm (in Attributes or KeyBlock)
- **User**
    - *with a password*: pass. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
- **Group**
    - *with a Name*: pass. Sent: Create Group (Name); Get Attributes (Object Type).
- **Password Credential**
    - *a password*: pass. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
- **Device Credential**
    - *a device*: pass. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
- **One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Invalid Field: KMIP InvalidField (0x00000007): Credential Type 0x4 unknown
- **Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Missing Data: KMIP MissingData (0x00000006): CredentialType 0x5 requires PasswordCredential structure
### Base objects

- **Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
- **Credential**
    - *a ticket that authenticates later requests*: pass. Sent: Login (Lease Time 60 s, Request Count 5); Query with the Ticket as a Credential.
        - noted: ticket of 16 bytes
    - *Username and Password in the request header*: pass. Sent: Query with a Credential (Username and Password).
    - *Device in the request header*: pass. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
- **Key Block**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- **Key Value**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- **Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps (48 bytes) is not the key
- **Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps (48 bytes) is not the key
- **Server Information**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Query, Create, Create Key Pair, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Set Attribute, Adjust Attribute, Locate, Activate, Revoke, Destroy, Encrypt, Decrypt, Sign, Signature Verify, Encapsulate, Decapsulate, Interop, Register, Import, Export, Deactivate, Check, Obtain Lease, Archive, Recover, Create Split Key, Join Split Key, Obliterate, Discover Versions, Ping, MAC, MAC Verify, Hash, Create Credential, Create Group, Create User, Log, Login, Logout, RNG Retrieve, RNG Seed, PKCS#11, Get Usage Allocation, Get Constraints, Set Constraints, Set Defaults, Set Endpoint Role, Derive Key, Re-key, Re-key Key Pair, Validate, Certify, Re-certify, Poll, Cancel, Process, Query Asynchronous Requests
        - noted: object types: Certificate, Symmetric Key, Public Key, Private Key, Secret Data, Opaque Object, Split Key, User, Group, Password Credential, Device Credential, One Time Password Credential, Hashed Password Credential
        - noted: vendor: Some("pqctoday-hsm")
- **Extension Information**
    - *returned by Query Extension List*. Sent: Query with Query Extension List.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *returned by Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
- **Data**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- **Data Length**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- **Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **MAC Data**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- **Nonce**
    - *IV/Counter/Nonce given by the client*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
- **Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
- **Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
- **Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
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
        - every configuration: server refuses Encrypt: Invalid Message: KMIP InvalidMessage (0x00000004): missing-iv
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
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPrivateKey material to requested Pkcs8
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- **RSA Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPublicKey material to requested Pkcs8
- **DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- **DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- **EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentEcPrivateKey material to requested Pkcs8
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
### Key format types

- **Symmetric Key: Raw**
    - *the default format of Get*: pass. Sent: Create (AES-256); Get without Key Format Type.
    - *Get and Export asking for the format*: pass. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
- **Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*: pass. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get; Get (Key Format Type Transparent Symmetric Key).
    - *Get a key the server generated*: pass. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
- **Symmetric Key: Opaque**
    - *Get asking for the format*. Sent: Create (AES-256); Get (Key Format Type Opaque).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested OpaqueObject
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
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPrivateKey material to requested Pkcs8
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested TransparentRsaPrivateKey
- **RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected PKCS#1
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs1
    - *Register in the format and Get*. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (PKCS#8).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs1 material to requested Pkcs8
- **RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
- **RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPublicKey material to requested Pkcs8
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentRsaPublicKey
- **RSA Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8
- **EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentEcPrivateKey material to requested Pkcs8
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected Transparent EC Private Key
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested TransparentEcPrivateKey
- **EC Private Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
- **EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested EcPrivateKey
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored EcPrivateKey material to requested Pkcs8
- **EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected Transparent EC Public Key
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
- **EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
- **EC Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (Transparent EC Public Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
- **DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- **DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
- **Certificate: X.509**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - every configuration: wrong result: Get returned a Symmetric Key with a X.509 key block
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier.
        - every configuration: server refuses Signature Verify: Permission Denied: KMIP PermissionDenied (0x0000000c): Verify: CKA_SIGN/CKA_ENCAPSULATE/etc. denied
- **Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Missing Data: KMIP MissingData (0x00000006): Register requires CryptographicAlgorithm (in Attributes or KeyBlock)
- **Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
- **ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- **Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
### Algorithms: symmetric key generation (Create)

- **AES-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-192**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: KMIP InvalidField (0x00000007): Create: bad arguments
- **ChaCha20-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "ChaCha20" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- **ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "ChaCha20-Poly1305" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- **HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
- **HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
- **HMAC-SHA256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA384**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA512**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- **HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "HMAC-SHA3-256" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- **HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "HMAC-SHA3-512" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- **3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2 for Cryptographic Algorithm
- **Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x11 for Cryptographic Algorithm
- **ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x29 for Cryptographic Algorithm
- **SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2d for Cryptographic Algorithm
- **Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x19 for Cryptographic Algorithm
- **Secret Data (Create)**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Missing Data: KMIP MissingData (0x00000006): no CryptographicAlgorithm in template and policy supplied no default
### Algorithms: key pairs (Create Key Pair)

- **RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): RSA CryptographicLength 1024 out of supported range 2048..=4096
- **RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "DSA"
- **DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- **ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
- **SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
### Algorithms and modes: Encrypt and Decrypt

- **AES-GCM**
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-192*: pass. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CBC (PKCS#5 padding)**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: wrong result: the ciphertext (2e93860f4bddcc42…a79e5f308baeb73c (48 bytes)) is not the one OpenSSL computes (2e93860f4bddcc42…9b2fedb17afaa2eb (64 bytes))
- **AES-CBC (no padding)**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-ECB**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, PKCS5*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CTR**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode CFB (0x04) is not supported
- **AES-OFB**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-CCM**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode XTS (0x0b) is not supported
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode XTS (0x0b) is not supported
- **AES-GCM-SIV**: nothing tried.
- **AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode NISTKeyWrap (0x0d) is not supported
- **AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode AESKeyWrapPadding (0x0c) is not supported
- **ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*: pass. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: wrong result: no Authenticated Encryption Tag in the response
- **ChaCha20**
    - *a 12-byte nonce (RFC 8439)*: pass. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *an 8-byte nonce (the original ChaCha20)*: pass. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- **3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2 for Cryptographic Algorithm
- **RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA-OAEP: Hashing Algorithm Sha1 is not supported (supported: SHA-256, SHA-384, SHA-512)
    - *Hashing Algorithm SHA-256*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-384*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-512*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *SHA-256, with Mask Generator MGF1 and its Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
- **RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA Encrypt/Decrypt: Padding Method PKCS1 v1.5 (0x08) is not supported (engine implements RSAES-OAEP only)
- **RSA-OAEP with AES-128-GCM (hybrid)**
    - *an RSA key, Cryptographic Algorithm AES*: pass. Sent: Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key.
        - noted: 256 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
- **ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **Salsa sealed box (X25519)**
    - *an X25519 pair*. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Encrypt: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Ecdh has no Encrypt mechanism
### Algorithms: Sign and Signature Verify

- **RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
- **RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA Sign/Verify: Hashing Algorithm Sha1 is not supported (supported: SHA-256, SHA-384, SHA-512)
- **RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- **RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
- **RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
- **ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
        - noted: a signature of 64 bytes
- **Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs8
        - noted: a signature of 114 bytes
- **Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- **Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- **ML-DSA-65**
    - *by name*: pass. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - noted: a signature of 3309 bytes
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - noted: a signature of 3309 bytes
    - *with a Context String*: pass. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
### Algorithms: MAC and MAC Verify

- **HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
- **HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
- **HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
- **HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- **HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- **HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- **HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
- **HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- **HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
- **HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- **AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
- **AES-GMAC**
    - *AES-256*. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
### Algorithms: Hash

- **MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Md5 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
- **SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Sha1 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
- **SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Sha224 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
- **SHA-256**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-384**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-512**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-512/224**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- **SHA-512/256**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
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
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Ripemd160 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
### Algorithms: Derive Key

- **PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): PBKDF2 PRF hash Sha1 not supported (SHA-256/384/512)
- **PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- **PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- **HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Hkdf is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- **HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Hkdf is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- **HASH, SHA-256**
    - *the hash of the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
- **HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
- **ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Encrypt is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- **NIST 800-108-C**
    - *from an AES-256 key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
- **NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Nist800_108F is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- **NIST 800-108-DPI**
    - *from an AES-256 key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
- **Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare.
        - every configuration: server refuses Derive Key: Invalid Field: KMIP InvalidField (0x00000007): DeriveKey: additional base object urn:pqctoday:obj:\<id\> must be SecretData (implicit Derivation Data per §7.13); got PublicKey
        - noted: the standard way: server refuses Derive Key: Invalid Field: KMIP InvalidField (0x00000007): DeriveKey: additional base object urn:pqctoday:obj:\<id\> must be SecretData (implicit Derivation Data per §7.13); got PublicKey
- **AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128).
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method AwsSigV4 is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
### Algorithms: key wrapping (Get, Export, Register, Import)

- **AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps (48 bytes) is not the key
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps is not the key
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- **AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps (48 bytes) is not the key
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: what OpenSSL unwraps is not the key
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- **AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Block Cipher Mode 0x9 not supported for wrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Export: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Block Cipher Mode 0x9 not supported for wrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): Block Cipher Mode 0x9 not supported for unwrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- **RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - every configuration: server refuses Register: Invalid Field: KMIP InvalidField (0x00000007): Register:unwrap: key type inconsistent with mechanism
- **RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
- **RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
- **ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **Salsa sealed box (X25519)**
    - *Get wrapped with a X25519 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- **Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - noted: Encoding Option in the response: None
        - noted: the unwrapped data is a TTLV-encoded Key Value
- **Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information).
        - every configuration: server refuses Get: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x420094 (Encryption Key Information / Unique Identifier)
### Attributes

- **Activation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Activation Date after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - noted: the server's value: ActivationDate(1797070447)
    - *a date in the past at Create makes the key Active*: pass. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
- **Alternative Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - noted: the server's value: AlwaysSensitive(false)
    - *true for a key created sensitive*. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
        - every configuration: wrong result: Get Attributes returns Some(AlwaysSensitive(false))
- **Application Specific Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - noted: the object had the attribute: set with Modify Attribute
- **Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - noted: the server's value: CertificateIssuerCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- **Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - noted: the server's value: CertificateLength(810)
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- **Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - noted: the server's value: CertificateType(X509)
- **Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the private key.
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Comment**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - noted: the server's value: CompromiseDate(1797070449)
- **Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - every configuration: wrong result: the attribute is CompromiseOccurrenceDate(1797070449)
        - noted: the server's value: CompromiseOccurrenceDate(1797070449)
- **Contact Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - every configuration: wrong result: Get Attributes does not return the link to the credential
- **Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - noted: the server's value: CryptographicAlgorithm(Aes)
- **Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - noted: the server's value: CryptographicLength(256)
- **Cryptographic Parameters**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Cryptographic Usage Mask**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
- **Deactivation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - every configuration: wrong result: Get Attributes does not return the Deactivation Reason that was given
- **Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Description**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - noted: the server's value: DestroyDate(1797070449)
- **Digest**
    - *set by the server: Digest after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Digest).
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([173, 242, 149, 138, 128, 198, 197, 255, 62, 13, 79, 229, 58, 189, 15, 179, 16, 140, 159, 93, 156, 53, 247, 9, 54, 158, 188, 46, 154, 11, 122, 75]), key_format_type: None })
- **Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Extractable**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes returns [Extractable(true)]
    - *set by the server: Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Extractable).
        - noted: the server's value: Extractable(true)
    - *a key that is not extractable is not returned*. Sent: Create (AES-256, Extractable false); Get.
        - every configuration: wrong result: Get returns Symmetric Key with a Raw key block
- **Fresh**
    - *set by the server: Fresh after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Fresh).
        - noted: the server's value: Fresh(true)
    - *false once the key has been returned*: pass. Sent: Create (AES-256); Get; Get Attributes (Fresh).
- **Group Link**
    - *set by the client when a key is created*: pass. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
- **Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Initial Date).
        - noted: the server's value: InitialDate(1797070449)
- **Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - noted: the server's value: KeyFormatType(Raw)
- **Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - noted: the server's value: LastChangeDate(1797070449)
- **Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Lease Time).
        - noted: the server's value: LeaseTime(3600)
- **Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *set by the server: Link after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Link).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- **Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Non Unique Name Attribute: KMIP NonUniqueNameAttribute (0x00000035): Name "kmipkit-interop-named" already assigned to another managed object
- **Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - noted: the server's value: NeverExtractable(false)
    - *true for a key created not extractable*. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
        - every configuration: wrong result: Get Attributes returns Some(NeverExtractable(false))
- **NIST Key Type**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65); Get Attributes (NIST Security Category) of the private key.
        - every configuration: wrong result: Get Attributes does not return the category 3
- **Object Class**
    - *User, for a key created without it*: pass. Sent: Create (AES-256); Get Attributes (Object Class).
- **Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
- **Object Type**
    - *set by the server: Object Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Object Type).
        - noted: the server's value: ObjectType(SymmetricKey)
- **Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - noted: the server's value: OriginalCreationDate(1797070449)
- **PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Process Start Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Protect Stop Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Protection Level**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x42013d (New Attribute)
- **Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x42013d (New Attribute)
- **Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - every configuration: server refuses Create: General Failure: KMIP GeneralFailure (0x00000100): QuantumSafe=true claimed for non-PQC algorithm Aes
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - noted: the server's value: RandomNumberGenerator(RngParameters { rng_algorithm: Unspecified, cryptographic_algorithm: None, cryptographic_length: None, hashing_algorithm: None, drbg_algorithm: None, recommended_curve: None, fips186_variation: None, prediction_resistance: None })
- **Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Rotate Automatic**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
- **Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **Rotate Interval**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - noted: the object had the attribute: set with Modify Attribute
- **Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *not true on the key that was replaced*: pass. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of the first key.
        - noted: the replaced key has no Rotate Latest
- **Rotate Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *written as a Text String, as KMIP 3.0 writes it*: pass. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
- **Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
- **Sensitive**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes returns [Sensitive(false)]
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Sensitive(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Sensitive).
        - noted: the server's value: Sensitive(false)
    - *a sensitive key is not returned in the clear*. Sent: Create (AES-256, Sensitive true); Get.
        - every configuration: wrong result: Get returns Symmetric Key with a Raw key block
- **Short Unique Identifier**
    - *set by the server, as the library reads it*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
    - *set by the server, accepting a Text String where the standard has a Byte String*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - noted: 8 bytes: "@\\"\\u{5ca}3�'z"
- **Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once; Get Attributes (Signature Verify Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- **State**
    - *set by the server: State after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (State).
        - noted: the server's value: State(Active)
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - noted: the server's value: State(Destroyed)
- **Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - noted: the server's value: UniqueIdentifier(Id("urn:pqctoday:obj:\<id\>"))
- **Usage Limits**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *the count goes down with use*: pass. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt three times; Get Attributes (Usage Limits).
        - noted: after three uses: None
- **Vendor Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- **X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
- **X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
### What each KMIP version defines

- **Query Operations: only operations of the version**
    - *the answer in this version*: pass. Sent: Query (Query Operations).
        - noted: 62 operations listed
- **Query Objects: only object types of the version**
    - *the answer in this version*: pass. Sent: Query (Query Objects).
        - noted: 13 object types listed
- **Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*: pass. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - noted: 22 attributes read
- **Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*: pass. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
- **Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*: pass. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
- **Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - every configuration: server refuses Get: Object Not Found: KMIP ObjectNotFound (0x00000037): UID "\<name\>" not found
        - noted: the standard way: server refuses Get: Object Not Found: KMIP ObjectNotFound (0x00000037): UID "\<name\>" not found
