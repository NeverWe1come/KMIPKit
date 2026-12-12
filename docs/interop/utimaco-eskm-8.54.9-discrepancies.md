# Utimaco ESKM 8.54.9: discrepancies

Analysis of the results in [`utimaco-eskm-8.54.9-results.md`](utimaco-eskm-8.54.9-results.md),
which `kmipkit-verify` (`verifications/rust`) generates.

- Server: Utimaco Enterprise Secure Key Manager 8.54.9, the virtual appliance
  (vESKM) on Hyper-V with a trial licence, KMIP on port 5696 (TTLV over TLS,
  mutual TLS). The server answers *Query* with the vendor identification
  `Utimaco Inc.` and no server name or version, which is why the report is
  titled "KMIP server". The same appliance was first measured as 8.50.0, on
  2026-12-11 ([what changed](#from-8500-to-8549)).
- Configuration: a local certificate authority signs the server's and the
  client's certificates, and is the one chosen for *Certify* and
  *Re-certify*; client certificate authentication; one user, with every KMIP
  permission of its group turned on, also on the group of objects
  `kmipkit-interop-group`, created for the run. The server refuses some
  algorithms as not FIPS approved.
- Client: KMIPKit 0.3.0 and what is unreleased after it, KMIP 2.0, 2.1 and
  3.0, run on 2026-12-12.
- Claims:
  [`utimaco-eskm-8.54.9.claims`](../../verifications/claims/utimaco-eskm-8.54.9.claims),
  transcribed from the vendor's User Guide of 8.54. It covers KMIP 2.0 and
  2.1, and the operations, managed objects and attributes: the guide details
  nothing of 3.0 and has no tables of formats or algorithms.
- Standards: the OASIS *KMIP Specification* 2.0, 2.1 and 3.0 in `KMIP-Docs/`.

"Verified" means a check of the suite showed it. "`kmipkit-probe`" means the
probe's report has the requests. "By hand" means a request
made apart from the suite showed it, with the library's Python package; what
was sent is described. "Not analysed" means the report has the failure and
nobody has yet decided whose it is. What was measured by hand on 8.50.0 (E4,
E5, E9) was not measured again on 8.54.9.

## Headline

582 checks in each of three configurations (1746 in total), each tried the
standard way and, if that does not pass, the flexible way.

| | TTLV/TLS |
|---|---:|
| KMIP 2.0 | 367 |
| KMIP 2.1 | 389 |
| KMIP 3.0 | 384 |

No check passes only the flexible way. Most of what does not pass is what
this server does not offer and refuses cleanly: algorithms that are not FIPS
approved, Curve25519 and Curve448, post-quantum algorithms, HKDF and the NIST
800-108 derivations, PGP keys, PKCS#11, XML and JSON. The rest is below.

- **Of what the vendor documents as supported, 184 of 206 pass with every
  check** ([below](#against-what-the-server-documents)): 106 operations,
  objects, attributes and others, in each of KMIP 2.0 and 2.1. Each of the
  other 22, in 11 rows, has its reason.
- **This is the first real server that speaks KMIP 3.0 to the library.** The
  library needed no change. The verifications did
  ([below](#what-the-runs-found-in-the-verifications)).
- **One setting is needed, and only in 2.x:** `UnreadableAttributes::Keep`
  (E2). `kmipkit-probe` measured it on both versions, and it is the built-in
  profile `utimaco_eskm`; the report of the verification does not show it,
  because the verification reads a full *Get Attributes* with that setting
  already on.
- **No defect of the library that contradicts the standard was found.** The
  six "library error" of the report are the library refusing the answer of
  E1. The three "transport error" are the server refusing TLS 1.3, which it
  does not document.
- **What only KMIP 3.0 has is mostly not measured.** *Deactivate*,
  *Obliterate*, *Create User*, *Create Group* and *Create Credential* answer
  *Permission Denied* to the user of the run, and the console has no
  permission for them. Over 3.0 the library's `retire` sends *Deactivate*.
- The same verification in C, Java, Python and Go gives the same outcome for
  every check.

## Summary of verdicts

| | What | Verdict | How |
|---|---|---|---|
| E1 | *Query Extension Map*: *Extension Type* is an Integer | ESKM | Verified |
| E2 | *Object Class*, an attribute of 3.0, in the answers of 2.0 and 2.1 | ESKM | `kmipkit-probe` |
| E3 | Withdrawn: *Discover Versions* is right | None | Verified |
| E4 | A key wrapped with an RSA key is always wrapped with PKCS#1 v1.5, whatever padding is asked for | ESKM | By hand |
| E5 | *Sign* with *Digested Data* hashes the digest again | ESKM | By hand |
| E6 | *Create Key Pair* of any EC key fails | Undetermined | By hand |
| E7 | *Import* does not keep the identifier it is given | ESKM | Verified |
| E8 | *Get* with no *Key Format Type* returns the format the key was registered in | ESKM | Verified |
| E9 | A public key registered as PKCS#8 is stored and then cannot be used, if it is EC | Ambiguous | By hand |

## E1. Extension Type is an Integer

*Query* with *Query Extension Map* is answered with *Extension Information*
structures whose *Extension Type* is an Integer. The table of the structure
*Extension Information* gives it the encoding "Enumeration (Item Type)", in
2.1 and 3.0 alike. The library does not read the response, and no setting
makes it: `UnreadableAttributes::Keep` is about attributes. `send_raw`
returns the payload as the server wrote it.

Checks: "Query / Query Extension Map" and "Extension Information / returned
by Query Extension Map", in the three versions.

## E2. Object Class in KMIP 2.0 and 2.1

*Get Attributes* with no list of attributes returns *Object Class*, which
exists from KMIP 3.0, also in a message of 2.0 or 2.1. By default the library
does not read a response with an attribute that is not of its version; with
`UnreadableAttributes::Keep` it reads the rest and keeps that one apart. This
is the one setting of the profile `kmipkit-probe` writes for this server.

## E3. Withdrawn

An earlier run said that *Discover Versions* ignores the versions the client
lists. It was a defect of the check: it listed 3.0, 2.1 and 2.0, and expected
only 2.1 and 2.0. The server answers the three, which is right. The check was
corrected in commit `a3973f4`.

## E4. RSA key wrapping is always PKCS#1 v1.5

Measured on 8.50.0. On 8.54.9 the server refuses to wrap with an RSA key at
all ([above](#from-8500-to-8549)).

*Get* with a *Key Wrapping Specification* (Wrapping Method Encrypt, an RSA
public key, Encoding Option No Encoding) was sent with five sets of
Cryptographic Parameters: Padding Method OAEP with SHA-256, OAEP with SHA-1,
OAEP with no hash, PKCS1 v1.5, and None with SHA-256. Each answer was
decrypted with the bare RSA operation, to see the padding: every one starts
with the bytes `00 02`, the padding of PKCS#1 v1.5, and holds the 32 bytes of
the key. No answer says so: the *Key Wrapping Data* repeats what was asked.

A client that asks for OAEP gets a key under a weaker padding without
knowing. The checks "RSA-OAEP / Get wrapped", for SHA-256 and SHA-1, fail
because OpenSSL cannot open the result as OAEP; "RSA-AES Key Wrap" fails
because the result has only the 256 bytes of one RSA block.

## E5. Sign with Digested Data hashes again

*Sign* was sent with *Digested Data*, the SHA-256 of a message, and the
parameters of RSASSA-PSS with SHA-256, then of ECDSA with SHA-256. The
signature does not verify over the message. It verifies over the digest
taken as the message: the server hashed what was already a digest. The table
of *Sign* calls the field "the digested data to be signed". With *Data* both
signatures verify over the message.

Checks: "Digested Data (RSASSA-PSS, SHA-256)" and "Digested Data (ECDSA
P-256, SHA-256)".

## E6. No EC key pair can be created

*Create Key Pair* was sent in 45 forms: the algorithm EC, ECDSA or ECDH; the
curves P-256, P-384 and P-521; with the length, the curve or both; and the
algorithm, length and curve in the common attributes, in those of each key,
or in all three. Every one is refused with *General Failure* (`FAILED`, or
`GENERATE_FAILED` when no curve is named). RSA pairs are created. EC keys
registered by the client sign and verify.

Whether the appliance can generate EC keys with another configuration or
licence was not found out, hence the verdict. The post-quantum algorithms are
refused otherwise (`MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength`).

## E7. Import does not keep the identifier

*Import* with a *Unique Identifier* stores the object under an identifier of
the server's. The check of *Replace Existing* then fails as a consequence: a
second *Import* "over" the first is another object.

## E8. The default format of Get is the format of Register

The specification has a table of the default *Key Format Type* by object,
which "SHALL be produced by KMIP servers": PKCS#1 for RSA keys, the
transparent structures for EC keys. This server returns a key in the format
it was registered in. The six checks "the default format of Get" show it.

It also converts only some formats to others: an RSA public key is returned
as X.509 only if it was registered so, and an EC public key is never returned
as PKCS#8.

## E9. Public keys as PKCS#8

The specification describes PKCS#8 as a format of private keys, and many
servers take a SubjectPublicKeyInfo under that name. This one stores an EC
public key registered so, and then refuses to use it (*Signature Verify*, or
*Get* in another format: `KERR4042:INVALID-KEY_FORMAT`). Registered as X.509
or as a Transparent EC Public Key the same key verifies signatures. RSA
public keys work in the three formats.

The verifications registered their public keys as PKCS#8 and now use X.509.

## Against what the server documents

The aim is that everything the ESKM documents as supported in KMIP 2.0 and
2.1 passes, and that what does not has a reason written here. The guide
(the User Guide of 8.54: tables 43, 165 and 166, and what it says of
batches, credentials, TLS and IPv6) documents 106 rows of the report as
supported: 206 claims, counting each of KMIP 2.0 and 2.1. **184 pass with
every check.** The other 22 are 11 rows, the same in both versions.

It started at 143 of 198, with the report of 8.50.0. What moved it:

| What | Rows it turned green |
|---|---|
| Checks that asked for more than KMIP does, corrected ([the list](#what-the-runs-found-in-the-verifications)) | Cancel, Poll, Process, Recover, Encrypt, Sensitive, Get Usage Allocation, Re-certify, the attributes of a certificate (six rows), Split Key, Validate, Key Value Location, Key Value Present |
| A group of objects created on the appliance, with permissions for the user's group | Object Group |
| New checks of what the guide documents and nothing checked | TLS 1.2, and one more check in Certify, Create Split Key and Credential |

### What does not pass, and why

| Row | Passes | What does not | Whose |
|---|---|---|---|
| Certify | 1 of 3 | The server certifies a PKCS#10 request with its Local CA, and that passes. It refuses to certify a public key from attributes (*Permission Denied* if a subject is given, `KERR4058:Missing CertificateValue` if only a *Certificate Type*), and so also the check that first needs a self-signed issuer. | ESKM: KMIP has both forms (2.1, 6.1.7), the guide does not say only one is offered. By hand. |
| Create Split Key | 1 of 5 | An existing key is split, with XOR and GF(2^8). With no *Unique Identifier*, where KMIP has the server make the key, it answers `NO_BYTES`. GF(2^16) and the prime field: *Feature Not Supported*. | ESKM. By hand. |
| Join Split Key | 2 of 4 | The two methods above cannot make the parts. | ESKM |
| Delete Attribute | 1 of 2 | By *Current Attribute*: *Item Not Found*, for a *Name* and for a *Contact Information* the object has. By reference it passes. | ESKM. By hand. |
| Import | 0 of 2 | The identifier asked for is not kept. | ESKM, [E7](#e7-import-does-not-keep-the-identifier) |
| Query | 11 of 12 | *Query Extension Map*: *Extension Type* is an Integer. | ESKM, [E1](#e1-extension-type-is-an-integer) |
| Locate | 30 of 33 (2.1) | By *Usage Limits* it also finds objects without the attribute. The other two are attributes the guide does not document (*Protection Storage Mask*, *Quantum Safe*). | ESKM for the first; not claimed, the others |
| Cryptographic Domain Parameters | 0 of 1 | It is read after creating an EC key pair, and none can be created. | Undetermined, [E6](#e6-no-ec-key-pair-can-be-created) |
| Link | 2 of 4 | One check needs an EC key pair (E6). The other reads the link from a certificate to its public key, and the server certifies only requests, whose key is not an object on it. | E6, and nothing to measure |
| Credential | 2 of 4 | A made-up *Username and Password*, and a made-up *Device*, are refused (*Permission Denied*), as they should be. | Not measured: the run has no password of a user, only its certificate. |
| IPv6 | not tried | The run was given no IPv6 address of the server. | Not measured |

So, of the 11 rows: 7 are the server doing otherwise than its guide and KMIP
say (Certify, Create Split Key, Join Split Key, Delete Attribute, Import,
Query, Locate); 2 depend on E6 (Cryptographic Domain Parameters, Link); 2 were
not measured, for want of a password and of an IPv6 address (Credential,
IPv6). None is a defect of the library. The differences have not been
reported to the vendor.

KMIP 1.0 to 1.4 and TLS 1.0 and 1.1, which the server also has, are outside
this: the library speaks KMIP 2.0, 2.1 and 3.0 over TLS 1.2 or later.

## From 8.50.0 to 8.54.9

The appliance was upgraded between the two runs. Apart from what the
corrected checks changed, these outcomes are other than on 8.50.0:

| What | 8.50.0 | 8.54.9 |
|---|---|---|
| 3DES keys, HMAC-SHA1 keys | Created and used | Refused: `NOT_FIPS_APPROVED` |
| *Get* of a key wrapped with an RSA key (PKCS#1 v1.5, OAEP) | PKCS#1 v1.5 whatever was asked for (E4) | Refused: *Cryptographic Failure*, `CRYPTO`, also for PKCS#1 v1.5 |

Whether the appliance was set otherwise by the upgrade, or the software
does otherwise, was not found out.

## Not analysed

The report has these failures, and whose they are is not decided:

- 3.0: *Deactivate*, *Obliterate*, *Create User*, *Create Group*, *Create
  Credential*: *Permission Denied*. The console lists 53 KMIP permissions,
  and none is of these.
- 3.0: *Get* by a Name Reference: *Object Not Found*.
- 3.0: *Create Key Pair* of ML-KEM and ML-DSA is refused without a
  Cryptographic Length. *Encapsulate* with RSA: *Feature Not Supported*.
- *Signature Verify* with a registered certificate: refused without a
  Cryptographic Usage Mask, and with one, `BAD_DATA`.
- *MAC*: needs Cryptographic Parameters with the Cryptographic Algorithm,
  and does not take it from the key.
- AES-CMAC and ChaCha20: *Cryptographic Failure*.
- *Re-certify* with nothing but the certificate: `KERR4062:StoreCA not
  enabled`. With the PKCS#10 request sent again it passes. The console has
  no setting of that name.
- *Register* of a wrapped key: it comes back unwrapped.
- Attributes the server should set and does not return: Opaque Data Type,
  the three of rotation.

## What the runs found in the verifications

From the run on 8.50.0, fixed in commit `4c4a713`:

| Defect | Fix |
|---|---|
| C, Java, Python and Go compared a *Name* with the structure of 2.x; in 3.0 it is a Text String. | Both forms are the same name. |
| Public keys were registered as PKCS#8 (E9). | X.509. |
| In 3.0 the checks looked for the *Link* of 2.x; 3.0 has an attribute for each type of link. | The attribute of the version. |
| A certificate to verify with was registered with no Cryptographic Usage Mask. | It has one. |
| The ID Placeholder by leaving the *Unique Identifier* out counted as an error of the library in 3.0, where the field is required. | "Not in this version". |

From comparing with what the server documents, on 8.54.9. Each was a check
that asked for more than KMIP does, or for something of its own making:

| Check | What it did | What it does now |
|---|---|---|
| Cancel, Poll, Process of a value nobody was given | Took *Invalid Asynchronous Correlation Value* as a failure. | That reason is the one KMIP gives these operations for it (2.1, 6.1.5, 6.1.38, 6.1.39): it passes, with a note. |
| Recover | Of an object never archived. | *Archive*, *Recover*, *Get* (2.1, 6.1.42). |
| Encrypt, the IV from the server | Sent no IV and no *Random IV*. | *Random IV* in the Cryptographic Parameters (2.1, 4.16, 6.1.17). |
| An attribute set on an existing object | *Add Attribute*, also when the server gave the object the attribute on creating it (*Sensitive*). | *Modify Attribute* when the answer is *Attribute Single Valued*. |
| Get Usage Allocation | Of a key not yet Active. | *Activate* first. |
| Locate with Maximum Items and Offset Items | Marked its three keys with an *Object Group* of a new name, which this server refuses: a group is made by an administrator. | An *Application Specific Information*, which also exists in 3.0. |
| Re-certify, Validate and the attributes of a certificate the server issued | Needed *Certify* of a public key from attributes. | If that is refused, a PKCS#10 request, which the server signs with its authority; *Re-certify* sends the request again if the server asks. |
| Create Split Key | Gave one *Name* to all the parts (`NOT_UNIQUE`). | No *Name*. |
| Split Key, *Get* of a part | Parts of a key the server makes. | Parts of an existing key. |
| Validate of a certificate in the request | Held that a self-signed certificate made for the check, which no authority the server knows signed, must be Valid. Whom a server trusts is its policy (2.1, 6.1.57). By hand: this server holds Valid, by value and by identifier, what its Local CA signed, and that authority itself. | If the self-signed one is not Valid, a certificate the server issued, read with *Get* and sent by value, with a note. |
| Key Value Present, Key Value Location | Read after *Create*. KMIP has the server set Key Value Present when a key is registered without its Key Value, and lets the client say then where it is (2.1, 4.28, 4.27). | *Register* of a key without its Key Value, with a Key Value Location: Key Value Present is false and the location is the one sent. |

All run again against Cosmian KMS 5.30.0.

## What was left on the server

Every run ended with its objects destroyed. KMIP has no operation that erases
the record of a destroyed object, so the server keeps those records.
