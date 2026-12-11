# Utimaco ESKM 8.50.0: discrepancies

Analysis of the results in [`utimaco-eskm-8.50.0-results.md`](utimaco-eskm-8.50.0-results.md),
which `kmipkit-verify` (`verifications/rust`) generates.

- Server: Utimaco Enterprise Secure Key Manager 8.50.0, the virtual appliance
  (vESKM) on Hyper-V with a trial licence, KMIP on port 5696 (TTLV over TLS,
  mutual TLS). The server answers *Query* with the vendor identification
  `Utimaco Inc.` and no server name or version, which is why the report is
  titled "KMIP server".
- Configuration: a local certificate authority signs the server's and the
  client's certificates; client certificate authentication; one user, with
  every KMIP permission of its group turned on (several are off as the
  appliance comes). The server refuses some algorithms as not FIPS approved.
- Client: KMIPKit 0.3.0, the verifications at commit `a3973f4`, KMIP 2.0, 2.1
  and 3.0, run on 2026-12-11.
- Claims: the published report compares none. The vendor's guide has since
  been transcribed
  ([`utimaco-eskm-8.50.0.claims`](../../verifications/claims/utimaco-eskm-8.50.0.claims),
  from the User Guide of 8.54), and
  [what it documents is compared below](#against-what-the-server-documents);
  the next run of the server will have it in the tables.
- Standards: the OASIS *KMIP Specification* 2.0, 2.1 and 3.0 in `KMIP-Docs/`.

"Verified" means a check of the suite showed it. "`kmipkit-probe`" means the
probe's report has the requests. "By hand" means a request
made apart from the suite showed it, with the library's Python package; what
was sent is described. "Not analysed" means the report has the failure and
nobody has yet decided whose it is.

## Headline

575 checks in each of three configurations (1725 in total), each tried the
standard way and, if that does not pass, the flexible way.

| | TTLV/TLS |
|---|---:|
| KMIP 2.0 | 339 |
| KMIP 2.1 | 360 |
| KMIP 3.0 | 358 |

No check passes only the flexible way. Most of what does not pass is what
this server does not offer and refuses cleanly: algorithms that are not FIPS
approved, Curve25519 and Curve448, post-quantum algorithms, HKDF and the NIST
800-108 derivations, PGP keys, PKCS#11, XML and JSON. The rest is below.

- **This is the first real server that speaks KMIP 3.0 to the library.** The
  library needed no change. The verifications did: five defects of theirs
  were found and fixed ([below](#what-the-run-found-in-the-verifications)).
- **One setting is needed, and only in 2.x:** `UnreadableAttributes::Keep`
  (E2). `kmipkit-probe` 0.1.0 measured it; the report of the verification
  does not show it, because the verification reads a full *Get Attributes*
  with that setting already on.
- **No defect of the library that contradicts the standard was found.** The
  six "library error" of the report are the library refusing the answer of
  E1.
- **What only KMIP 3.0 has is mostly not measured.** *Deactivate*,
  *Obliterate*, *Create User*, *Create Group* and *Create Credential* answer
  *Permission Denied* to the user of the run. Over 3.0 the library's `retire`
  sends *Deactivate*, so it needs that permission.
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
(the User Guide of 8.54: tables 43, 165 and 166) was transcribed on
2026-12-12 and compared with the report of 2026-12-11. It documents 99 rows
of the report as supported in each of 2.0 and 2.1 (operations, managed
objects, attributes): 198 claims. 143 are measured as passing with every
check; 55 are not, in 28 rows. The guide details nothing of KMIP 3.0, and
has no tables of base objects, key formats or algorithms.

KMIP 1.0 to 1.4 and TLS 1.0 and 1.1, which the server also has, are outside
this: the library speaks KMIP 2.0, 2.1 and 3.0 over TLS 1.2 or later.

### The check asked for more than KMIP does: fixed

Six rows failed because of the check, not of the server or the library. The
checks are corrected in the five languages; the rows have not been measured
again against the server yet.

| Row | What the check did | What KMIP says, and the check now |
|---|---|---|
| Cancel, Poll, Process | Sent a value nobody was given and took the refusal *Invalid Asynchronous Correlation Value* as a failure. | That reason is the one KMIP gives these operations for it (2.1, 6.1.5, 6.1.38, 6.1.39): the server has the operation. It passes, with a note. |
| Recover | Sent *Recover* of an object that was never archived. | *Recover* is for an archived object (2.1, 6.1.42): *Archive* first, then *Recover*, then *Get*. |
| Encrypt (AES-GCM, IV from the server) | Sent no IV and no *Random IV*. | A client asks the server for the IV with *Random IV* in the Cryptographic Parameters (2.1, 4.16, 6.1.17): the check sets it. |
| Sensitive (set on an existing object) | Sent *Add Attribute*; the server, which gives every object the attribute, answers *Attribute Single Valued*. | That is the answer KMIP gives *Add Attribute* for it (2.1, 6.1.2): the check then sends *Modify Attribute*. |

### The server has to be set up for it

Thirteen rows need something of the appliance that the run did not have.
None is a defect of anybody until it is tried with it.

| Rows | What is refused | What the guide says it needs |
|---|---|---|
| Certify, Re-certify; Validate (a certificate on the server); Certificate Length, Certificate Type, Digital Signature Algorithm, X.509 Certificate Identifier, Issuer and Subject; Link (set by *Certify*) | *Certify*: *Permission Denied* | They are off as the appliance comes: a Local CA has to be chosen in the KMIP server settings (*Local CA Certificate for Certify/Re-certify*), besides the permissions of the group. The run had the permissions and no Local CA chosen. |
| Object Group; Locate (*Maximum Items and Offset Items*, *by Object Group*, which create objects in a group) | *Create* with an *Object Group*: *Permission Denied* | Permissions go from a group of users to a group of objects: the user needs them on the group the check names, or the server's option that maps or drops the *Object Group*. |
| Get Usage Allocation | *Permission Denied* | Each operation is a permission of the group; this one was not given, or is refused otherwise. To be looked at on the appliance. |

### The server does otherwise

Nine rows where the server does not do what its guide and KMIP say, as far
as the run shows. They are to be reported to the vendor.

| Rows | What happens | |
|---|---|---|
| Import | The identifier asked for is not kept. | [E7](#e7-import-does-not-keep-the-identifier) |
| Query (*Query Extension Map*) | *Extension Type* is an Integer. | [E1](#e1-extension-type-is-an-integer) |
| Cryptographic Domain Parameters; Link (after *Create Key Pair*, EC) | No EC key pair can be created. | [E6](#e6-no-ec-key-pair-can-be-created) |
| Create Split Key, Join Split Key, Split Key | *Create Split Key* is refused: `NO_BYTES` for XOR and GF(2^8), *Feature Not Supported* for GF(2^16) and the prime field; from an existing key, `NOT_UNIQUE`. | Not analysed: what the server wants in the request is not known. |
| Delete Attribute (*by Current Attribute*) | *Item Not Found* for a *Name* the object has. By reference it passes. | Not analysed |
| Validate (a certificate in the request) | A valid self-signed certificate is Invalid. | Not analysed: the server may want its issuer among its trusted authorities. |
| Key Value Location, Key Value Present | *Get Attributes* does not return them. | Not analysed |
| Locate (*by Usage Limits*) | Also finds objects without the attribute. | Not analysed |

*Locate* has two more checks that fail for attributes the guide does not
document (*Protection Storage Mask*, *Quantum Safe*: the server refuses to
create an object with them), so its row is not all green even with the
rest solved.

## Not analysed

The report has these failures, and whose they are is not decided:

- 3.0: *Deactivate*, *Obliterate*, *Create User*, *Create Group*, *Create
  Credential*: *Permission Denied*. Also *Create* with an *Object Group*, in
  2.0 and 2.1.
- 3.0: *Get* by a Name Reference: *Object Not Found*.
- 3.0: *Create Key Pair* of ML-KEM and ML-DSA is refused without a
  Cryptographic Length. *Encapsulate* with RSA: *Feature Not Supported*.
- *Certify*, *Re-certify*: *Permission Denied* with every KMIP permission on.
  The checks of the attributes of a certificate fail with them.
- *Validate*: a self-signed certificate is Invalid, also one that is a
  certificate authority.
- *Signature Verify* with a registered certificate: refused without a
  Cryptographic Usage Mask, and with one, `BAD_DATA`.
- *Encrypt* with AES-GCM and no IV: refused; the server generates none.
- *MAC*: needs Cryptographic Parameters with the Cryptographic Algorithm,
  and does not take it from the key.
- AES-CMAC and ChaCha20: *Cryptographic Failure*.
- *Create Split Key*: `NO_BYTES`.
- *Delete Attribute* by Current Attribute: *Item Not Found*.
- *Register* of a wrapped key: it comes back unwrapped.
- *Locate* by Usage Limits also finds objects without the attribute.
- Attributes the server should set and does not return: Key Value Present,
  Key Value Location, Opaque Data Type, the three of rotation.

## What the run found in the verifications

All fixed in commit `4c4a713`, in the five languages, and run again against
Cosmian KMS 5.30.0 with the same results as before:

| Defect | Fix |
|---|---|
| C, Java, Python and Go compared a *Name* with the structure of 2.x; in 3.0 it is a Text String. | Both forms are the same name. |
| Public keys were registered as PKCS#8 (E9). | X.509. |
| In 3.0 the checks looked for the *Link* of 2.x; 3.0 has an attribute for each type of link. | The attribute of the version. |
| A certificate to verify with was registered with no Cryptographic Usage Mask. | It has one. |
| The ID Placeholder by leaving the *Unique Identifier* out counted as an error of the library in 3.0, where the field is required. | "Not in this version". |

## What was left on the server

Every run ended with its objects destroyed. KMIP has no operation that erases
the record of a destroyed object, so the server keeps those records.
