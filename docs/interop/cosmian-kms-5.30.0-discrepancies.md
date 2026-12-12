# Cosmian KMS 5.30.0: discrepancies

Analysis of the results in [`cosmian-kms-5.30.0-results.md`](cosmian-kms-5.30.0-results.md),
which `kmipkit-verify` (`verifications/rust`) generates. What to do
about each discrepancy is in
[`cosmian-kms-5.30.0-interop-changes.md`](cosmian-kms-5.30.0-interop-changes.md).

- Server: Cosmian KMS 5.30.0 (Docker image, non-FIPS build, mutual TLS), ports
  5696 (TTLV over TLS) and 9998 (HTTPS, path `/kmip`, TTLV and JSON).
- Client: KMIPKit `master`, KMIP 2.0 and 2.1. First run on 2026-12-07 at commit
  `07c14b1`; run again on 2026-12-08 with every check tried two ways (below),
  and on 2026-12-09 with masks written by name by default (K2).
- Claims: `README.md` and `documentation/docs` of <https://github.com/Cosmian/kms>
  at tag `5.30.0`, read on 2026-12-07.
- Standards: the OASIS documents in `KMIP-Docs/`: *KMIP Specification* 2.0 and
  2.1 ("Spec 2.0", "Spec 2.1") and *KMIP Profiles* 2.1 ("Profiles 2.1"). Every
  section cited below was opened and read; quotations are literal.

## How to read this document

Each discrepancy has: what happens, how to reproduce it (the row and check of
the results report, section 18 "Every check" has what was sent), the evidence,
what the standard says, and a verdict. The verdicts:

| Verdict | Meaning |
|---|---|
| **KMIPKit** | The library does not follow the standard. |
| **Cosmian KMS** | The server does not follow the standard. |
| **Cosmian README** | The server behaves coherently; its documentation claims something else. |
| **Ambiguous** | The standard allows both readings, or says nothing. |
| **Undetermined** | Not enough evidence to decide. |

"Verified" means the suite (or a hand-made request, when said) showed it
against the running server. "Inferred" means it was deduced from an error
message or from Cosmian's sources and not isolated by a check of its own.

## Headline

585 checks in each of six configurations (3510 in total). Every check is tried
**the standard way** (KMIPKit as it is by default, strictly what KMIP says)
and, if that does not pass, **the flexible way**: with the library's options
to adapt to a server turned on (`EnumerationNames::Hexadecimal`,
`MaskNames::Number`, `UnreadableAttributes::Keep`, Cosmian's own items
declared and written by name). Passing either way counts as compatible; a
check fails only if both ways fail, and the report then shows the flexible
way's outcome (what the server does once it can read the request), with the
standard way's failure as a note. Checks that pass, from the run that
generated the results report (in brackets, how many of them only the
flexible way):

| | TTLV/TLS | TTLV/HTTPS | JSON/HTTPS |
|---|---:|---:|---:|
| KMIP 2.0 | 411 (3) | 411 (3) | 407 (368) |
| KMIP 2.1 | 418 (3) | 418 (3) | 414 (373) |

A check that does not pass is not necessarily a defect: of the 167 that do not
pass in KMIP 2.1 over TTLV, most are features Cosmian documents as missing
(clean refusals), 37 are things KMIP 2.1 does not define (most of them, of 3.0), and the rest are the
discrepancies below. After the run, a *Locate* with no attributes shows no
object of the suite left on the server.

- **TTLV (both transports).** Everything Cosmian documents as supported was
  exercised. The library and the server understand each other on every
  operation; the checks that do not pass are server behaviours listed below
  (D6 to D21), features Cosmian documents as missing, and things KMIP 2.x does
  not define. TTLV over TLS and TTLV over HTTPS give identical results.
- **JSON.** Out of the box the library's JSON is of little use against this
  server: the server does not read masks written by name (K2), which nearly
  every check sends when it creates a key, nor the standard enumeration names
  that contain an underscore (D1), and those are everywhere (`PKCS_8`,
  `SHA_256`, `X_509`, `P_256`, `HMAC_SHA256`). The flexible way, with masks and
  enumerations written as numbers (`MaskNames::Number`,
  `EnumerationNames::Hexadecimal`), brings the results close to TTLV; what
  remains is D3 and D4. D5 goes away when Cosmian's tag is written by name.
- **No library defect that violates the standard was found.** Every "library
  error" in the results is the library refusing a response that the standard
  does not allow: the four in the report are JSON names of D3, and the standard
  way meets D6 and D7 too (the notes "the standard way: library error...");
  with `UnreadableAttributes::Keep` the library reads the rest of such a
  response, which is what makes *Export* and a full *Get Attributes* pass the
  flexible way in every configuration. Two documentation issues in the
  library are in [Library findings](#library-findings).
- Operations Cosmian marks as unsupported answer with a clean *Operation Not
  Supported* in every configuration (list in
  [Consistent with the documentation](#consistent-with-the-documentation)).

## Summary of verdicts

| # | Discrepancy | Encodings | Verdict |
|---|---|---|---|
| D1 | JSON requests: standard enumeration names with an underscore are rejected | JSON | **Cosmian KMS** |
| D2 | JSON requests: *Unique Identifier* enumeration `IDPlaceholder` taken as an identifier text | JSON | **Cosmian KMS** |
| D3 | JSON responses: enumeration names the library cannot read (`PKCS1v15`, `CURVEED25519`, `OpenPgpSecretKey`, *Opaque Data Type*) | JSON | **Cosmian KMS** (one part: **KMIPKit**, minor) |
| D4 | JSON requests: tag name `PKCS_12FriendlyName` not recognised | JSON | **Cosmian KMS** |
| D5 | JSON requests: Cosmian's extension structure for *Certify* not recognised by its hexadecimal tag | JSON | **Cosmian KMS** (determined on 2026-12-08, see D5) |
| D6 | *Short Unique Identifier* returned as a Text String | all | **Cosmian KMS** |
| D7 | *Protection Period*, *Rotate Interval*, *Rotate Offset* returned as Long Integer | all | **Cosmian KMS** |
| D8 | *Rotate Name* must be a Text String, and equal to the key's identifier | all | **Cosmian KMS** (the Text String) / **Ambiguous** (the rule on its value, which the standard lets a server have) |
| D9 | KMIP 2.1 attributes in KMIP 2.0 responses (*Rotate Generation* and others) | all | **Cosmian KMS** |
| D10 | *Sign* with *Padding Method* PKCS1 v1.5 returns an RSASSA-PSS signature | all | **Cosmian KMS** |
| D11 | ECDSA *Sign* ignores the *Hashing Algorithm* | all | **Cosmian KMS** |
| D12 | *Locate* ignores most attributes and returns objects that do not match | all | **Cosmian KMS** |
| D13 | *Certify* does not read the standard certificate attributes | all | **Cosmian KMS** |
| D14 | Certificate attributes the server must set are missing | all | **Cosmian KMS** and **Cosmian README** |
| D15 | *Lease Time*, *Opaque Data Type*, *Key Value Present*, *Key Value Location* not returned | all | **Cosmian KMS** (*Opaque Data Type*) / **Cosmian README** |
| D16 | *Asynchronous Indicator* Mandatory is answered synchronously | all | **Cosmian KMS** |
| D17 | *Get* of a Deactivated key is denied | all | **Ambiguous** (documented server policy) |
| D18 | Split keys: only XOR, parts cannot be read, *Register* refused | all | **Cosmian README** |
| D19 | *Set Constraints* needs a "Crypto Officer" that the documentation says is optional | all | **Cosmian README** |
| D20 | "RSA-OAEP with AES-128-GCM" through *Encrypt* fails | all | **Cosmian README** |
| D21 | *Create Key Pair* EC, length 256, no curve: returns an X25519 key | all | **Ambiguous** |
| D22 | Post-quantum algorithms need KMIP 3.0 values inside 2.x messages | all | **Cosmian KMS** (extension) |
| D23 | *NIST Key Type* and *Rotate Automatic* cannot be added to an existing object | all | **Ambiguous** (a restriction the standard permits; no longer checked) |
| D24 | Smaller differences with the documentation (ChaCha20 nonce, 3DES, X.509 public keys, Certificate Request, *Ping*, *Log*) | all | **Cosmian README** |
| K1-K3 | Deviations known before this work | | **Cosmian KMS** (already handled) |

## What Cosmian answered

The discrepancies were reported in
<https://github.com/Cosmian/kms/issues/1674>. Cosmian's answer, read on
2026-12-08: nothing in it says the client is wrong; most points are accepted
as defects of the server and tracked in issues of their own, and a few are
said to be intended. No release has the fixes yet: 5.30.0 is still the latest,
and the only fix merged (D8, the structure) is on the `develop` branch.

| # | Cosmian's answer | Tracked in |
|---|---|---|
| D1, D2, D4, D5 | Defects; reading the standard names and the hexadecimal tag will be added | [#1681](https://github.com/Cosmian/kms/issues/1681) |
| D3 | Defect; the responses change one release after the requests | [#1687](https://github.com/Cosmian/kms/issues/1687) |
| D6, D7 | Defects | [#1650](https://github.com/Cosmian/kms/issues/1650) |
| D8 | The Text String: a defect, fixed on `develop` ([#1645](https://github.com/Cosmian/kms/issues/1645), [PR #1654](https://github.com/Cosmian/kms/pull/1654)). The value equal to the *Unique Identifier*: intended | none for the rule |
| D9, D16 | Defects; *Asynchronous Indicator* Mandatory will be refused | [#1683](https://github.com/Cosmian/kms/issues/1683) |
| D10, D11 | Defects, cause found | [#1679](https://github.com/Cosmian/kms/issues/1679) |
| D12 | Defect; *Locate* will first refuse what it cannot filter by, then filter | [#1680](https://github.com/Cosmian/kms/issues/1680) |
| D13, D14 | Defects | [#1682](https://github.com/Cosmian/kms/issues/1682), [#1650](https://github.com/Cosmian/kms/issues/1650) |
| D15 | *Lease Time*: intended, the documentation will say it is not supported. The others: with D14 | [#1677](https://github.com/Cosmian/kms/issues/1677), [#1682](https://github.com/Cosmian/kms/issues/1682) |
| D17 | Intended and documented | none |
| D18 | Polynomial split keys are being implemented; a share that cannot be read and the refusal of *Register* are intended | [PR #1594](https://github.com/Cosmian/kms/pull/1594) |
| D19, D22 | Intended; the documentation will be corrected | [#1677](https://github.com/Cosmian/kms/issues/1677) |
| D20 | The documentation is out of date; the error will change | [#1677](https://github.com/Cosmian/kms/issues/1677), [#1686](https://github.com/Cosmian/kms/issues/1686) |
| D21 | Defect; the NIST curve will be inferred from the length | [#1685](https://github.com/Cosmian/kms/issues/1685) |
| D23 | *Rotate Automatic*: intended. *NIST Key Type*: under review | [#1677](https://github.com/Cosmian/kms/issues/1677), [#1686](https://github.com/Cosmian/kms/issues/1686) |
| D24 | ChaCha20 nonce: defect ([#1685](https://github.com/Cosmian/kms/issues/1685)). X.509 public key, DSA public key, the public key of a PKCS#12: defects ([#1684](https://github.com/Cosmian/kms/issues/1684)). *Signature Verify* with a certificate, MAC/sign wrapping: defects ([#1686](https://github.com/Cosmian/kms/issues/1686)). 3DES lengths, Certificate Request, *Ping* and *Log*: intended or documentation ([#1677](https://github.com/Cosmian/kms/issues/1677)) | as said |

Reading the answer against the standard changed this document and the suite
in four places, where the report had asked for more than the standard does:

- **D8, the value of *Rotate Name*.** The standard lets a server have rules
  for it. The suite still tries a name of its own first and, the flexible way,
  sets the *Unique Identifier* of the object as its *Rotate Name* with *Add
  Attribute*. Against the `develop` image of 2026-12-08 that passes over TTLV
  and JSON; *Create* cannot follow the rule, since the identifier is the
  server's to choose.
- **D15, *Lease Time*.** The rules table says "SHALL always have a value: No";
  this document and the issue said otherwise. A server without *Obtain Lease*
  now gets "server refuses Obtain Lease" in that row, not "wrong result".
- **D23.** The suite no longer tries *Add Attribute* with *NIST Key Type* or
  *Rotate Automatic*.
- **D24, 3DES.** The suite asks for 168 bits, the length of the test cases of
  the standard, and the server creates the key.

---

## JSON encoding

### D1. Standard enumeration names with an underscore are rejected

**What happens.** A JSON request whose enumeration value is written with the
name the Profiles prescribe is refused when that name contains an underscore.
The same value without the underscore, as a hexadecimal string or as a number,
is accepted.

**Reproduction.** Any check over `JSON/HTTPS` that uses such a value; the
smallest is row *Hash*, check *SHA-256*. By hand (verified with `curl`), a
*Hash* request with `{"tag":"HashingAlgorithm","type":"Enumeration","value":X}`:

| `value` | Answer |
|---|---|
| `"SHA_256"` | refused |
| `"SHA256"` | Success |
| `"0x00000006"` | Success |
| `6` | Success |

**Evidence.** Result of the check: `server refuses Hash: Unknown Enumeration:
Unknown enumeration value: "SHA_256" for HashingAlgorithm`. Server log:

```
ERROR kmip: crate/server/src/routes/kmip/handlers.rs:341: fn_name="handle_ttlv" Failed to process request: Unknown enumeration value: "SHA_256" for HashingAlgorithm user="kmipkit" tag="RequestMessage"
ERROR kmip: crate/server/src/routes/kmip/handlers.rs:341: fn_name="handle_ttlv" Failed to process request: Unknown enumeration value: "PKCS_11" for OperationEnumeration user="kmipkit" tag="RequestMessage"
```

Names seen rejected in the run: `PKCS_1`, `PKCS_8`, `PKCS_10`, `PKCS_11`,
`PKCS_12`, `X_509`, `SHA_1`, `SHA_224`, `SHA_256`, `SHA_384`, `SHA_512`,
`SHA3_256` (and the other SHA-3 names), `P_256` (and the other curves),
`HMAC_SHA256` (and the other HMAC names), `DES3`... `PolynomialSharingGF2_8`,
`ML_KEM_768`, `ML_DSA_65`, `SLH_DSA_SHA2_128s`.

**Effect.** It was the largest single cause of failures: in the run of
2026-12-08, when masks were still written as numbers, about 220 checks passed
over JSON the standard way and about 395 counting the flexible way, whose main
difference was how enumerations are written. Since masks are written by name
by default (K2), nearly every JSON check fails the standard way before it
reaches D1 (32 pass in KMIP 2.0, 34 in 2.1); the flexible way gives the same
394 and 400 as before.

**Standard.** Profiles 2.1 §5.5.1.1 "Normalizing Names": "KMIP text values of
Tags, Types and Enumerations SHALL be normalized to create a 'CamelCase'
format"; its rules include "Replace remaining non-word chars (except
whitespace) with underscore." `SHA-256` therefore normalizes to `SHA_256` and
`PKCS#8` to `PKCS_8`. Profiles 2.1 §5.5.1.6.7 (Enumeration): "For JSON, value
may contain: Number representing the enumeration 32-bit unsigned big-endian
value; Hex string representation of 32-bit unsigned big-endian value; CamelCase
of the enum text". The three forms are equally valid; the server reads the
first two and, of the third, only the names without an underscore.

**Verdict: Cosmian KMS.** The library writes the name the Profiles prescribe.
The table of `docs/interop.md` says of this server "The encoders write the
normalized name, which the server accepts"; that sentence is wrong for every
name with an underscore (see [Library findings](#library-findings)).

### D2. `IDPlaceholder` in a batch is taken as the text of an identifier

**What happens.** A batch *Create*, *Activate*, *Get* in which the second and
third items carry the *Unique Identifier* as the Enumeration value *ID
Placeholder* fails over JSON at *Activate*. The same batch works over TTLV,
over JSON when the *Unique Identifier* is left out, and over JSON when the
enumeration is written as the number 1 (the flexible way).

**Reproduction.** Row *Batch: ID Placeholder*, checks *written as the Unique
Identifier Enumeration value ID Placeholder* and *by leaving the Unique
Identifier out*.

**Evidence.** `server refuses Activate: Object Not Found: object not found for
identifier IDPlaceholder` in KMIP 2.0 and 2.1 over `JSON/HTTPS`; pass in the
other six configurations; the "by leaving out" check passes in all eight.
Server log:

```
ERROR kmip: crate/server/src/core/operations/message.rs:649: fn_name="process_message" Operation processing failed: Object_Not_Found: object not found for identifier IDPlaceholder user="kmipkit" tag="RequestMessage"
```

The library sends
`{"tag":"UniqueIdentifier","type":"Enumeration","value":"IDPlaceholder"}`.

**Standard.**
- Spec 2.1 §4.58 "Unique Identifier", Table 145: the value is a Text String, an
  Enumeration or an Integer. Spec 2.0 §4.51 says the same.
- Spec 2.1 §11.58 "Unique Identifier Enumeration" (Spec 2.0 §11.56): *ID
  Placeholder* is value 1.
- Spec 2.1 §6.1 (each operation with an identifier, for example §6.1.1
  *Activate*): "If omitted, then the ID Placeholder value is used by the server
  as the Unique Identifier." Both forms are therefore standard in 2.0 and 2.1.
  (KMIP 3.0 removes the omission and keeps the enumeration.)
- Profiles 2.1 §5.5.1.1: "ID Placeholder" normalizes to `IDPlaceholder`; there
  is no non-word character, so there is no other spelling.

**Verdict: Cosmian KMS.** The request is correct. The server reads the
enumeration by number and not by name: for this tag its JSON reader appears to
take a name as the identifier itself, ignoring `"type":"Enumeration"`. It
is a different defect from D1 (the name has no underscore). Verified by hand
with `curl`: the same batch with `"value":"0x00000001"` answers Success.

### D3. Enumeration names in JSON responses that the library cannot read

**What happens.** Five responses carry an enumeration written with a name that
is neither the normalized one nor a hexadecimal string. The library reports
`the response is not valid KMIP JSON` and the check is counted as "library
error" (the response cannot be read).

| Where | Name sent by the server | Normalized name | Check |
|---|---|---|---|
| *Padding Method* in *Key Wrapping Data* | `PKCS1v15` | `PKCS1V1_5` | Key wrapping, *RSA PKCS#1 v1.5*, *Get wrapped* |
| *Recommended Curve* of an Ed25519 or Ed448 public key | `CURVEED25519`, `CURVEED448` | none: Cosmian extension values | Key pairs, *Ed25519* and *Ed448*; *Sign*, *Ed25519* and *Ed448* |
| *Key Format Type* of a PGP key | `OpenPgpSecretKey` | none: not a name of Spec 2.1 §11.25 "Key Format Type Enumeration" | Managed objects, *PGP Key* |
| *Opaque Data Type* | a name | none: Spec 2.1 §11.35 defines no values, only extensions | Managed objects, *Opaque Object* |
| *Cryptographic Algorithm* of a 3DES key | `THREE_DES` | `DES3`, which the server refuses in a request (D1) | Symmetric key generation, *3DES-168* |

**Evidence.** For example `library error at Get: the response cannot be read:
the response is not valid KMIP JSON:
ResponseMessage/BatchItem/ResponsePayload/PGPKey/KeyBlock/KeyFormatType:
unknown value "OpenPgpSecretKey"`, and `.../OpaqueObject/OpaqueDataType: no
enumeration names are known for this tag`. Over TTLV the same checks pass,
which shows the values themselves are readable. The first two rows and the last are visible only the flexible way,
because the standard way the request already fails with D1.

**Standard.** Profiles 2.1 §5.5.1.6.7: an enumeration is a number, a
hexadecimal string or its normalized name. Profiles 2.1 §5.5.1.1 gives `PKCS1V1_5` for "PKCS1 v1.5"
(rule on decimals and rule on non-word characters). A value that has no name in
the specification (an extension) can only travel as a hexadecimal string.

**Verdict: Cosmian KMS** for the five. The library's tolerance for names that
differ only in underscores (K3) does not cover them: `PKCS1v15` differs from
`PKCS1V1_5` in letter case too. One point for **KMIPKit**, minor: in Rust the
failure was a variant of the transport's error (`transport::Error::Encoding`)
although the exchange worked and the message arrived whole. Its kind,
`ErrorKind::InvalidResponse`, is right, and is what the other languages get;
the verification classifies by the kind since 2026-12-09, so the five reports
say the same. Resolved: the client reports it as
`Error::DecodeText`, with the other responses that cannot be read, and its
text reads `the response is not valid KMIP JSON: ...` instead of
`not a KMIP message: ...`; the results of the run of 2026-12-09 at 17:20
UTC show the new text, with the same outcomes as the run before it.

### D4. Tag name `PKCS_12FriendlyName` not recognised

**What happens.** Over JSON, *Add Attribute* with *PKCS#12 Friendly Name* is
refused, and a *Create* carrying it succeeds but the attribute is not stored.

**Reproduction.** Attributes, row *PKCS#12 Friendly Name*, checks *set on an
existing object and read back* and *set with Create and read back*, over
`JSON/HTTPS`, the standard way and the flexible way. Over TTLV both pass.

**Evidence.** ``server refuses Add Attribute: Invalid Message: unknown variant
`PKCS_12FriendlyName`, expected one of `ActivationDate`, `AlternativeName`,
...``; at *Get Attributes*: `Invalid Message: data did not match any variant of
untagged enum AttributeReference`.

**Standard.** Profiles 2.1 §5.5.1.1: "PKCS#12 Friendly Name" normalizes to
`PKCS_12FriendlyName` (the `#` becomes an underscore).

**Verdict: Cosmian KMS.** Same root as D1, on a tag instead of an enumeration.
Silently dropping the attribute at *Create* is the worse half.

### D5. Cosmian's *Certificate Attributes* structure over JSON

**What happens.** *Certify* needs the subject inside a vendor structure (D13).
Over TTLV the suite sends it with Cosmian's extension tag and it works. Over
JSON with enumerations as numbers and the tag in hexadecimal the same request
is refused with "the subject name is not found in the attributes"; with the
tag written by name (the flexible way) it passes; the standard way it fails
earlier (K2, the mask of the key pair, or D1, `X_509`). Every
check that needs a certificate made by the server fails over JSON for this
reason (*Certify*, *Re-certify*, *Validate*, attributes of a certified
certificate).

**Evidence.** Row *Certify*, check *a public key, subject in Cosmian's
Certificate Attributes structure*: pass over TTLV; over JSON, refused with the
tag in hexadecimal (run of 2026-12-07) and pass with it by name (the flexible
way, run of 2026-12-08).
The library writes an unknown tag in JSON as a hexadecimal string, as Profiles
2.1 §5.5.1.6 shows (`{"tag": "0x54FFFF", "name":"SomeExtension", ...}`);
Cosmian's documentation writes this structure by name
(`"CertificateAttributes"`).

**Verdict: Undetermined (inferred).** The likely cause is that the server's
JSON reader does not match the hexadecimal tag with its own extension. No check
sends the name instead, because the library has no name for a vendor tag and
the suite does not write tags by hand. Since the structure is itself outside
the standard (D13), the standard does not decide it.


**Update, 2026-12-08: determined. Verdict: Cosmian KMS.** With the tables of
`vendors/cosmian/` the library can write the tag by name
(`ExtensionNames::ByName`), and the test
`cosmian_takes_and_gives_its_own_items` of `tests/interop.rs` sends the same
*Certify* both ways over JSON/HTTPS: with `"tag":"CertificateAttributes"` it
is performed, with `"tag":"0x540001"` it is refused with the message above.
The server does not match the hexadecimal form of its own tag, which is the
form Profiles 2.1 §5.5.1.6 gives for a tag without a normalized name. The
check of this suite still sends hexadecimal, so its row is unchanged.

---

## Wire format, every encoding

### D6. *Short Unique Identifier* is a Text String

**What happens.** The server returns the attribute *Short Unique Identifier* as
a Text String. The library refuses the whole response.

**Reproduction.** Row *Export*, check *a symmetric key with its attributes, as
the library reads it*; row *Get Attributes*, check *all attributes, as the
library reads them*; Attributes, row *Short Unique Identifier*. Each has a
twin check that reads the response tolerantly and passes.

**Evidence.** `library error at Export: the response cannot be read: Short
Unique Identifier must be a Byte String, found a Text String`, the standard
way, over TTLV. Since 2026-12-09 the report shows it as the note "the standard
way: ...": the flexible way keeps the attribute apart
(`UnreadableAttributes::Keep`), so *Export* and *Get Attributes* pass that
way, and the check of row *Short Unique Identifier* that asks for the
attribute itself finds nothing ("wrong result: Get Attributes returns
None").

**Effect.** With this server, `client.export(..)` and `client.get_attributes(..)`
without a list of attributes cannot be used: every object has the attribute.
Asking for named attributes works.

**Standard.** Spec 2.1 §4.56 "Short Unique Identifier": "The Short Unique
Identifier SHOULD be generated as a SHA-256 hash of the Unique Identifier and
SHALL be a 32 byte byte string." Spec 2.0 §4.49 says the same.

**Verdict: Cosmian KMS.**

### D7. Intervals returned as Long Integer

**What happens.** *Protection Period*, *Rotate Interval* and *Rotate Offset*
are accepted from the client as Interval and returned as Long Integer.

**Reproduction.** Attributes, rows *Protection Period*, *Rotate Interval*,
*Rotate Offset*, both checks of each.

**Evidence.** `library error at Get Attributes: the response cannot be read:
Protection Period must be a Interval, found a Long Integer` (the same for the
other two, in KMIP 2.1), the standard way. The report shows it as the note
"the standard way: ..." next to the flexible way's outcome, "wrong result:
Get Attributes does not return the attribute": kept apart, it is not among
those read.

**Standard.** Spec 2.1 §4.43 (*Protection Period*), §4.51 (*Rotate Interval*)
and §4.54 (*Rotate Offset*) give the type Interval. Spec 2.0 §4.43 for
*Protection Period*; the two rotation attributes do not exist in 2.0.

**Verdict: Cosmian KMS.**

### D8. *Rotate Name* must be a Text String

**What happens.** A *Create* or *Add Attribute* with *Rotate Name* as the
structure of KMIP 2.1 is refused while parsing. Written as a Text String (the
KMIP 3.0 form) it is parsed, and then refused unless it equals the key's own
*Unique Identifier*.

**Reproduction.** Attributes, row *Rotate Name*, the three checks (KMIP 2.1).

**Evidence.**

```
WARN kmip: crate/server/src/routes/kmip/handlers.rs:636: fn_name="error_response_bytes" major=2 minor=1 batch_count=1 Failed to process KMIP request: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
```

and, as a Text String: `server refuses Create: Invalid Field: Invalid Request:
Create: rotate_name ('kmipkit-interop-rotated') must equal the key's
unique_identifier ('<id>') — set the key ID to the keyset name at creation
time`.

**Standard.** Spec 2.1 §4.53 "Rotate Name", Table 135: a Structure with *Rotate
Name Value* (Text String) and *Rotate Name Type* (Enumeration). The standard
does not tie it to the *Unique Identifier*, and it lets a server have rules:
"The key management system MAY specify rules by which the client creates valid
rotate names. Clients are informed of such rules by a mechanism that is not
specified by this standard."

**Verdict.** Two things:

- *The Text String:* **Cosmian KMS**. A compliant KMIP 2.1 client cannot set
  the attribute. Fixed on Cosmian's `develop` branch (verified against its
  image on 2026-12-08, over TTLV and JSON); not in a release yet.
- *The value equal to the Unique Identifier:* **Ambiguous**, a rule the
  standard permits. With it the attribute can only be set with *Add
  Attribute*, since at *Create* the identifier is not known. The suite follows
  the rule the flexible way.

### D9. KMIP 2.1 attributes in KMIP 2.0 responses

**What happens.** In a KMIP 2.0 exchange, *Export* and *Get Attributes* (all)
return attributes that only exist from 2.1 (*Rotate Generation* among them).

**Reproduction.** The tolerant twin checks of D6 in the KMIP 2.0
configurations: they pass only because the suite drops attributes that the
message's version does not define (`tolerable` in `verifications/rust/src/kit.rs`).

**Standard.** Spec 2.0 §4 does not define *Rotate Generation*; it appears in
Spec 2.1 §4.50.

**Verdict: Cosmian KMS.** Hidden behind D6 today: once D6 is tolerated, a strict
reader meets this one.

---

## Behaviour

### D10. *Sign* with PKCS#1 v1.5 padding returns RSASSA-PSS

**What happens.** *Sign* with an RSA key and Cryptographic Parameters
{*Padding Method* PKCS1 v1.5, *Hashing Algorithm* SHA-n} returns Success and a
signature that is not PKCS#1 v1.5: it verifies as RSASSA-PSS with the same
hash. Naming the scheme with *Digital Signature Algorithm* (SHA-256 with RSA
Encryption, and so on) gives a correct PKCS#1 v1.5 signature.

**Reproduction.** *Sign and Signature Verify*, rows *RSA PKCS#1 v1.5, SHA-256 /
SHA-384 / SHA-512 / SHA-1*, check *Padding Method PKCS1 v1.5 and Hashing
Algorithm*, over TTLV and over JSON the flexible way.

**Evidence.** `wrong result: OpenSSL does not accept the server's signature for
these parameters; it is a valid RSASSA-PSS with SHA-256 signature`. The suite
verifies every server signature locally with OpenSSL and, when it fails, tries
the other schemes to name what was returned.

**Standard.** Spec 2.1 §6.1.55 "Sign": the request carries the Cryptographic
Parameters for the signature. Spec 2.1 §4.16 "Cryptographic Parameters" holds
*Padding Method*, *Hashing Algorithm* and *Digital Signature Algorithm* as
fields of equal standing; Spec 2.1 §11.37 "Padding Method Enumeration" has
both *PSS* and *PKCS1 v1.5*. Nothing allows one to be substituted for the
other.

**Verdict: Cosmian KMS.** It is the most serious behavioural finding: the
answer is a success and the signature is of another scheme, so a verifier
elsewhere rejects it.

### D11. ECDSA ignores the *Hashing Algorithm*

**What happens.** *Sign* with a P-384 or P-521 key and {*Cryptographic
Algorithm* ECDSA, *Hashing Algorithm* SHA-384 or SHA-512} returns an ECDSA
signature over SHA-256. With *Digital Signature Algorithm* (ECDSA with
SHA-384...) the hash is honoured.

**Reproduction.** *Sign and Signature Verify*, rows *ECDSA P-384, SHA-384* and
*ECDSA P-521, SHA-512*, check *Cryptographic Algorithm ECDSA and Hashing
Algorithm*.

**Evidence.** `wrong result: ... it is a valid ECDSA with SHA-256 signature`.

**Standard.** As D10 (Spec 2.1 §6.1.55 and §4.16).

**Verdict: Cosmian KMS.**

### D12. *Locate* ignores attributes it does not index

**What happens.** *Locate* with an attribute the server does not index returns
objects that do not have that attribute or value, instead of filtering by it or
refusing. It filters correctly by *Name*, *Object Group*, *Link*, *Application
Specific Information* and *State* (each verified by a check of its own), and
the check *by several attributes* (*Name*, *Object Type*, *Cryptographic
Algorithm*, *Cryptographic Length*) passes.

**Reproduction.** Row *Locate*, checks *by ...*. Each creates two objects
that differ in one attribute, locates by it together with the suite's object
group, and requires that only the matching one comes back.

**Evidence.** `wrong result: Locate also finds the object that does not have
the attribute` in every configuration for: *Activation Date*, *Alternative
Name*, *Comment*, *Contact Information*, *Cryptographic Parameters*,
*Cryptographic Usage Mask*, *Deactivation Date*, *Description*, *Extractable*,
*NIST Key Type*, *PKCS#12 Friendly Name*, *Process Start Date*, *Protect Stop
Date*, *Protection Level*, *Protection Period*, *Protection Storage Mask*,
*Quantum Safe*, *Rotate Automatic*, *Rotate Interval*, *Rotate Offset*,
*Sensitive*, *Usage Limits*, *Vendor Attribute*.

**Standard.** Spec 2.1 §6.1.28 "Locate" (Spec 2.0 §6.1.27): "Returned objects
SHALL match all of the attributes in the request."

**Verdict: Cosmian KMS.** Cosmian's own page for *Locate* lists what it
filters by (tags, algorithm, key format, links, certificate fields), so the
limitation is documented; ignoring the rest without an error is what breaks the
standard, and it is dangerous for a caller that acts on the result (for
example, destroying "every key with *Deactivation Date* before X").

### D13. *Certify* does not read the standard certificate attributes

**What happens.** *Certify* with the subject given as the KMIP attributes
*Certificate Subject CN*, *O*, *C* is refused. The server wants the subject in
a structure with a vendor extension tag (0x540001, "CertificateAttributes"), a
shape taken from KMIP 1.x.

**Reproduction.** Row *Certify*, check *a public key, subject as KMIP
attributes* (refused) against *subject in Cosmian's Certificate Attributes
structure* (pass over TTLV).

**Evidence.**

```
ERROR kmip_binary: crate/server/src/core/operations/message.rs:649: fn_name="process_message" Operation processing failed: Invalid Request: Certify from Subject: the subject name is not found in the attributes user="kmipkit"
```

**Standard.** Spec 2.1 §4.6 "Certificate Attributes", Table 39 (Spec 2.0 §4.6):
the certificate fields are individual attributes (*Certificate Subject CN*,
*Certificate Subject O*...). Spec 2.1 §6.1.6 "Certify" takes "Attributes".

**Verdict: Cosmian KMS.** The suite sends the vendor structure as an
attribute (`cosmian_subject` in `verifications/rust/src/checks/operations.rs`).

**What the library does.** It sends the standard attributes, as KMIP says,
and has the structure as a vendor type, named by type in the request
([decision 0012](../decisions/0012-vendor-extensions.md)):
`kmipkit::vendors::cosmian::CertificateAttributes`, given as any attribute
(`.attribute(subject)`; `kmip_item_cosmian_certificate_attributes` in C,
and the same class in each binding). The profile of Cosmian KMS does not
translate the standard attributes into it: a profile says how values are
written, not which attributes a request has. When the server refuses the
subject, the error's hint names the structure, and the profile if the
connection has none (since 2026-12-10).

### D14. Certificate attributes the server must set are missing

**What happens.** For a certificate registered by the client, and for one made
by *Certify*, *Get Attributes* does not return *X.509 Certificate Identifier*,
*X.509 Certificate Issuer*, *X.509 Certificate Subject*, *Digital Signature
Algorithm*, nor *Certificate Subject CN* / *Certificate Issuer CN*.
*Certificate Type*, *Certificate Length* and *Link* are returned.

**Reproduction.** Attributes, rows *X.509 Certificate Identifier / Issuer /
Subject*, *Digital Signature Algorithm*, *Certificate Attributes*, checks *set
by the server: ...*.

**Evidence.** `wrong result: Get Attributes does not return the attribute`.

**Standard.** Spec 2.1 §4.61, §4.62, §4.63 (Spec 2.0 §4.54 to §4.56): each
"SHALL be set by the server" from the certificate. Spec 2.1 §4.22 "Digital
Signature Algorithm" (same number in 2.0): set by the server for certificates.

**Verdict: Cosmian KMS**, and **Cosmian README**, whose attribute table marks
them as supported.

### D15. *Lease Time*, *Opaque Data Type*, *Key Value Present*, *Key Value Location*

**What happens.** *Get Attributes* never returns *Lease Time* or *Opaque
Data Type*. *Key Value Present* and *Key Value Location* it returns where
KMIP has them, on a key registered without its Key Value: until 2026-12-12
the check read them after *Create*, where KMIP does not require them, and
they counted here as not returned.

**Reproduction.** Attributes, the four rows, checks *set by the server: ...*.

**Standard and verdict.**

| Attribute | Standard | Verdict |
|---|---|---|
| *Lease Time* | Spec 2.1 §4.30 (2.0 §4.30): "A server SHALL store in this attribute the maximum Lease Time it is able to serve"; its rules table (Table 89; 2.0, Table 87) has "SHALL always have a value: No". The server gives no leases (*Obtain Lease* is not supported), so it has none to store. An earlier version of this document, and the issue filed with it, quoted the table wrongly. | **Cosmian README** (marked supported) |
| *Opaque Data Type* | Spec 2.1 §4.37 (2.0 §4.37): it is the type given at *Register* and SHALL be set by the server. The value registered is returned inside the object by *Get*, not as an attribute. | **Cosmian KMS** |
| *Key Value Present* | Spec 2.1 §4.28: "SHALL be created by the server if the Key Value is absent from the Key Block in a Register request." Not required on a key the server generated. | **None**: on a key registered without its Key Value it is false, as it should be. |
| *Key Value Location* | Spec 2.1 §4.27: "MAY be specified by the client when the Key Value is omitted from the Key Block in a Register request." Not expected on a key the server generated. | **None**: given at *Register* of a key without its Key Value, it is returned as sent. |

### D16. *Asynchronous Indicator* Mandatory is answered synchronously

**What happens.** A *Create* with *Asynchronous Indicator* Mandatory is
performed at once and answered with Success and no *Asynchronous Correlation
Value*. Prohibited and Optional are answered synchronously, which is correct.

**Reproduction.** Messages, rows *Asynchronous Indicator: Prohibited /
Optional / Mandatory*, check *on a Create*.

**Evidence.** `wrong result: the server performed the request synchronously,
with no Asynchronous Correlation Value` in the eight configurations. *Poll*,
*Cancel* and *Query Asynchronous Requests* answer *Operation Not Supported*.

**Standard.** Spec 2.1 §9.2 and §11.3 "Asynchronous Indicator Enumeration",
Table 431: Mandatory, "The server SHALL process all batch items in the request
asynchronously"; Optional, "The server MAY process each batch item in the
request either asynchronously ... or synchronously"; Prohibited, "The server
SHALL NOT process any batch item asynchronously." Spec 2.0 §9.2 and §11.3 are
equivalent.

**Verdict: Cosmian KMS.** A server without asynchronous operations should
refuse Mandatory. The practical harm is small: the object is created and the
library returns it (it does not insist on *Operation Pending*).

### D17. *Get* of a Deactivated key is denied

**What happens.** *Get* on a Deactivated symmetric key answers `Permission
Denied: DENIED`. *Export* of the same key works, and so does *Get* of a
Compromised key.

**Reproduction.** Row *Get*, checks *a Deactivated key* and *a Compromised
key*.

**Standard.** Spec 2.1 §6.1.19 "Get" sets no condition on the state. Spec 2.1
§4.57 "State" restricts cryptographic use of a Deactivated object ("SHALL NOT
be used for applying cryptographic protection"), not retrieval. Neither
forbids a server policy.

**Verdict: Ambiguous.** Cosmian documents it in its page for *Get* ("use
*Export*"). The *Result Reason* is unhelpful, and allowing Compromised while
denying Deactivated is odd, but it is policy, not protocol.

**What the library does.** Nothing changes in what it sends. The hint of
*Permission Denied* names both causes, the client's identity and the
object's state, with *Export* for a Deactivated key (since 2026-12-10;
before, it named only the identity). The guide of every language says it
where it shows *Re-key*, which leaves the old key Deactivated
([the life of a key](../rust/keys.md#the-life-of-a-key)).

### D18. Split keys

**What happens.** *Create Split Key* and *Join Split Key* work with the XOR
method only; the three polynomial methods answer *Feature Not Supported* ("not
yet implemented"). The parts are created Sensitive and *Get* refuses them
(`Sensitive: DENIED`), so they cannot be handed to their holders with *Get*.
*Register* of a Split Key answers "Register is not yet supported for objects of
type: SplitKey".

**Reproduction.** Rows *Create Split Key*, *Join Split Key*; Managed objects,
row *Split Key*.

**Verdict: Cosmian README.** The operations and the object are marked as
supported with no caveat. The refusals themselves are clean.

### D19. *Set Constraints*

**What happens.** KMIP 2.1 *Set Constraints* answers `Permission Denied:
SetConstraints requires a configured Crypto Officer`. *Get Constraints* works
(row *Get Constraints*, check *with no constraints set*, passes); reading back
a constraint could not be tried. *PKCS#11* is refused like *Set Constraints*.

**Evidence.**

```
ERROR kmip_binary: crate/server/src/core/operations/message.rs:649: fn_name="process_message" Operation processing failed: Access denied: SetConstraints requires a configured Crypto Officer user="kmipkit"
```

**Verdict: Cosmian README.** The documentation says that when no role is
configured any authenticated user may perform these operations; this server
has no roles in `kms.toml`. For *PKCS#11* the documentation does state the
requirement (an HSM and a Crypto Officer), so that refusal is consistent. Not
tested with a Crypto Officer: it needs a change of server configuration, which
was out of bounds.

### D20. "RSA-OAEP with AES-128-GCM" through *Encrypt*

**What happens.** `algorithms.md` lists a hybrid scheme, RSA-OAEP with
AES-128-GCM, for *Encrypt*, selected with an RSA key and *Cryptographic
Algorithm* AES. The request answers `General Failure: Unexpected server error:
Unable to encrypt with RSA: algorithm not supported for encrypting: AES`. The
equivalent scheme does work for key wrapping (row *RSA-AES Key Wrap*).

**Verdict: Cosmian README.** A *General Failure* for an unsupported
combination is also poor: Spec 2.1 §11.46 "Result Reason Enumeration" has
*Unsupported Cryptographic Parameters* for it.

### D21. EC key pair with a length and no curve

**What happens.** *Create Key Pair* with *Cryptographic Algorithm* EC,
*Cryptographic Length* 256 and no *Recommended Curve* returns an X25519 key
(the public key is OpenSSL NID 1034), not P-256.

**Reproduction.** Key pairs, row *EC P-256*, check *EC, the curve implied by
the length*.

**Standard.** Spec 2.1 §4.14 "Cryptographic Domain Parameters" makes the curve
optional and gives no default; the curves are in §11.45 "Recommended Curve
Enumeration".

**Verdict: Ambiguous.** X25519 is a surprising default for the algorithm value
"EC". Always send *Recommended Curve*.

### D22. Post-quantum algorithms

**What happens.** ML-KEM, ML-DSA and SLH-DSA work in KMIP 2.0 and 2.1 messages
when the *Cryptographic Algorithm* carries the value KMIP 3.0 gives them. KMIP
2.x does not define those values, so the library refuses to write them by name
in a 2.x message (`Cryptographic Algorithm ML-KEM-768 does not exist in KMIP
2.1`); the suite sends the bare number, which the library allows.

**Reproduction.** Key pairs, rows *ML-KEM-768*, *ML-DSA-65*,
*SLH-DSA-SHA2-128s*; *Sign*, row *ML-DSA-65*; checks *by name* and *by the KMIP
3.0 value, in this version's message*.

**Standard.** Spec 2.1 §11.12 "Cryptographic Algorithm Enumeration" does not
have these values; they are in Spec 3.0.

**Verdict: Cosmian KMS**, as an extension rather than a defect: the server
offers 3.0 values without offering KMIP 3.0. The library is right to refuse
the name and right to let a caller send a number.

### D23. *NIST Key Type* and *Rotate Automatic* after creation

**What happens.** Both can be set at *Create*; *Add Attribute* on an existing
object answers `Read Only Attribute: DENIED: this attribute is server-managed
and cannot be added by the user`.

**Standard.** The rules tables of both (Spec 2.1, Table 98 and Table 126) have
"Modifiable by client: No"; that of *Rotate Automatic* has "Initially set by:
Client or Server". Spec 2.1 §4: "The server policy MAY further restrict these
attribute characteristics." *Add Attribute*: "Read-Only attributes SHALL NOT
be added using the Add Attribute operation." A server that sets the attribute
itself when the object is created may so count a later *Add Attribute* as a
change.

**Verdict: Ambiguous**, a restriction the standard permits; the *Result
Reason* is the right one. The suite no longer tries it.

### D24. Smaller differences with the documentation

All **Cosmian README**; none breaks the protocol.

| What | Measured | Documentation |
|---|---|---|
| ChaCha20 (no Poly1305) | Only an 8-byte nonce is accepted (`expected 8 bytes for Chacha20, got 12`); the RFC 8439 form has 12. | Listed with no remark. |
| 3DES | *Create* accepts lengths 112 and 168 only (not 192); *Encrypt* with 3DES is refused. 168 is the length of the test cases of the standard (SKFF-M-4-21 and the others of the kind), and what the suite now asks for; Spec 2.1 only says "typically from 112 to 192 bits". | 3DES key creation listed. |
| Public key in format X.509 | *Register* works; *Get* asking for X.509 answers *Key Format Type Not Supported*. | Format marked supported for public keys. |
| Certificate Request | *Register* answers "not yet supported". | Object marked supported (it is, as an input of *Certify*). |
| *Signature Verify* with a Certificate's identifier | `Invalid Object Type`. | Not mentioned. |
| *Ping*, *Log* | Both work (KMIP 2.1) and *Query* lists them. | Missing from the operations table. |
| *Wrapping Method* MAC/sign | `General Failure ... wrapping key uid is missing`. | Not mentioned; a clean refusal would be better. |
| Transparent DSA public key | *Register* is accepted and *Get* then answers *General Failure*. | DSA marked unsupported; the *Register* should be refused. |
| AES-CBC without *Padding Method* | The server pads with PKCS5. | Stated in its sources; Spec 2.1 §4.16 gives no default. |
| *Interop* | `Operation Not Supported: Interop is disabled`. | Not mentioned in the operations table. |
| *Import* of a PKCS#12 archive | Besides the private key and the certificate, the server makes a public key named `<identifier>_pk` that no *Link* of the private key points to (the only link is *PKCS#12 Certificate Link*), so a client that follows links to clean up leaves it behind. | Not mentioned. |
| *Derive Key*, method *Asymmetric Key* | Works: two X25519 pairs agree on a secret from both sides (checked through keys derived from it, since the secret itself is not extractable). | Not mentioned. |

---

## Known before this work

Listed for completeness; not new. They are in `docs/interop.md` and the library
already handles them.

| # | Deviation | Verdict | Handling |
|---|---|---|---|
| K1 | A KMIP 3.0 request is answered with a message whose header says 3.0 and whose layout is 2.x. | **Cosmian KMS** | `Client::negotiate` falls back (`client/mod.rs`). |
| K2 | JSON: masks written as names are rejected; numbers are required. | **Cosmian KMS** | `MaskNames::Number`, in the server's profile (`profiles/cosmian-kms/profile.yaml`); until 2026-12-09 the JSON encoder always wrote masks as numbers. Since then the verification's standard way writes names, and over JSON every check that sends a mask fails that way, by design. |
| K3 | JSON responses: enumeration names that differ from the normalized ones in underscores (`Invalid_Message`, `SHA256`). | **Cosmian KMS** | The decoders accept them (`spec/mod.rs`). D1 is the same defect in the other direction, which the library does not handle. |

## Consistent with the documentation

- *Operation Not Supported*, cleanly, in every configuration where the
  operation exists: *Adjust Attribute*, *Archive*, *Cancel*, *Delegated Login*,
  *Get Usage Allocation*, *Notify*, *Obtain Lease*, *Poll*, *Process*, *Put*,
  *Query Asynchronous Requests*, *Re-Provision*, *Recover*, *Set Defaults*,
  *Set Endpoint Role*.
- *Query* for Profiles, Validations and Capabilities returns nothing (marked
  unsupported).
- Refused, and either documented as missing or not mentioned: AES-CTR, CFB,
  OFB, CCM; Camellia, ARIA, SM4, Twofish;
  DSA and DH key pairs; brainpool curves; MD5, SHA-1 (for *Hash*), SHA-512/224,
  SHA-512/256, RIPEMD-160; derivation methods ENCRYPT, NIST 800-108 and AWS
  Signature Version 4; transparent DH keys; compressed EC points; Opaque format
  for symmetric keys.
- Batches: several operations in a message, *ID Placeholder* (over TTLV), and
  *Batch Error Continuation Option* Stop, Continue and Undo all behave as Spec
  2.1 §9.6 and §11.5 describe (with Undo, the *Create* before the failure is
  answered *Operation Undone* and the key is gone).

## Library findings

No behaviour of the library was found to contradict the standard. Recorded for
the maintainers:

1. **`docs/interop.md`, table "Cosmian KMS 5.30.0", row on enumeration names.**
   The sentence "The encoders write the normalized name, which the server
   accepts" is false for every name with an underscore (D1). It was true for
   the four operations tested at the time. (Existing document: not edited by
   this work.)
2. **Class of the error for an unreadable JSON response** (D3): it surfaces as
   `Error::Transport(transport::Error::Encoding)` from the HTTPS transport
   (`crates/kmipkit/src/transport/`), the same variant as a broken connection,
   whereas the same content over TTLV would be a protocol error. Its kind is
   `ErrorKind::InvalidResponse`, as for TTLV, and that is what the C ABI and
   the bindings give. Resolved: `Error::DecodeText` (D3).
3. **Usability, not a defect.** Big Integer fields of transparent keys are
   two's complement, as the header of `crates/kmipkit/src/protocol/objects.rs`
   documents; passing OpenSSL's unsigned bytes for a modulus with the top bit
   set produces a negative number, and the server answers "key is
   mathematically invalid". A constructor from an unsigned magnitude would
   avoid the trap.
4. **One refused response loses everything** (D6, D7): a single attribute of
   the wrong type makes `export` and `get_attributes` fail without access to
   the rest. Strict by design; the options are in the changes document.

## Not tested

| What | Why |
|---|---|
| KMIP 3.0 | The server does not offer it (K1). |
| XML | The server does not accept it (HTTP 422). |
| *Set Constraints* with a Crypto Officer; *PKCS#11* with an HSM; *Interop* enabled | Need a different server configuration. |
| FIPS build of the server | Only the non-FIPS image is installed; algorithm availability differs there. |
| Covercrypt, and Cosmian's non-KMIP REST endpoints | Not KMIP. |
| The vendor structure of *Certify* written by name in JSON (D5) | Not by this suite. Tested on 2026-12-08 by `tests/interop.rs`, once the library had names for vendor tags: see the update in D5. |
| Authentication other than the client certificate (plus the *Login* ticket and a Username/Password credential in the header, which were tested) | Not configured on this server. |
