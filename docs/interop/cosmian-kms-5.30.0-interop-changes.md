# Cosmian KMS 5.30.0: what to change, and where

A decision document. For each point where Cosmian KMS 5.30.0 departs from the
KMIP standard and KMIPKit is affected, it gives the change the library would
need, the alternative of reporting it to Cosmian, and a recommendation. The
facts and the citations of the standard are in
[`cosmian-kms-5.30.0-discrepancies.md`](cosmian-kms-5.30.0-discrepancies.md)
(same numbers: D1, D2...); the measurements are in
[`cosmian-kms-5.30.0-results.md`](cosmian-kms-5.30.0-results.md).

Each entry can be read alone. The document was written on 2026-12-07 before any
change; what was decided and done since is in [Status](#status).

## Status

Decided on 2026-12-08: **the default behaviour of the library is always what
KMIP says; what a server needs beyond that is an option.** So the two library
changes recommended below were made as options that are off by default, not
as changes of the default:

| Recommendation | Done as | Closes, when turned on |
|---|---|---|
| D1 option A: enumerations as hexadecimal strings | `ClientBuilder::enumeration_names(EnumerationNames::Hexadecimal)`, in JSON and XML. Default: `ByName`. `INTEROP` block in `crates/kmipkit/src/codec/mod.rs`, `enumeration_text`. | D1, D2 |
| D6 option A: keep unreadable attributes | `ClientBuilder::unreadable_attributes(UnreadableAttributes::Keep)`; the attributes are in the response's `unread_attributes` field. Default: `Fail`. `INTEROP` block in `crates/kmipkit/src/client/mod.rs`, `result`. | D6, D7, D9 (the response is read; those attributes are not) |
| D5, D13: Cosmian's own structure | `kmipkit::vendors::cosmian` and `ExtensionNames::ByName` (see `docs/vendors.md`). | D5 |

On 2026-12-09 every setting this server needs, and the two accommodations
of [Already done](#already-done) that stay on by default, went into the
server's profile, `profiles::cosmian_kms("5.30.0")`
(`profiles/cosmian-kms/profile.yaml`, with the date, change, reason,
standard and test of each): a connection with the profile needs nothing
else ([profiles.md](../profiles.md)). The masks of [Already done](#already-done)
became a setting at the same time: the default writes them by name, the form
of KMIP's test cases, and `MaskNames::Number`, in the profile, writes numbers.
The `INTEROP` blocks named below now point to the profile's rows.

The suite now tries every check the standard way and, if that does not pass,
the flexible way (the options on, `MaskNames::Number` among them); the
results report marks which one passed, and when both fail it shows the
flexible way's outcome. Measured on 2026-12-08, when masks were still written
as numbers by default: over JSON, 218 (KMIP 2.0) and 224 (2.1) checks passed
the standard way and 394 and 400 counting the flexible way. On 2026-12-09,
with masks by name by default: over JSON, 32 and 34 pass the standard way,
since nearly every check sends a mask, and still 394 and 400 counting the
flexible way; over TTLV, 396 and 402, and 398 and 404, as before.

Not done: D3 options A and C. The issues were filed as
<https://github.com/Cosmian/kms/issues/1674>; what Cosmian answered is in
[the discrepancies](cosmian-kms-5.30.0-discrepancies.md#what-cosmian-answered).

Conventions used in every entry:

- **Sent to compliant servers?** Whether the change alters the bytes a server
  that follows the standard receives. "No" means only reading changes, or the
  change is opt-in.
- Any change adopted for this server carries an `INTEROP` block in the code
  (date, server, change, reason, standard), as `docs/interop.md` requires.
- The draft issues below were filed together as
  <https://github.com/Cosmian/kms/issues/1674>.

## Overview

| # | Discrepancy | Recommendation | Changes what is sent? |
|---|---|---|---|
| D1 | JSON: enumeration names with an underscore rejected | **Change the library** (write enumerations as hexadecimal strings in JSON) **and report** | Yes, to an equally standard form |
| D2 | JSON: `IDPlaceholder` not understood | Solved by D1's change; **report** | Same as D1 |
| D3 | JSON: unreadable enumeration names in responses | **Report**; small library change for the error class | No |
| D4 | JSON: tag `PKCS_12FriendlyName` | **Report** only | No |
| D5 | JSON: vendor structure of *Certify* | Nothing (depends on D13) | No |
| D6 | *Short Unique Identifier* as Text String | **Change the library** (tolerant read) **and report** | No |
| D7 | Intervals as Long Integer | **Change the library** (tolerant read) **and report** | No |
| D8 | *Rotate Name* as Text String | **Report** only | No |
| D9 | 2.1 attributes in 2.0 responses | **Change the library** (tolerant read), with D6 | No |
| D10 | PKCS#1 v1.5 *Sign* returns PSS | **Report** (security-relevant); document the working form | No |
| D11 | ECDSA ignores the hash | **Report**; document the working form | No |
| D12 | *Locate* ignores attributes | **Report**; document | No |
| D13 | *Certify* needs a vendor structure | **Report**; optional vendor helper later | No |
| D14, D15 | Attributes the server does not set | **Report** only | No |
| D16 | Asynchronous Mandatory performed synchronously | **Report** only | No |

D17 to D24 are documentation or policy matters on Cosmian's side and need
nothing from the library; they are listed at the end with a one-line issue
each.

---

## Already done

Three accommodations for this server were in the library before this work.
The suite confirms all three are still needed with 5.30.0.

| What the server does | What the library does | Where |
|---|---|---|
| Answers a KMIP 3.0 request with a message that says 3.0 and has the 2.x layout. | `Client::negotiate` takes an unreadable answer as a refusal of that version and tries the next. | `crates/kmipkit/src/client/mod.rs`, `INTEROP` block |
| JSON: rejects masks written as bit names. | The JSON encoder wrote masks as numbers; the decoder reads both. Since 2026-12-09, the setting `MaskNames::Number`, in the profile (see [Status](#status)). | `profiles/cosmian-kms/profile.yaml`, row `mask_names` |
| JSON responses: enumeration names that differ from the normalized ones in underscores. | The JSON and XML decoders accept a name that matches exactly one value once underscores are ignored. | `crates/kmipkit/src/spec/mod.rs`, `enumeration_names` |

The third one covers reading only. Its counterpart for writing is D1.

---

## D1. JSON: enumeration names with an underscore are rejected

**Problem.** Cosmian rejects `"SHA_256"`, `"PKCS_8"`, `"X_509"`, `"P_256"`...,
which are the names Profiles 2.1 §5.5.1.1 prescribes. It accepts the number,
the hexadecimal string, and the name without the underscore. About 160 of the
checks of each configuration failed over JSON for this reason alone in the run
of 2026-12-08, when masks were written as numbers (the *Pass, flexible only*
column then; since masks are written by name by default, that column also
counts every check that sends a mask, K2).

**Library change, option A (recommended): write enumerations as hexadecimal
strings in JSON.**
- Where: `crates/kmipkit/src/codec/json.rs`, `value_json`, the arm for
  `Value::Enumeration`, which today calls `enumeration_text` in
  `crates/kmipkit/src/codec/mod.rs`. XML keeps the names.
- Behaviour: `"value":"0x00000006"` instead of `"value":"SHA_256"`. It is the
  same decision already taken for masks (numbers instead of names), and it
  leaves the decoder as it is.
- Sent to compliant servers? Yes, in another form the standard gives the same
  standing: Profiles 2.1 §5.5.1.6.7 lists number, hexadecimal string and
  CamelCase text.
- Risk: low for interoperability (a JSON server must read all three forms);
  the cost is legibility of requests in logs and in `raw_json`, and any
  existing test that compares JSON request text would need its expected text
  updated. A server that only reads names would break; none is known, and it
  would be as non-compliant as Cosmian is today.

**Option B: a client option** (`json_enumerations(Names | Hex)`, default
names). No change for other servers; every Cosmian user must know to set it.
The rule of `docs/interop.md` asks for an option only when the accommodation
changes what compliant servers receive "in a way they could reject"; a
hexadecimal enumeration is not such a case, so the rule allows option A as the
default.

**Option C: write the names without underscores.** Rejected: it sends
something the standard does not define to every server.

**Upstream issue (draft).**
> **JSON TTLV: standard enumeration names containing an underscore are
> rejected (`SHA_256`, `PKCS_8`, `X_509`, `P_256`)**
>
> A JSON request with `{"tag":"HashingAlgorithm","type":"Enumeration","value":"SHA_256"}`
> fails with `Unknown enumeration value: "SHA_256" for HashingAlgorithm`;
> `"SHA256"`, `"0x00000006"` and `6` work. KMIP Profiles 2.1 §5.5.1.1
> (Normalizing Names) replaces non-word characters with an underscore, so the
> normative names are `SHA_256`, `PKCS_8`, `X_509`, `P_256`, `HMAC_SHA256`...
> The server also writes the names without the underscore in its responses.
> Please accept (and ideally emit) the normalized names. Seen in 5.30.0.

**Recommendation.** Option A, and file the issue. Option A also removes D2
and makes the JSON transport as useful as TTLV against this server. If the
legibility of names matters more than Cosmian over JSON, take option B.

## D2. JSON: the *ID Placeholder* in a batch

**Problem.** Over JSON, `{"tag":"UniqueIdentifier","type":"Enumeration","value":"IDPlaceholder"}`
is taken as an identifier whose text is "IDPlaceholder" (`Object Not Found`).
The enumeration is standard in KMIP 2.0 and 2.1 (Spec 2.1 §4.58 and §11.58;
Spec 2.0 §4.51 and §11.56) and its normalized name is `IDPlaceholder`. Over
TTLV it works; over JSON it works as the number 1 or by omission.

**Library change, option A: none specific; adopt D1's option A.** With
enumerations as hexadecimal strings the placeholder travels as
`"0x00000001"`. Verified both ways: the suite's check passes the flexible way
(which writes that form), and a batch *Create* + *Activate* sent by hand with
`curl` and `"value":"0x00000001"` answers Success for both items.

**Option B: write the placeholder by omission in KMIP 2.x.**
- Where: `crates/kmipkit/src/protocol/identifier.rs`, `Identifier::encode`
  cannot omit by itself (it returns an item); the omission would go in the
  operations' `encode`, for `Identifier::Placeholder` of value *ID Placeholder*
  when the version is 2.0 or 2.1. Roughly one line per operation with an
  identifier, or one helper in `protocol/fields.rs`.
- Behaviour: in 2.x the *Unique Identifier* is left out ("If omitted, then the
  ID Placeholder value is used by the server", Spec 2.1 §6.1.1 and the other
  operations); in 3.0, where omission no longer exists, the enumeration is
  written as today.
- Sent to compliant servers? Yes: a different, equally standard form in 2.x,
  in all three encodings.
- Risk: medium. It is the older and more widely implemented form, so it is
  unlikely to break a server; but it touches every operation, makes 2.x and
  3.0 differ where they need not, and does not cover the other values of the
  enumeration (*Unique Identifier* of *Locate*, of *Certify*...), which keep
  failing over JSON.

**Option C: nothing; document "over JSON with Cosmian, use omission"** (the
caller passes no identifier). Possible only where the API lets the identifier
be absent.

**Upstream issue (draft).**
> **JSON TTLV: `UniqueIdentifier` of type Enumeration (`IDPlaceholder`) is
> read as a text identifier**
>
> In a batch Create + Activate over JSON, an Activate with
> `{"tag":"UniqueIdentifier","type":"Enumeration","value":"IDPlaceholder"}`
> fails with `Object_Not_Found: object not found for identifier
> IDPlaceholder`. The same batch works in binary TTLV, and in JSON with
> `"value":1` or with the Unique Identifier omitted. KMIP 2.1 §4.58 allows the
> Unique Identifier to be an Enumeration (§11.58, ID Placeholder = 1). The
> JSON reader seems to ignore `"type":"Enumeration"` when the value is a
> string. Seen in 5.30.0.

**Recommendation.** Option A (it comes free with D1) and file the issue. Take
option B only if D1's option A is rejected.

## D3. JSON: enumeration names in responses that cannot be read

**Problem.** The server writes `PKCS1v15` (normalized: `PKCS1V1_5`), and names
of its own for extension values: `CURVEED25519`, `CURVEED448`,
`OpenPgpSecretKey`, and an *Opaque Data Type*. The library fails to decode the
whole response ("the response is not valid KMIP JSON"; "not a KMIP
message" before 2026-12-09). Affects: *Get* of a key wrapped with
RSA PKCS#1 v1.5, of Ed25519 and Ed448 public keys, of PGP keys and of opaque
objects, over JSON only.

**Library change, option A: make the comparison of names case-insensitive as
well as underscore-insensitive.**
- Where: `crates/kmipkit/src/spec/mod.rs`, the `value_of` closure of
  `enumeration_names` (the existing `INTEROP` block).
- Behaviour: `PKCS1v15` would match `PKCS1V1_5`. It keeps the rule "accepted
  only if exactly one value matches".
- Sent to compliant servers? No (reading only).
- Risk: low; it fixes one of the four names.

**Option B: read an unknown enumeration name as an unknown value instead of
failing.** Not possible: a name with no number cannot be represented (the
library keeps unknown values by number), and inventing one would corrupt a
re-encoding. Rejected.

**Option C: error class.** Independently of the above, report a response that
arrived whole and cannot be decoded as a protocol error and not as
`transport::Error::Encoding`. Where: the HTTPS transport in
`crates/kmipkit/src/transport/` and its mapping in `client/mod.rs`. No effect
on the wire. **Done:** the transport reports it as
`transport::Error::DecodeText`, and the client as `Error::DecodeText`.

**Upstream issue (draft).**
> **JSON TTLV responses use non-normalized or non-standard enumeration names
> (`PKCS1v15`, `CURVEED25519`, `OpenPgpSecretKey`)**
>
> In JSON responses, Padding Method is written `PKCS1v15` (KMIP Profiles 2.1
> §5.5.1.1 gives `PKCS1V1_5`), and vendor extension values are written with
> ad-hoc names (`CURVEED25519`, `CURVEED448` for Recommended Curve,
> `OpenPgpSecretKey` for Key Format Type, a name for Opaque Data Type). A
> client that follows the Profiles cannot map these names to values. Extension
> values have no normative name and should be written as hexadecimal strings
> (§5.5.1.6.7). Seen in 5.30.0.

**Recommendation.** File the issue. Option A is cheap and harmless; option C
is worth doing for its own sake. The three extension names can only be fixed
by Cosmian; until then those objects must be read over TTLV.

## D4. JSON: tag name `PKCS_12FriendlyName`

**Problem.** The normalized tag name of *PKCS#12 Friendly Name* is not
recognised over JSON: *Add Attribute* is refused and *Create* drops the
attribute silently. Over TTLV it works.

**Library change.** The only possible one is writing tags as hexadecimal
strings in JSON (`"tag":"0x420100"` style, Profiles 2.1 §5.5.1.6), in
`crates/kmipkit/src/codec/json.rs`. It would make JSON requests unreadable for
people, for one attribute of one server. Sent to compliant servers: yes.
Risk: low technically, high in legibility.

**Upstream issue (draft).**
> **JSON TTLV: attribute `PKCS_12FriendlyName` is not recognised**
>
> AddAttribute with `{"tag":"PKCS_12FriendlyName",...}` fails with `unknown
> variant PKCS_12FriendlyName`, and a Create carrying it succeeds but the
> attribute is not stored. `PKCS_12FriendlyName` is the normalized name of
> "PKCS#12 Friendly Name" (KMIP Profiles 2.1 §5.5.1.1). It works in binary
> TTLV. Same family as the enumeration names with underscores. Seen in 5.30.0.

**Recommendation.** Report only. No library change.

## D5. JSON: the vendor structure of *Certify*

**Problem.** Inferred, not isolated: the structure Cosmian requires for
*Certify* (D13), sent over JSON with its tag as a hexadecimal string, is not
recognised. Everything that needs a certificate made by the server fails over
JSON.

**Recommendation.** Nothing now. It disappears if Cosmian accepts the standard
certificate attributes (D13). Mention it in the D13 issue.

**Update, 2026-12-08.** Isolated: the server reads its tag in JSON only by
name. With `ExtensionNames::ByName` *Certify* passes over JSON.

---

## D6. *Short Unique Identifier* is a Text String

**Problem.** Every object has a *Short Unique Identifier* that the server
sends as a Text String; the standard says "SHALL be a 32 byte byte string"
(Spec 2.1 §4.56, Spec 2.0 §4.49). The library rejects the whole response, so
`export` and `get_attributes` without a list of names never work against this
server, in any encoding. It is the discrepancy with the largest effect on the
library's users.

**Library change, option A (recommended): keep an attribute that cannot be
read instead of failing.**
- Where: the attribute decoder in `crates/kmipkit/src/protocol/attributes/mod.rs`
  (the table that maps `ShortUniqueIdentifier(Vec<u8>) = ByteString`, and the
  function that reads a list of attributes).
- Behaviour: when an attribute of a response has a known tag and a type or
  content the standard does not allow, it is kept as an "unread" attribute
  (tag plus the raw item) and the rest of the response is read normally. The
  typed accessors do not return it; a method lists the unread ones. Strictness
  stays for requests and for everything that is not an attribute.
- Sent to compliant servers? No.
- Risk: low to medium. A malformed attribute no longer raises an error, so a
  caller that needs that attribute must look at the unread list; the default
  becomes lenient reading, which is the usual robustness rule. It solves D6,
  D7 and D9 at once, and future cases, without a line per server.

**Option B: accept this attribute as a Text String.** One `INTEROP` exception
in the same table: `ShortUniqueIdentifier` read from Byte String or Text
String (kept as the bytes of the text, or in a new variant). Smallest change;
needs a twin for D7 and another for D9.

**Option C: nothing.** Users ask for named attributes and use `get` instead
of `export`. The suite's `tolerable` helper (`verifications/rust/src/kit.rs`) shows the
rewriting a caller would otherwise need.

**Upstream issue (draft).**
> **`ShortUniqueIdentifier` is returned as a Text String; KMIP requires a
> 32-byte Byte String**
>
> GetAttributes and Export return `ShortUniqueIdentifier` with type
> TextString. KMIP 2.1 §4.56 (2.0 §4.49): "The Short Unique Identifier SHOULD
> be generated as a SHA-256 hash of the Unique Identifier and SHALL be a 32
> byte byte string." Strict clients reject the whole response, which makes
> Export and a full GetAttributes unusable for them. Seen in 5.30.0, TTLV and
> JSON.

**Recommendation.** Option A and file the issue. If option A is judged too
large now, option B for D6 and D7 as a stopgap.

## D7. Intervals returned as Long Integer

**Problem.** *Protection Period* (Spec 2.1 §4.43), *Rotate Interval* (§4.51)
and *Rotate Offset* (§4.54) are Interval in the standard; the server accepts
them as Interval and returns them as Long Integer. The library rejects the
response (`Protection Period must be a Interval, found a Long Integer`).

**Library change.** Covered by D6's option A (the attribute would be kept
unread). Specific alternative: in
`crates/kmipkit/src/protocol/attributes/mod.rs`, read these three from
Interval or from a Long Integer that fits in 32 bits, with an `INTEROP` block.
Sent to compliant servers: no. Risk: low.

**Upstream issue (draft).**
> **`ProtectionPeriod`, `RotateInterval` and `RotateOffset` are returned as
> Long Integer instead of Interval**
>
> These attributes are accepted as Interval in Create/AddAttribute and come
> back from GetAttributes as LongInteger. KMIP 2.1 §4.43, §4.51 and §4.54
> define them as Interval. Seen in 5.30.0, TTLV and JSON.

**Recommendation.** With D6: option A there, or the specific alternative here.
File the issue.

## D8. *Rotate Name* must be a Text String

**Problem.** KMIP 2.1 defines *Rotate Name* as a structure (Spec 2.1 §4.53,
Table 135); the server only parses a Text String (the KMIP 3.0 shape) and then
requires it to equal the key's own *Unique Identifier*.

**Library change.** Writing the 3.0 shape in a 2.1 message for this server.
Where: `RotateName` in `crates/kmipkit/src/protocol/attributes/structures.rs`.
Sent to compliant servers: yes, and it would be wrong for them. Risk: high.
Even then the second restriction makes the attribute useless as a name.

**Upstream issue (draft).**
> **`RotateName` is parsed as a Text String in KMIP 2.1; the standard defines
> a structure**
>
> A KMIP 2.1 Create with RotateName as the structure of §4.53 (Rotate Name
> Value, Rotate Name Type) fails with `expected a TextString value in TTLV;
> tag='RotateName' actual=Structure`. Sent as a Text String it is refused
> unless it equals the key's Unique Identifier, a restriction the standard
> does not have. Seen in 5.30.0.

**Recommendation.** Report only. No library change.

## D9. KMIP 2.1 attributes in KMIP 2.0 responses

**Problem.** In a KMIP 2.0 exchange the server returns attributes that only
exist from 2.1 (*Rotate Generation*, Spec 2.1 §4.50). Hidden behind D6 today.

**Library change.** Covered by D6's option A if "not defined in this version"
is treated like "unreadable" for attributes of a response. Where: the same
decoder. Sent to compliant servers: no. Risk: low.

**Upstream issue.** One line inside the D6 issue: "KMIP 2.0 responses also
include 2.1-only attributes such as RotateGeneration."

**Recommendation.** Solve it together with D6.

---

## D10. *Sign* with PKCS#1 v1.5 padding returns an RSASSA-PSS signature

**Problem.** With {*Padding Method* PKCS1 v1.5, *Hashing Algorithm*} the
server answers Success with a PSS signature. With *Digital Signature
Algorithm* (for example SHA-256 with RSA Encryption) it signs PKCS#1 v1.5
correctly.

**Library change.** None is appropriate: the request is right and the library
must not rewrite cryptographic parameters behind the caller. What can be done
without touching the wire is documentation: in the rustdoc of `sign`
(`crates/kmipkit/src/client/calls/cryptography.rs`) and in `docs/interop.md`,
say that with Cosmian the scheme must be named with *Digital Signature
Algorithm*.

**Upstream issue (draft).**
> **Sign: Padding Method `PKCS1 v1.5` is ignored and an RSASSA-PSS signature
> is returned**
>
> Sign with an RSA private key and CryptographicParameters {PaddingMethod
> PKCS1v15, HashingAlgorithm SHA256} returns Success, but the signature only
> verifies as RSASSA-PSS/SHA-256, not as RSASSA-PKCS1-v1_5 (checked with
> OpenSSL). With DigitalSignatureAlgorithm SHA256WithRSAEncryption the result
> is a correct PKCS#1 v1.5 signature. A silent change of scheme breaks
> verification by third parties; the request should be honoured or refused.
> Seen in 5.30.0, SHA-1/256/384/512.

**Recommendation.** Report, with priority: it is the only finding where the
server returns a wrong cryptographic result with a success status. Add the
documentation note.

## D11. ECDSA ignores the *Hashing Algorithm*

**Problem.** P-384 and P-521 keys with {ECDSA, SHA-384 or SHA-512} produce
ECDSA over SHA-256. *Digital Signature Algorithm* is honoured.

**Library change.** None; same documentation note as D10.

**Upstream issue (draft).**
> **Sign: Hashing Algorithm is ignored for ECDSA (always SHA-256) unless
> Digital Signature Algorithm is given**
>
> Sign with a P-384 key and CryptographicParameters {CryptographicAlgorithm
> ECDSA, HashingAlgorithm SHA384} returns a signature that verifies with
> SHA-256 only. With DigitalSignatureAlgorithm ECDSAWithSHA384 the hash is
> honoured. Same for P-521/SHA-512. Seen in 5.30.0.

**Recommendation.** Report (it can go in the same issue as D10).

## D12. *Locate* ignores attributes it does not index

**Problem.** *Locate* by any of some twenty attributes (dates, *Cryptographic
Usage Mask*, *Sensitive*, *Extractable*, *Comment*, *Vendor Attribute*...)
returns objects that do not match, against "Returned objects SHALL match all
of the attributes in the request" (Spec 2.1 §6.1.28, Spec 2.0 §6.1.27).

**Library change.** None on the wire. A client-side filter (a *Get
Attributes* per result) would hide the defect at the cost of N more requests
and is not the library's job. Document it in `docs/interop.md`: with Cosmian,
trust *Locate* only for *Name*, *Object Group*, *Link*, *Application Specific
Information*, *State*, type, algorithm and length.

**Upstream issue (draft).**
> **Locate silently ignores attributes it cannot filter on and returns
> non-matching objects**
>
> Locate with, for example, `Sensitive=true`, a `DeactivationDate`, a
> `CryptographicUsageMask` or a `VendorAttribute` returns objects that do not
> have that value. KMIP 2.1 §6.1.28: "Returned objects SHALL match all of the
> attributes in the request." A client that acts on the result (for example
> destroying expired keys) gets the wrong set. Please filter on them or refuse
> the request. Seen in 5.30.0.

**Recommendation.** Report; add the documentation note.

## D13. *Certify* needs a vendor structure

**Problem.** The subject of the certificate must travel in a structure with a
Cosmian extension tag; the standard attributes *Certificate Subject CN*, *O*,
*C* (Spec 2.1 §4.6, Table 39) are refused. The library has no type for that
structure, but it can carry any item as an attribute, and the suite builds it
that way (`cosmian_subject` in `verifications/rust/src/checks/operations.rs`), over TTLV.

**Library change (optional): a vendor helper.** Nothing is needed to send the
structure, as the suite shows. A named helper for it would live outside the
protocol modules (for example a `vendor::cosmian` module) so the core keeps to
the standard. Sent to compliant servers: no (only when called). Risk: low;
cost: a vendor-specific surface to maintain.

**Upstream issue (draft).**
> **Certify does not accept the KMIP 2.x certificate attributes (Certificate
> Subject CN/O/C...)**
>
> Certify of a public key with attributes CertificateSubjectCN,
> CertificateSubjectO and CertificateSubjectC fails with `Certify from
> Subject: the subject name is not found in the attributes`; the subject is
> only read from the vendor structure `CertificateAttributes` (tag 0x540001).
> KMIP 2.1 §4.6 defines these fields as individual attributes. Over JSON the
> vendor structure is not recognised when its tag is written in hexadecimal.
> Seen in 5.30.0.

**Recommendation.** Report. Decide on the vendor helper only if Cosmian
certificates become a real use case; until then `docs/interop.md` can point to
the suite's `cosmian_subject` as the recipe.

## D14 and D15. Attributes the server does not set

**Problem.** Not returned for certificates: *X.509 Certificate Identifier*,
*Issuer*, *Subject* (Spec 2.1 §4.61 to §4.63, "SHALL be set by the server"),
*Digital Signature Algorithm* (§4.22), *Certificate Subject CN* / *Issuer CN*.
Not returned at all: *Lease Time* (§4.30), *Opaque Data Type* (§4.37).

**Library change.** None possible: the data is not there. A caller can parse
the certificate itself.

**Upstream issue (draft).**
> **Certificates: X.509 Certificate Identifier/Issuer/Subject and Digital
> Signature Algorithm attributes are never set**
>
> After Register or Certify of an X.509 certificate, GetAttributes does not
> return X509CertificateIdentifier, X509CertificateIssuer,
> X509CertificateSubject, DigitalSignatureAlgorithm, nor the Certificate
> Subject/Issuer CN attributes, which KMIP 2.1 §4.61-§4.63 and §4.22 say the
> server SHALL set; the README lists them as supported. LeaseTime (§4.30) and
> OpaqueDataType (§4.37) are likewise never returned. Seen in 5.30.0.

**Recommendation.** Report only.

## D16. *Asynchronous Indicator* Mandatory

**Problem.** A request with Mandatory is performed synchronously and answered
with Success; the standard says the server "SHALL process all batch items in
the request asynchronously" (Spec 2.1 §11.3, Table 431) and the server has no
*Poll*.

**Library change.** None. The library returns the result it was given, which
is the useful behaviour. Making it fail because the answer was not *Operation
Pending* would punish the caller for the server's leniency.

**Upstream issue (draft).**
> **Asynchronous Indicator `Mandatory` is silently processed synchronously**
>
> A request whose header has AsynchronousIndicator=Mandatory is executed and
> answered with Success and no Asynchronous Correlation Value. KMIP 2.1 §9.2
> and §11.3 require asynchronous processing for Mandatory; since Poll and
> Cancel are not supported, the request should be refused. Seen in 5.30.0.

**Recommendation.** Report only, low priority.

---

## Documentation and policy points (no library change)

One issue for Cosmian's documentation would cover them. Draft title: **README
/ KMIP support tables: several entries do not match 5.30.0 behaviour**. Lines
for its body:

| # | Line for the issue |
|---|---|
| D17 | *Get* of a Deactivated key answers `Permission Denied: DENIED` while a Compromised key can be read; documented in the *Get* page but not in the README, and the reason is not informative. |
| D18 | Split keys: only XOR is implemented (polynomial methods "not yet implemented"), parts are Sensitive and cannot be retrieved with *Get*, and *Register* of a Split Key is refused; the tables mark all as supported. |
| D19 | *Set Constraints* answers "requires a configured Crypto Officer" on a server with no roles, where the documentation says any authenticated user may. |
| D20 | "RSA-OAEP with AES-128-GCM" via *Encrypt* (RSA key, algorithm AES) answers *General Failure*; it works only as key wrapping. |
| D21 | *Create Key Pair* EC with length 256 and no curve returns an X25519 key; state the default or refuse. |
| D22 | ML-KEM, ML-DSA and SLH-DSA use KMIP 3.0 algorithm values in 2.x messages; say so, since 3.0 itself is not offered. |
| D23 | *NIST Key Type* and *Rotate Automatic* are creation-only. |
| D24 | ChaCha20 takes an 8-byte nonce only; 3DES keys of 112/168 bits and no 3DES encryption; public keys cannot be exported as X.509; *Register* of a Certificate Request is not supported; *Ping* and *Log* work and are missing from the operations table; *Wrapping Method* MAC/sign and *Get* of a registered DSA public key answer *General Failure* instead of a refusal. |

For the library the only action is to copy the useful ones (D17, D18, D21,
D22) into the Cosmian section of `docs/interop.md`.

## Corrections to the library's own documents

Independent of any decision above:

1. `docs/interop.md`, Cosmian table, row on enumeration names: replace "The
   encoders write the normalized name, which the server accepts" by the facts
   of D1.
2. `docs/interop.md`, row on `IDPlaceholder` ("Open: nothing yet"): point to
   D2 and to the decision taken.
3. `docs/interop.md`, "Not exercised yet against this server": replace by a
   link to `docs/interop/`.

## Suggested order

1. D1 option A (enumerations as hexadecimal strings in JSON): one function,
   brings JSON from about 220 to about 380 passing checks per configuration,
   and closes D2.
2. D6 option A (unread attributes), which also closes D7 and D9 and makes
   `export` and a full `get_attributes` work in every encoding.
3. D3 options A and C (small).
4. File the upstream issues: D10/D11 first, then D1/D2/D3/D4 as one family,
   D6/D7/D9, D12, D13/D14, and the documentation list.
5. Run the suite again after each step: the generated report shows the effect
   row by row.
