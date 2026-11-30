# Rust protocol payload conformance review — part A (C2S ops Activate … Interop)

Scope: `crates/kmipkit-protocol/src` (payload models, encode/decode, local validation) at commit f19bdd6,
compared with KMIP 2.0, 2.1 and 3.0 (WD 13 Jul 2026) §6.1 payload tables (`baseline/payloads.json`) and the
referenced §2/§3/§4/§5/§7 structure definitions (`baseline/{2.0,2.1,3.0}.txt`).
All paths below are relative to `crates/kmipkit-protocol/src/` unless prefixed otherwise. Read-only review.

## 1. Summary

* Wire operation codes used by every in-scope model are correct for all three versions (verified against
  §11 Operation Enumeration of each spec; e.g. Interop 0x34, Get Constraints 0x38, Create Group 0x3C … Decapsulate 0x42).
  `VersionGate::operation_span` correctly blocks Get Constraints in 2.0 and the 7 KMIP 3.0 ops in 2.0/2.1
  (enforced by the client, not by the models).
* Field order and TTLV tags of every request payload match the spec tables for 2.0/2.1; 3.0-only fields
  (Seed in Create Key Pair, Deactivation Reason/Date, KEM fields) use the correct 3.0 tags (0x4201C6, 0x4201B8, 0x42002F).
* The models are **version-agnostic and 2.1-centric**. The dominant problems are KMIP 3.0 ones:
  Unique Identifier becomes REQUIRED in 3.0 but is still optional in 14 in-scope models (A-01); the 3.0 UID
  encodings (Identifier / Reference / Name Reference) are only partially representable/parsable (A-02, A-04, A-05);
  five attribute/attribute-query models hard-code Text-String UIDs (A-03); several nested 3.0 structure changes are
  not modelled (A-10, A-11).
* Version-independent defects: Certify rejects the spec-defined ID-Placeholder form (A-06), Create Split Key
  mis-parses Pending/Undone results (A-08), Discover Versions cannot send the spec-allowed empty request (A-09),
  several response parsers are strict and reject extension fields (A-12), generic schema descriptors mistype
  Attribute Reference (A-20).

Finding count: High 5, Medium 8, Low 6, Info 4.

## 2. Coverage matrix

Legend: **OK** = all fields present, correct order/tag/type, requiredness correct; **Partial** = model complete but
issue(s) listed; **Broken** = spec-conformant traffic cannot be produced/parsed; **N/A** = op not defined in that
version (and gate verified to block it).

| Operation (3.0 §6.1) | 2.0 req | 2.0 resp | 2.1 req | 2.1 resp | 3.0 req | 3.0 resp | Issue IDs |
|---|---|---|---|---|---|---|---|
| Activate | OK | OK | OK | OK | Partial | Partial | A-01, A-02 |
| Add Attribute | Partial | Partial | Partial | Partial | Broken | Broken | A-03, A-05, A-12 |
| Adjust Attribute | Partial | Partial | Partial | Partial | Broken | Broken | A-03, A-12, A-20 |
| Archive | OK | OK | OK | OK | Partial | Partial | A-01, A-02 |
| Cancel | OK | OK | OK | OK | OK | OK | — |
| Certify | Partial | OK | Partial | OK | Partial | Partial | A-02, A-06, A-22 |
| Check | OK | OK | OK | OK | Partial | Partial | A-01, A-02 |
| Create | OK | OK | OK | OK | Partial | OK | A-05, A-22 |
| Create Credential | N/A | N/A | N/A | N/A | OK | OK | A-18 |
| Create Group | N/A | N/A | N/A | N/A | Partial | OK | A-05 |
| Create Key Pair | Partial | OK | Partial | OK | Partial | OK | A-07, A-15, A-19, A-22 |
| Create Split Key | OK | Partial | OK | Partial | Partial | Partial | A-04, A-08, A-22 |
| Create User | N/A | N/A | N/A | N/A | Partial | OK | A-05 |
| Deactivate | N/A | N/A | N/A | N/A | OK | OK | A-18 |
| Decapsulate | N/A | N/A | N/A | N/A | OK | OK | A-02 |
| Decrypt | OK | OK | OK | OK | Broken | Partial | A-01, A-04, A-11 |
| Delegated Login | OK | OK | OK | OK | OK | OK | — |
| Delete Attribute | Partial | Partial | Partial | Partial | Broken | Broken | A-03, A-12, A-17, A-20 |
| Derive Key | Partial | Partial | Partial | Partial | Partial | Partial | A-04, A-13, A-14 |
| Destroy | OK | OK | OK | OK | Partial | Partial | A-01, A-02 |
| Discover Versions (C2S) | Partial | Partial | Partial | Partial | Partial | Partial | A-09 |
| Encapsulate | N/A | N/A | N/A | N/A | OK | OK | A-02, A-11 |
| Encrypt | OK | OK | OK | OK | Broken | Partial | A-01, A-04, A-11 |
| Export | OK | OK | OK | OK | Partial | Partial | A-01, A-04, A-10 |
| Get | OK | Partial | OK | Partial | Partial | Broken | A-01, A-04, A-10, A-12 |
| Get Attributes | Partial | Partial | Partial | Partial | Broken | Broken | A-03, A-05, A-12, A-16, A-20 |
| Get Attribute List | Partial | Partial | Partial | Partial | Broken | Broken | A-03, A-12 |
| Get Constraints | N/A (blocked) | N/A | OK | OK | OK | OK | — |
| Get Usage Allocation | OK | OK | OK | OK | Partial | Partial | A-01, A-02 |
| Hash | OK | OK | OK | OK | OK | OK | A-11 (nested only) |
| Import | OK | Partial | OK | Partial | Partial | Partial | A-04, A-05 |
| Interop | OK | Partial | OK | Partial | OK | Partial | A-12 |

Field-level verification performed for every row (presence, order, tag, TTLV type, repetition):

* Lifecycle (Activate 0x12, Archive 0x15, Destroy 0x14): request `[UID?]` via `lifecycle::request_payload`
  (`lifecycle.rs:9-23`); response exactly one UID, unknown fields tolerated (`lifecycle.rs:25-39`).
* Add Attribute 0x0D: `[UID? text][New Attribute 0x42013D{attr}]` (`add_attribute.rs:58-78`). Adjust Attribute 0x30:
  `[UID? text][Attribute Reference 0x42013B enum|struct][Adjustment Type 0x420158][Adjustment Value 0x420162?]`
  (`adjust_attribute.rs:116-150`). Delete Attribute 0x0F: `[UID?][Current Attribute 0x42013C?][Attribute Reference?]`
  (`delete_attribute.rs:70-99`).
* Cancel 0x19: `[Asynchronous Correlation Value 0x420006]`; response requires ACV then Cancellation Result 0x420012
  in order (`cancel.rs`, `parse_success_payload`). Matches all versions.
* Certify 0x06: `[UID?][Cert Req Type 0x420019?][Cert Req Value 0x420140?][Attributes 0x420125?][PSM 0x42015F?]`.
* Check 0x09: `[UID?][Usage Limits Count 0x420096 LongInt?][Crypto Usage Mask 0x42002C Int?][Lease Time 0x420049 Interval?]`;
  response parses same fields and only requires UID on success (`check.rs:235-307`) — matches "Yes, unless a failure".
* Create 0x01 `[Object Type][Attributes][PSM?]`; response Object Type + UID required (`create.rs:170-200, 338-374`).
* Create Key Pair 0x02: Common/Private/Public Attributes 0x420126/7/8, Common/Private/Public PSM 0x420163/4/5, Seed 0x4201C6
  (`create_key_pair.rs` `into_ttlv_payload`); response Private/Public Key UID 0x420066/0x42006F.
* Create Split Key 0x28: `[Object Type][UID?][Parts Int][Threshold Int][Method Enum][Prime Field Size BigInt?][Attributes][PSM?]`;
  response UID repeated (`create_split_key.rs:448-464`).
* Create Credential 0x3F `[Credential Type 0x420024][Attributes][one of Password/Device/HashedPassword/OTP Credential or Certificate]`;
  system objects match 3.0 §2.1.3 Tables 5/7/9/11 (`system_credential_objects.rs:39-66`). Create Group 0x3C / Create User 0x3E
  `[Attributes]`, response UID.
* Deactivate 0x40 `[UID][Deactivation Reason 0x4201B8?][Deactivation Date 0x42002F?]`; Encapsulate 0x41 `[UID][CP?][Attributes?]`
  → `[UID][Data]`; Decapsulate 0x42 `[UID][CP?][Data][Attributes?]` → `[UID]`, Data in response rejected (`kem.rs`).
* Encrypt 0x1F / Decrypt 0x20: all Table fields in order incl. AE Additional Data 0x4200FE / AE Tag 0x4200FF;
  multipart framing and "initial request only" AEAD rules match §6.1.20/§6.1.17 text (`multipart.rs`, `decrypt.rs:85-106`).
* Delegated Login 0x2F `[Lease Time Interval|DateTime?][Request Count?][Usage Limits?][Rights]`, response Ticket (`delegated_login.rs`).
* Derive Key 0x05 `[Object Type][UID+ (repeated)][Derivation Method][Derivation Parameters][Attributes]`; Derivation
  Parameters members CP/IV/Derivation Data (repeated)/Salt/Iteration Count match §7.12 Table 364 / 3.0 Table 474.
* Discover Versions 0x1E `[Protocol Version{Major,Minor}]*`.
* Get 0x0A / Export 0x2B `[UID?][Key Format Type 0x420042?][Key Wrap Type 0x4200F8?][Key Compression Type 0x420041?][KWS 0x420047?]`;
  Export response Object Type, UID, Attributes, object (`export.rs:306-360`).
* Get Attributes 0x0B `[UID?][Attribute Reference*]`; Get Attribute List 0x0C `[UID?]` → `[UID][Attribute Reference+]`.
* Get Constraints 0x38 empty request → `[Constraints 0x420168]`. Get Usage Allocation 0x11 `[UID?][Usage Limits Count]`.
* Hash 0x27 `[CP (Hashing Algorithm enforced)][Data?][Correlation?][Init?][Final?]` → `[Data?][Correlation?]`.
* Import 0x2A `[UID][Object Type][Replace Existing?][Key Wrap Type?][Attributes][Object]`, Key Wrap Type iff Key Wrapping Data (`import.rs:90-167`).
* Interop 0x34 `[Interop Function 0x420160][Interop Identifier 0x420161]` → empty payload.

## 3. Findings

### A-01 — KMIP 3.0 REQUIRED Unique Identifier is not modelled or enforced
* Severity: **High** — Versions: 3.0
* Spec: 3.0 §6.1 request tables for Activate, Add/Adjust/Delete Attribute, Archive, Check, Decrypt, Destroy, Encrypt,
  Export, Get, Get Attributes, Get Attribute List, Get Usage Allocation (UID "Yes"; 2.x "No"; `baseline/versiondiff.txt`);
  3.0 §4.68 / ID-Placeholder text (3.0.txt ~41026-41051: the placeholder is now expressed by the UID enumeration value "ID Placeholder").
* Evidence: `activate.rs:22`, `archive.rs:23`, `destroy.rs:27`, `check.rs:29`, `encrypt.rs:33`, `decrypt.rs` (same field),
  `get.rs` `GetRequest.unique_identifier: Option<…>`, `export.rs:26-41` (wraps `GetRequest`), `get_usage_allocation.rs`
  `unique_identifier: Option<UniqueIdentifier>`, `add_attribute.rs:25`, `adjust_attribute.rs:61`, `delete_attribute.rs:26`,
  `get_attributes.rs:23`, `get_attribute_list.rs:26`; `lifecycle.rs:13` omits the field when `None`.
  `ValidateKmipRequest` has no version input and these ops' validators are no-ops (`validation/typed_requests.rs:46-84`);
  no `V3_0`-conditional requiredness exists anywhere in the crate (only `query.rs:439`). Client gating
  (`kmipkit-client/src/execute.rs:8362-8394`) does not add it either.
* Explanation: Under 3.0 these requests can be encoded and sent without the now-mandatory UID (the 2.x "omit = ID
  Placeholder" idiom), producing non-conformant 3.0 messages instead of a local error or automatic substitution of
  `Enumeration(ID Placeholder)`.

### A-02 — `UniqueIdentifier` cannot represent the 3.0 Reference / Name Reference encodings; Text String used by default
* Severity: **High** — Versions: 3.0
* Spec: 3.0 §4.68 Table 233 (UID encodings: Identifier, Enumeration, Integer, Reference, Name Reference — no Text String;
  "When a Unique Identifier is used to refer to a managed object … the encoding should be specified as Reference");
  §9 Item Types 0x0C/0x0D/0x0E.
* Evidence: `create.rs:73-84` (variants TextString/Enumeration/Integer/Identifier only), `create.rs:92-102`
  (`From<String>/From<&str>` → TextString); `kem.rs:40-47`, `kmip30_operations.rs:38-45`, `cryptographic_operation.rs:216-223`
  (no Reference/NameReference arms). The TTLV crate does support them (`kmipkit-ttlv/src/value.rs:93-94, 280`), and only
  `link_normalizer.rs:281-282` uses them.
* Explanation: 3.0 requests (including the 3.0-only Deactivate/Encapsulate/Decapsulate models whose UID is `impl Into<UniqueIdentifier>`)
  are emitted with Text-String UIDs, which 3.0 no longer lists as a UID encoding; responses carrying Reference/Name Reference
  UIDs fail every parser (all match arms end in `_ => None`). Needs confirmation of how strictly 3.0 servers reject Text String,
  but the model cannot express the recommended encoding at all.

### A-03 — Five models hard-code a Text-String UID (`Option<String>`), in requests and responses
* Severity: **High** (3.0) / Low (2.x) — Versions: 2.0, 2.1, 3.0
* Spec: 2.x §4.58 / 3.0 §4.68 (UID may be Enumeration "ID Placeholder" or Integer relative index); 3.0 requiredness (A-01).
* Evidence: request fields `add_attribute.rs:25,64`, `adjust_attribute.rs:61,129`, `delete_attribute.rs:26`, `get_attributes.rs:23,50`,
  `get_attribute_list.rs:26`; response parsers accept only Text String: `add_attribute.rs:206`, `adjust_attribute.rs:280`,
  `delete_attribute.rs:226`, `get_attributes.rs:272`, `get_attribute_list.rs:261` (`attribute.rs:141-146` `copy_text_string`).
* Explanation: These ops cannot send `Enumeration(ID Placeholder)` or Integer relative references; in 3.0, where UID is
  mandatory, batch chaining (e.g. Create → Add Attribute → Get Attributes) is impossible, and any 3.0 response with an
  Identifier/Reference UID is rejected as malformed. Inconsistent with the other models that use `UniqueIdentifier`.

### A-04 — Inconsistent UID type support: `Identifier` accepted by the model but rejected by encoders/parsers
* Severity: **High** — Versions: 3.0 (latent in all)
* Spec: 3.0 §4.68 Table 233/234.
* Evidence: Encrypt/Decrypt request validators allow only Text/Enum/Integer for UID (`encrypt.rs:520-523`, `decrypt.rs:510-513`)
  although `unique_identifier_value` emits `Value::identifier` for `UniqueIdentifier::Identifier`, so
  `EncryptRequest::to_ttlv_payload`/`DecryptRequest::to_ttlv_payload` fail for that variant. Response parsers without the
  `Identifier` arm: `encrypt.rs:473`, `decrypt.rs:466`, `get.rs:465`, `export.rs:391`, `import.rs:402`, `derive_key.rs:556`,
  `create_split_key.rs:466`, shared `cryptographic_operation.rs:363` (`parse_identifier`). Parsers that do accept it:
  `lifecycle.rs:41-49`, `create.rs:383-391`, `create_key_pair.rs:534-542`, `kem.rs:422-433`, `kmip30_operations.rs`.
* Explanation: A 3.0 Encrypt/Decrypt using the Identifier encoding cannot be built, and Get/Export/Import/Derive Key/
  Create Split Key/Encrypt/Decrypt responses with Identifier-typed UIDs are rejected, while Create/Activate accept them.

### A-05 — Attribute type catalogue is 2.1-only and rejects 3.0-conformant attribute encodings
* Severity: **High** — Versions: 3.0
* Spec: 3.0 §4.68 Table 234 (UID attribute: Enumeration, Integer or **Identifier**); 3.0 Link attributes (§4.x, e.g.
  3.0.txt:23662 "Reference or Name Reference or Unique Identifier Enumeration or Integer").
* Evidence: `attribute_types_generated.rs:39-44` (0x420094 = TextString/Enumeration/Integer) and `:79-…` (0x420190.. Link
  attributes = TextString/Enumeration/Integer); enforced on every `AttributeSet::try_push` (`attribute.rs:398-399, 597-605`).
  `get_attributes.rs:301` builds an `AttributeSet` from the response, and `get_attributes.rs:309-333` `clone_value` returns
  `MalformedSuccessPayload` for Identifier/Reference/NameReference values.
* Explanation: 3.0 Create/Create Group/Create User/Import/Add Attribute cannot carry Reference-typed links, and a 3.0
  Get Attributes response containing the Identifier-typed UID attribute or Reference links fails to parse entirely.

### A-06 — Certify rejects the spec-defined ID-Placeholder form
* Severity: **Medium** — Versions: 2.0, 2.1, 3.0
* Spec: 2.1 §6.1.6 Table 179 (and 2.0/3.0 equivalents): "Unique Identifier — No — … If omitted and Certificate Request is
  not present, then the ID Placeholder value is used by the server".
* Evidence: `certify.rs:148-160` — if no Certificate Request Value and the UID is absent or `Enumeration(1)` (ID Placeholder),
  the request fails with `PAYLOAD-POLICY-P005`; `into_ttlv_payload` refuses to encode (`certify.rs` `if !self.validation_report().is_valid()`).
* Explanation: The canonical batch "Create Key Pair → Certify (no UID)" is blocked locally although explicitly allowed by the spec.

### A-07 — Create Key Pair forbids distinct Cryptographic Length for PQC key pairs (3.0)
* Severity: **Medium** — Versions: 3.0
* Spec: 3.0 §6.1.11 text and Table 285 ("Cryptographic Length — Yes (except for algorithms where the values are distinct
  including ML-KEM, ML-DSA, and SLH-DSA)"; "public and private keys … MAY have different values for Cryptographic Length").
* Evidence: `create_key_pair.rs:30-35` (TABLE_191 includes Cryptographic Length), `create_key_pair.rs:428-445` (requires equal
  effective values), applied in `into_ttlv_payload` and `validation_report`.
* Explanation: A 3.0-conformant ML-KEM/ML-DSA/SLH-DSA request with per-key lengths is rejected locally.

### A-08 — Create Split Key treats Operation Pending / Operation Undone as success
* Severity: **Medium** — Versions: 2.0, 2.1, 3.0
* Spec: Result Status enumeration (Success 0, Operation Failed 1, Operation Pending 2, Operation Undone 3); §6.1 response
  payload "Unique Identifier — Yes, MAY be repeated" applies to Success only.
* Evidence: `create_split_key.rs:350-363` — only `FAILURE` short-circuits; any other status (Pending/Undone) requires a payload with ≥1
  UID (`create_split_key.rs:448-464`), else `MissingSuccessPayload`/`MalformedSuccessPayload`.
* Explanation: An asynchronous (Pending) or undone Create Split Key response is reported as malformed instead of
  being surfaced with its result; every other model in scope gates on `status == SUCCESS`.

### A-09 — Discover Versions cannot send the empty request and validates against a fixed offer
* Severity: **Medium** — Versions: 2.0, 2.1, 3.0
* Spec: §6.1 Discover Versions request "Protocol Version — No, MAY be Repeated" (empty list ⇒ server returns all supported
  versions); response "No, MAY be repeated".
* Evidence: `discover_versions.rs:24` `DEFAULT_OFFER = [2.1]`; `new()` (`:39`) always serialises 2.1; `with_versions` rejects an
  empty list and any non-catalogued version (e.g. 1.x) (`:51-58`); `try_from_response_item` checks against `DEFAULT_OFFER`
  regardless of what was sent (`:127`, `:263`).
* Explanation: Clients cannot discover all server versions, cannot offer 3.0 unless built explicitly, and the default
  response parser rejects legitimate replies to a non-default offer (e.g. a 3.0 reply to a [3.0, 2.1] offer).

### A-10 — Key Wrapping Specification nested model is 2.x-only (Get / Export)
* Severity: **Medium** — Versions: 3.0
* Spec: 3.0 §3.3 Table 36 (Encryption/MAC-Signature Key Information UID: "Reference or Name Reference or Unique Identifier
  Enumeration or Integer"); 3.0 §7.19 Key Wrapping Specification lists **Attribute Reference** (MAY be repeated) where
  2.x §7.18 Table 370 lists Attribute Name.
* Evidence: `validation/nested.rs:332-340` (Key Information UID `TYPE_TEXT_STRING` only), `validation/nested.rs:312-318`
  (KWS "Attribute Name" 0x42000A); used by `GetRequest`/`ExportRequest` validation (`validation/typed_requests.rs:420-433`).
* Explanation: 3.0-conformant KWS (Reference-typed key UIDs) are flagged invalid, and 2.x-style Text-String UIDs pass.
  The Attribute Name→Attribute Reference rename is "Needs confirmation" (3.0 text still says "Text String").

### A-11 — Cryptographic Parameters nested structure does not match 3.0 Table 93
* Severity: **Medium** — Versions: 3.0
* Spec: 3.0 §4.18 Table 93 adds KEM Algorithm, Deterministic, Context String, Input Key Material, **Internal, External Mu,
  Random**; it does not contain Seed.
* Evidence: `cryptographic_parameters.rs:27-31` and `:739-859` (ordered validator knows KEM Algorithm … Input Key Material and a
  non-standard `SEED` member at index 21; Internal 0x4201C8, External Mu 0x4201C9, Random 0x4201CA are not members — they
  pass as unknown, unvalidated, unordered); builder `with_seed` (`cryptographic_parameters.rs:429`).
* Explanation: Encrypt/Decrypt/Hash/Encapsulate/Decapsulate/Derive Key callers can place Seed inside Cryptographic
  Parameters (not defined there) but have no typed/validated way to send Internal/External Mu/Random.

### A-12 — Strict response parsers reject extension/unknown fields
* Severity: **Low** — Versions: all
* Spec: §6.1 response tables (fields listed; vendor extensions permitted by §11 Tag extension range); crate doc promises
  unknown tags remain available (`lib.rs:6-7`).
* Evidence: exactly one field required: `add_attribute.rs:196`, `adjust_attribute.rs:270`, `delete_attribute.rs:216`;
  exactly three children in fixed order: `get.rs:439`; 1–2 children in fixed order: `get_attributes.rs:267`; any other tag
  rejected: `get_attribute_list.rs:271`; non-empty payload rejected: `interop.rs:155`.
* Explanation: A server adding an extension field makes these successful responses fail, unlike the tolerant parsers of
  Create, Check, Export, Import, lifecycle ops.

### A-13 — Derive Key output-attribute rule uses an object-type range and forbids algorithm on Secret Data
* Severity: **Low** — Versions: all
* Spec: 2.1 §6.1.14 / 3.0 §6.1.18: Cryptographic Length SHALL always be specified; length and algorithm SHALL be specified
  when a key is created. No prohibition of Cryptographic Algorithm for Secret Data.
* Evidence: `derive_key.rs:565-588` — `matches!(object_type.raw(), 1..=3) == (algorithm_count == 1)` (1=Certificate,
  2=Symmetric Key, 3=Public Key).
* Explanation: Secret Data derivations that include Cryptographic Algorithm are rejected; the rule relies on an object-type
  range rather than "Symmetric Key".

### A-14 — Derive Key ID-Placeholder prohibition applied to 3.0 (Needs confirmation)
* Severity: **Low** — Versions: 3.0
* Spec: 2.x §6.1.14 says "the current value of the ID Placeholder SHALL NOT be used"; the 3.0 Derive Key table drops this
  sentence (3.0.txt ~48265).
* Evidence: `derive_key.rs:290-301`, `derive_key.rs:591-593`.
* Explanation: The 2.x restriction is enforced unconditionally; whether 3.0 intentionally relaxed it needs confirmation.

### A-15 — Create Key Pair Table 191 check also rejects one-sided attributes (Needs confirmation)
* Severity: **Low** — Versions: all
* Spec: 2.1 Table 191 / 3.0 Table 285 ("SHALL contain the same value for both Private and Public Key").
* Evidence: `create_key_pair.rs:436-441` — `(Some, None)`/`(None, Some)` after Common fallback → error.
* Explanation: E.g. Cryptographic Parameters given only in Private Key Attributes is rejected locally; the table constrains
  the resulting objects, not necessarily request symmetry.

### A-16 — Get Attributes request rejects duplicate Attribute References; response accepts missing Attributes
* Severity: **Low** — Versions: all
* Evidence: `get_attributes.rs` `try_new` (`DuplicateAttributeReference`); `get_attributes.rs:267-275` returns success with
  `attributes = None` although the response table marks Attributes "Yes".
* Explanation: Duplicates are not prohibited by the spec; the response leniency is acceptable tolerance but undocumented.

### A-17 — Delete Attribute accepts neither Current Attribute nor Attribute Reference
* Severity: **Low** — Versions: all
* Spec: 2.1 §6.1.13 prose (an attribute to delete must be identified by Current Attribute or Attribute Reference).
* Evidence: `delete_attribute.rs:34-45, 70-99`; validator `validation/typed_requests.rs:106-142` checks only present members.
* Explanation: An empty-selector request is encoded and sent; the server will necessarily fail it.

### A-18 — 3.0 system-object models: weak cross-field checks / API inconsistency
* Severity: **Low** — Versions: 3.0
* Evidence: `kmip30_operations.rs:288-299` `with_credential_type` lets Credential Type disagree with the object alternative;
  `kem.rs:112, 152-165` Deactivation Reason is an unvalidated raw Structure (3.0 requires Deactivation Reason Code);
  3.0 models return `Result<Structure, String>` (`kmip30_operations.rs:305, 352`; `kem.rs`) instead of `ProtocolError`;
  no `ValidateKmipRequest`/`RequestPayloadSchema` exists for any 3.0 op (`validation/schemas_generated.rs` has no variants).
* Explanation: Malformed 3.0 requests are not caught locally and error handling differs from the rest of the crate.

### A-19 — Version gating of fields exists only in the client; protocol models emit 3.0-only tags for any version
* Severity: **Info** — Versions: 2.0, 2.1
* Evidence: `create_key_pair.rs:115-118, 200-204` (`with_seed` → 0x4201C6), `kem.rs` (0x4201B8), `cryptographic_parameters.rs`
  KEM fields; gate is `VersionGate::validate_tag` (`version_gate.rs:171-211`, tag list `:262-323`) applied by the client
  (`kmipkit-client/src/execute.rs:8570-8582`). `CREATEKEYPAIR_FIELDS` has no Seed (`validation/schemas_generated.rs:524-531`).
* Explanation: Correct when used through the client; direct users of the protocol crate get no version check.

### A-20 — Generic schema descriptors type Attribute Reference as Enumeration only
* Severity: **Medium** — Versions: all
* Spec: 2.1 §5.5 / 3.0 §5.5 Table 249 — Attribute Reference is a Structure {Vendor Identification, Attribute Name} OR an Enumeration (Tag).
* Evidence: `validation/schemas_generated.rs:493` (Adjust Attribute R005), `:567` (Delete Attribute R051), `:616` (Get Attributes R078)
  all `0x010`; type check at `validation/schema.rs:316`; public entry `validate_structure` (`validation/schema.rs:143-170`), exposed via FFI
  (`kmipkit-ffi/src/extension_registry/request_validation.rs:181`). UID descriptors are `0x052` (Text/Enum/Int) everywhere, i.e. 2.1-only.
* Explanation: Valid name-form Attribute References are reported as errors by the public generic validator (typed models
  are unaffected because they use `attribute_reference.rs`).

### A-21 — OperationCode enum (confirmation of known issue)
* Severity: **Info** — Versions: 2.0, 2.1, 3.0
* Evidence: `enums.rs:589-596` (`KemEncrypt = 0x3C`, `KemDecrypt = 0x3D`), no `Pkcs11` (0x33), no 0x3E–0x40; `from_u32` `:610-674`.
* Explanation: None of the in-scope models use `OperationCode`; each uses a correct literal constant (verified for all 32 ops),
  and the client uses correct 0x3C–0x42 (`kmipkit-client/src/execute.rs:245-251`). The enum remains misleading for API users.

### A-22 — Protection Storage Masks accepted as unvalidated raw Structures
* Severity: **Info** — Versions: all
* Spec: §7.x Protection Storage Masks = Structure of Protection Storage Mask (Integer), MAY be repeated.
* Evidence: `create.rs:115,131`, `certify.rs` `with_protection_storage_masks`, `create_key_pair.rs:94-112`, `create_split_key.rs` `with_protection_storage_masks`;
  schemas use `none` nested schema (`validation/schemas_generated.rs:509, 521, 525-530, 535`).
* Explanation: Arbitrary contents are encoded; no local check of the member tag/type.

## 4. Positive verifications (no finding)
* Operation codes, tags and field order for all in-scope request payloads (2.0/2.1/3.0); tag values cross-checked against the
  §11 Tag tables of each spec.
* Requiredness correctly enforced by construction for: Create (Object Type, Attributes), Create Split Key (Parts, Threshold,
  Method, Attributes; Prime Field Size when method = Polynomial Prime Field), Derive Key (≥1 UID, Derivation Parameters,
  PBKDF2 Salt+Iteration, HASH Hashing Algorithm), Get Usage Allocation (Usage Limits Count), Hash (CP with Hashing Algorithm),
  Import (UID, Object Type, Attributes, Object; Key Wrap Type iff wrapped), Interop, Delegated Login (Rights), Cancel (ACV),
  Encrypt/Decrypt multipart Data rules, 3.0 Create Credential/Group/User/Deactivate/Encapsulate/Decapsulate.
* Repetition: Derive Key UID (MAY repeat), Derivation Data (MAY repeat), Get Attributes Attribute Reference (MAY repeat),
  Get Attribute List / Create Split Key response UIDs (MAY repeat), Discover Versions Protocol Version (MAY repeat).
* Version gating of operations: Get Constraints blocked in 2.0; Create Group/User/Credential, Deactivate, Encapsulate,
  Decapsulate blocked in 2.0/2.1 (`version_gate.rs:103-150` + generated v2_1/v3_0 tables).
* 3.0 system credential objects (Password/Device/OTP/Hashed Password) match 3.0 §2.1.3 Tables 5/7/9/11.
* Encapsulate response requires UID + Data; Decapsulate response rejects Data (3.0 Tables 297/318).
