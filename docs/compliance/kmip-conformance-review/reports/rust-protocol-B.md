# KMIPKit Rust protocol conformance review — Part B

Scope: payload models plus encode/decode/validation in `crates/kmipkit-protocol/src` for C2S Join Split Key, Locate, Log, Login,
Logout, MAC, MAC Verify, Modify Attribute, Obliterate, Obtain Lease, Ping, PKCS#11, Poll, Process, Query, Query Asynchronous
Requests, Recover, Register, Revoke, Re-certify, Re-key, Re-key Key Pair, Re-Provision, RNG Retrieve, RNG Seed, Set Attribute,
Set Constraints, Set Defaults, Set Endpoint Role and Sign, Signature Verify, Validate. It also covers all S2C operations (§6.2 Discover Versions, Notify, Put,
Query, Set Endpoint Role) in `crates/kmipkit-protocol/src/server_to_client/` and `crates/kmipkit-client/src/server_to_client.rs`.
Repository: `kmipkit` @ f19bdd6 (read-only). Baselines: `baseline/payloads.json`, `versiondiff.txt`, spec text 2.0/2.1/3.0, plus
the OASIS XML test cases shipped in `verification/interop/shared/catalog/oasis/kmip-{2.0,2.1,3.0}`.

All paths below are relative to the repository root. `P/` = `crates/kmipkit-protocol/src/`, `C/` = `crates/kmipkit-client/src/`.

## 1. Verified as conformant (no finding)

- Wire operation codes for all in-scope ops match §11.36/§11.37: raw constants in `C/execute.rs:192-251` (PKCS#11 `0x33` at
  `C/execute.rs:232`, Set Endpoint Role `0x32` at `C/execute.rs:244`, Obliterate `0x3D` at `C/execute.rs:246`) and per-file
  `OPERATION` constants (for example `P/pkcs11.rs:9`, `P/set_endpoint_role.rs:15`, `P/ping.rs:11`, `P/process.rs:13`).
  **Set Endpoint Role (C2S) and PKCS#11 are supported** as `ClientRequest::SetEndpointRole`/`ClientRequest::Pkcs11`
  (`C/execute.rs:380,418,499,535,856,875`) with the right codes. The `OperationCode` enum gap does not reach the wire (see B-09).
- Version gating of operations works. `VersionGate::operation_span` (`P/version_gate.rs:103-118`) uses the per-version
  operation tables in `P/named_values_generated.rs:3987-4048`. Ping, Process, Set Defaults, Set Constraints and Query Asynchronous
  Requests are rejected for 2.0, and Obliterate is rejected for 2.0/2.1. The gate runs for batches (`C/execute.rs:8326-8355`) and for the async path
  (`C/execute.rs:8084`).
- Tag gating catches Locate *Object Group Member* (0x4200AC) in 3.0 and *Object Class Mask* (0x42019F) in 2.x
  (`P/version_gate.rs:176-208`, applied recursively to every request payload in `C/execute.rs:8536-8562`). It also catches Query
  *Object Groups* (0x420166) in 2.0 (`P/version_gate.rs:158`). Query Function *Credential Information* is rejected below 3.0
  (`C/execute.rs:8372-8379`).
- TTLV tags and types checked against the §11 tag tables: Locate (`P/locate.rs:13-21`; Object Class Mask = Integer bitmask, 3.0
  Table "Locate Request Payload"), PKCS#11 tags 0x420159–0x42015D (`P/pkcs11.rs:10-15`), Log Message, Ticket (Ticket Type
  Enum + Ticket Value ByteString, `P/ticket.rs:14-15`), Lease Time (Interval/DateTime), Usage Limits (`P/validation/nested.rs:467-496`
  matches 2.1 §7.40), Obtain Lease response (Interval + DateTime), Re-key Key Pair tags 0x420066/6F/126/127/128/163/164/165,
  Re-certify tags, Revoke (Revocation Reason structure with Code/Message), RNG Retrieve/Seed, Set Constraints (0x420168),
  Set Defaults (0x420152), Asynchronous Correlation Values (0x420176) and Operations (0x42014F) structures, Discover Versions S2C,
  Validate. Field order in every encoder matches the spec tables.
- The S2C response header builder drops Batch Count for 3.0 (`P/server_to_client/response_builder.rs:183-187`).

## 2. Findings

| ID | Sev | Versions | Title |
|---|---|---|---|
| B-01 | High | 3.0 (S2C Notify all with Identifier) | Response parsers reject the 3.0 *Identifier* (0x0C) Unique Identifier encoding |
| B-02 | High | 3.0 (Medium in 2.x) | Modify/Set Attribute can only send the Unique Identifier as a Text String |
| B-03 | Medium | 3.0 | No 3.0 UID encoding rules on requests (Text String allowed; no Reference/Name Reference) |
| B-04 | Medium | 3.0 | 3.0 "Unique Identifier REQUIRED" not enforced for 11 in-scope ops |
| B-05 | High | 3.0 | Re-key Key Pair sends 2.x *Private Key Unique Identifier* instead of 3.0 *Unique Identifier* |
| B-06 | High | 2.0, 2.1 | Query response rejected when Protection Storage Masks is absent (fails the OASIS QS-M-1 vectors) |
| B-07 | High | 2.1, 3.0 | Query Asynchronous Requests: Submission Date parsed as Date-Time instead of Date Time Extended |
| B-08 | High | 2.0, 2.1, 3.0 | PKCS#11 payload members wrapped in Structures; OASIS PKCS11-M-1 vectors use flat values |
| B-09 | Medium | all (3.0 for 0x3C/0x3D) | `OperationCode` enum lacks 0x33/0x3E–0x40 and mislabels 0x3C/0x3D |
| B-10 | Medium | all | Set Endpoint Role (C2S and S2C) adds a non-standard Vendor Identification field |
| B-11 | Medium | all | S2C Query: Vendor Identification placed inside Server Information, not top level |
| B-12 | Medium | all | S2C Notify drops Enumeration-form Attribute References; UID must be Text String |
| B-13 | Low | all | S2C Put: missing Put Function defaults to New; any unrecognized item is taken as the object |
| B-14 | Low | all | S2C request parse error aborts the whole batch instead of failing the item |
| B-15 | Medium | 3.0 | Query request Object Groups (2.1-only) is not rejected in 3.0 |
| B-16 | Low | 3.0 | Query response: no Credential Information model; 3.0 item types inside the payload make parsing fail |
| B-17 | Low | 3.0 | Revoke: Revocation Reason cannot be omitted; 2.x Compromise Occurrence Date rule applied in 3.0 |
| B-18 | Low | all | MAC Verify/Signature Verify reject a Validity Indicator in non-final multi-part responses |
| B-19 | Info | 2.1, 3.0 (Poll all) | Poll vs Process treat a pending Response Payload differently (Needs confirmation) |
| B-20 | Low | all | Re-certify local rule rejects ID Placeholder/Certificate Request UID-only requests (Needs confirmation) |
| B-21 | Low | all | Join Split Key needs an out-of-band Split Key Threshold for every reference |
| B-22 | Info | all | Inconsistent response tolerance: some parsers reject any extra/vendor member |
| B-23 | Info | all | Fluent `RequestBuilder` has no Set Endpoint Role (C2S) or PKCS#11 entry points |
| B-24 | Low | all | S2C Query request with zero Query Functions is accepted |
| B-25 | Low | 2.1, 3.0 | QAR entries: duplicate members ignored silently; a missing payload yields an empty list |
| B-26 | Info | 2.1, 3.0 | Set Defaults: the Object Defaults "Object Type \| Object Types" one-of is not enforced |
| B-27 | Info | 2.0, 3.0 | Request schema descriptors exist for 2.1 only |

### B-01 — 3.0 *Identifier*-typed Unique Identifiers are rejected by response parsers (High)
- Versions: 3.0 (S2C Notify: any version where Identifier is used).
- Spec: KMIP 3.0 §4 "Unique Identifier", Tables 233/234 ("Item Encoding: Enumeration, Integer or Identifier"; "in the context of
  the attributes … the encoding should be … Identifier", references "should be … Reference"). The OASIS 3.0 test cases use
  `type="Identifier"` for 1012 UIDs (e.g. Locate response, `verification/interop/shared/catalog/oasis/kmip-3.0/mandatory/BL-M-4-30.xml:112`).
- Code: these parsers accept only TextString/Enumeration/Integer:
  - Locate `P/locate.rs:440-447`
  - MAC/MAC Verify/Sign/Signature Verify use `P/cryptographic_operation.rs:363-370`
  - Join Split Key `P/join_split_key.rs:399-406`
  - Modify/Set Attribute (Text String only) `P/modify_attribute.rs:219-232`, `P/set_attribute.rs:195-208`, `P/attribute.rs:141-146`
  - S2C Notify `P/server_to_client/notify.rs:77-83`
  
  By contrast `P/lifecycle.rs:41-49`, used by Recover/Revoke/Register/Re-key/Re-certify/Re-key Key Pair/Re-Provision/Obtain Lease,
  does accept Identifier. No parser anywhere accepts Reference (0x0D) or Name Reference (0x0E).
- Effect: a successful 3.0 Locate/MAC/Sign/… response from a conformant server produces `MalformedSuccessPayload`/`MalformedPayload`.

### B-02 — Modify Attribute / Set Attribute UID modelled as `String` only (High in 3.0, Medium in 2.x)
- Spec: 2.0 §4.51 Table 130 and 3.0 Tables 233/234 (UID may be Enumeration or Integer for ID Placeholder/relative references). 3.0
  allows no Text String at all. 3.0 vector `kmip-3.0/mandatory/BL-M-10-30.xml:124` sends `UniqueIdentifier type="Identifier"`.
- Code: `P/modify_attribute.rs:27,74-80` and `P/set_attribute.rs:26,61-67` always emit `Value::text_string`. The responses parse Text
  String only (`P/attribute.rs:141-146`).
- Effect: a 3.0-conformant Modify/Set Attribute request cannot be built. In 2.x, explicit Enumeration "ID Placeholder" or Integer
  relative references cannot be expressed; only omission works.

### B-03 — No 3.0 UID encoding rules on requests (Medium)
- Spec: as B-01.
- Code: `UniqueIdentifier` (`P/create.rs:75-84`) has TextString/Enumeration/Integer/Identifier and no Reference/NameReference.
  Encoders pass the variant through unchanged (`P/cryptographic_operation.rs:216-223`, `P/lifecycle.rs:14-19`,
  `P/kmip30_operations.rs:38-45`). No version-aware conversion or rejection of Text String exists in `C/execute.rs` or
  `C/wire_encoder.rs`.
- Effect: 3.0 requests built with the common `TextString` variant are non-conformant. Callers must know to pick `Identifier`, and
  the recommended `Reference` encoding cannot be sent.

### B-04 — 3.0 "Unique Identifier: Yes" not enforced (Medium)
- Spec: baseline payloads.json and versiondiff.txt for 3.0. UID becomes REQUIRED in MAC, MAC Verify, Modify Attribute, Obtain
  Lease, Recover, Revoke, Re-certify, Re-key, Set Attribute, Sign and Signature Verify (and Re-key Key Pair, see B-05).
- Code: the fields are `Option<…>` and are omitted when `None`. Examples: `P/mac.rs:19,132-148`, `P/obtain_lease.rs:28,59-68`,
  `P/recover.rs:23`, `P/revoke.rs:66,142-148`, `P/rekey.rs:31,96-102`, `P/recertify.rs:32,132-138`. The request schemas are 2.1-only
  (`P/validation/schemas_generated.rs:47`, for example `MAC_FIELDS` min 0 at `:675`). The only 3.0-specific batch check is Query
  Credential Information (`C/execute.rs:8371-8392`).
- Effect: under 3.0 the client sends requests that omit a required field and relies on server rejection.

### B-05 — Re-key Key Pair 3.0 request uses the wrong field (High)
- Spec: 3.0 Re-key Key Pair request, first field "Unique Identifier" (0x420094), REQUIRED. 2.x uses "Private Key Unique
  Identifier" (0x420066), optional.
- Code: `P/rekey_key_pair.rs:17,37,138-143` always encodes 0x420066 as optional. `VersionGate::validate_tag` does not reserve 0x420066
  in 3.0 (`P/version_gate.rs:176-198`), and the client has no 3.0 remapping.
- Effect: every 3.0 Re-key Key Pair request lacks the required UID and carries a field the 3.0 table does not define.

### B-06 — Query response requires Protection Storage Masks in 2.x (High)
- Spec: 2.0 Table 260 / 2.1 Table 283 list "Protection Storage Masks — Yes". 3.0 changes this to "Yes, if Protection Storage Mask is
  contained in the Query Function". The OASIS mandatory test cases for 2.0/2.1 return successful Query responses without it:
  `kmip-2.1/mandatory/QS-M-1-21.xml:42-64` and QS-M-1-20, MSGENC-{XML,JSON,HTTPS}-M-1-2x, SASED-M-1-2x, TL-M-1-2x (12 vectors).
- Code: `P/query.rs:437-441` sets `legacy_masks_required` for every non-3.0 response. `P/query.rs:672-674` then returns
  `QueryError::MissingProtectionStorageMasks` for any non-empty payload without tag 0x42015F.
- Effect: `QueryResponse::try_from_response_item` fails against the official 2.x responses and typical servers. The literal 2.x table
  supports the code, but it contradicts the OASIS test cases and the 3.0 clarification.

### B-07 — QAR Asynchronous Request Submission Date has the wrong type (High)
- Spec: 2.1 §7.2 Table 353 and 3.0 §7.2 Table 462: "Submission Date — Date Time Extended — Yes".
- Code: `P/query_async_requests.rs:233-239` accepts only `ValueView::DateTime`. Any other type sets `malformed`, and a missing value
  fails at `:290-291`.
- Effect: every conformant Asynchronous Request entry makes `asynchronous_requests()` return `MalformedResponsePayload`.

### B-08 — PKCS#11 members are Structure-wrapped (High; spec text ambiguous)
- Spec: 2.1 §6.1.37 Tables 273/274 describe *PKCS#11 Function* as "An Enumeration for PKCS#11 defined functions or an Integer for vendor
  defined functions". The §7.26–7.30 tables show an outer "Structure" row with a same-tag child, which is ambiguous. The OASIS test
  cases use flat values: `kmip-2.1/mandatory/PKCS11-M-1-21.xml:25-26,44-46` and `kmip-3.0/mandatory/PKCS11-M-1-30.xml:14-15,32-34`
  have `PKCS_11Function type="Enumeration"`, `PKCS_11InputParameters type="ByteString"`, `PKCS_11ReturnCode type="Enumeration"` and
  `PKCS_11OutputParameters type="ByteString"`.
- Code: `Pkcs11Request::new(function: Structure)` encodes Function, Interface and Input as `Value::structure` (`P/pkcs11.rs:40,107-125`).
  The response validator requires Structures for every member (`P/pkcs11.rs:269-276`), as do the accessors (`P/pkcs11.rs:185-236`).
  The project marks the fixture "unavailable" (`P/profiles_generated.rs:710`), but it is present in the catalog.
- Effect: requests do not match the OASIS PKCS#11 test-case encoding, and the official responses are rejected as `MalformedPayload`.
  The op code 0x33 is correct.

### B-09 — `OperationCode` enum incomplete and mislabelled (Medium)
- Spec: §11.36 (2.x) / §11.37 Table 584 (3.0): 0x33 PKCS#11, 0x3C Create Group, 0x3D Obliterate, 0x3E Create User, 0x3F Create Credential,
  0x40 Deactivate.
- Code: `P/enums.rs:572-596` skips 0x33 and 0x3E–0x40 and defines `KemEncrypt = 0x3C` / `KemDecrypt = 0x3D`. `from_u32` maps 0x3D to
  `KemDecrypt` (`P/enums.rs:669-673`). Wire paths use raw constants, so requests are unaffected. Only `QueryAsynchronousRequests`,
  `Notify` and `Query` are taken from the enum (`P/query_async_requests.rs:16`, `P/server_to_client/notify.rs:11`,
  `P/server_to_client/query.rs:16`).
- Effect: the public enum cannot name PKCS#11, and callers using `OperationCode::KemEncrypt/KemDecrypt` would send Create Group/Obliterate.

### B-10 — Set Endpoint Role adds a non-standard Vendor Identification field (Medium)
- Spec: 2.0 Table 299 / 2.1 Table 331 / 3.0 Set Endpoint Role request and response contain only "Endpoint Role (Yes)". The same applies
  to S2C §6.2.
- Code: `P/set_endpoint_role.rs:94-97,140-143,170-176` (request) and `:242-248` (response) emit Vendor Identification (0x42009D) when set.
  It is used for both C2S (`C/execute.rs:1160`) and S2C (`C/server_to_client.rs:271-280,526-532`).
- Effect: the optional API produces payloads outside the spec table. Strict peers may reject them.

### B-11 — S2C Query: Vendor Identification misplaced (Medium)
- Spec: S2C Query response (2.x/3.0 §6.2.4): "Vendor Identification — SHALL be returned if Query Server Information is requested"; it is a
  top-level field before Server Information.
- Code: `P/server_to_client/query.rs:170-180` puts Vendor Identification inside a synthesized Server Information structure. The response
  never emits a top-level 0x42009D (`:216-272`). Attestation Type, RNG Parameters, Profile/Validation/Capability Information and
  Client Registration Method are not modelled either (all optional).
- Effect: the client-side S2C Query response is non-conformant for Query Server Information.

### B-12 — S2C Notify message parsing loses data (Medium)
- Spec: §6.2.2 Notify message ("Attribute Reference — No, may be repeated"). §5.5 Table 146/161 defines Attribute Reference as
  *either* a Structure (Vendor Identification + Attribute Name) *or* an Enumeration (Tag). UID: see B-01.
- Code: `P/server_to_client/notify.rs:91-98` keeps only Structure-form references, so Enumeration references are silently dropped.
  `:77-83` accepts only a Text String UID, and anything else yields `MissingUniqueIdentifier`. Wrong-typed Attributes are silently
  ignored (`:85-90`).

### B-13 — S2C Put message is too lax (Low)
- Spec: §6.2.3 Put message: Put Function Yes; All Objects Yes; Replaced UID required when Put Function is Replace.
- Code: `P/server_to_client/put.rs:216` defaults a missing Put Function to New. `:202-209` treats the first unrecognized item,
  including extensions or wrongly typed known fields, as the managed object without checking it is an object tag. UID accepts only
  Text String or Identifier (`:176-195`).

### B-14 — S2C batch-level abort on item parse errors (Low)
- Spec: §8 response batch items carry per-item Result Status/Reason (e.g. Invalid Field / Missing Data).
- Code: `C/server_to_client.rs:228-291` returns `ClientError` for the whole incoming batch when any Discover Versions/Notify/Put/Query/Set
  Endpoint Role payload fails to parse, so no per-item failure response is built. Unknown ops are handled per item
  (`C/server_to_client.rs:547-556`, Operation Not Supported 0x05).

### B-15 — Query *Object Groups* not rejected in 3.0 (Medium)
- Spec: Query request "Object Groups" exists only in 2.1 (versiondiff.txt).
- Code: `P/query.rs:183-193` emits it whenever set. Tag 0x420166 remains valid in 3.0 (Constraint/Object Defaults), so
  `P/version_gate.rs:158-163` cannot catch it, and there is no Query-specific 3.0 check (`C/execute.rs:8371-8379` only checks
  Credential Information). 2.0 is correctly rejected via the tag span.

### B-16 — Query response 3.0 gaps (Low)
- Spec: 3.0 Query response adds "Credential Information (Yes, if requested)" (§7.9 structure of Credential Type enumerations) and makes
  Capability Information non-repeatable.
- Code: there is no Credential Information variant or accessor (`P/query.rs:230-261,827-845`); it falls into `QueryResponseField::Unknown`.
  `clone_value` (`P/query.rs:867-888`) has no arm for Identifier/Reference/NameReference, so any 3.0 item of those types anywhere in the
  payload makes the whole response `MalformedResponsePayload`. Credential Information presence is not checked when requested.

### B-17 — Revoke 3.0 semantics (Low)
- Spec: 3.0 Revoke request: Revocation Reason "No" (absent = Unspecified). Compromise Occurrence Date: "Specifies the date on which the
  compromise occurred if known", without the 2.x "SHALL NOT be specified for other reasons".
- Code: `P/revoke.rs:67,75,149-158` always encodes a Revocation Reason. `P/revoke.rs:169-187` rejects Compromise Occurrence Date
  unless the reason is Key/CA Compromise, in every version. Both encodings are still valid 3.0 wire forms (over-constraint only).

### B-18 — Multi-part verify over-strictness (Low)
- Spec: MAC Verify and Signature Verify responses: "Validity Indicator — Yes for single-part. No for multi-part." It is not prohibited.
- Code: `P/cryptographic_operation.rs:429-443` (`MultipartNonFinal => indicator.is_none()`), called from `P/mac_verify.rs:348` and
  `P/signature_verify.rs:454`, rejects a server that returns an indicator on an intermediate part.

### B-19 — Poll vs Process pending-payload handling differs (Info, Needs confirmation)
- Spec: §8 Response Batch Item: "Response Payload — Yes, if not a failure". Poll has no response table and returns the original
  operation's response.
- Code: `P/poll.rs:100-109` *forbids* a payload when the status is Pending. `P/process.rs:80-90` *requires* an (empty) payload
  for every non-failure status, Pending included. The two cannot both match one server convention.

### B-20 — Re-certify local precondition (Low, Needs confirmation)
- Spec: 2.x Table 300 / 3.0 Re-certify: all request fields except the 3.0 UID are optional. An omitted UID means ID Placeholder in 2.x.
- Code: `P/recertify.rs:187-202` reports PAYLOAD-POLICY-P005 unless a Certificate Request Value or a non-placeholder UID is present.
  So UID omitted, or `Enumeration(1)` with only a *Certificate Request Unique Identifier*, is rejected. `C/execute.rs:1021-1029`
  treats exactly those placeholder forms as valid placeholder consumers.

### B-21 — Join Split Key client-side threshold requirement (Low)
- Spec: 2.x/3.0 Join Split Key: "Unique Identifier — Yes, MAY be repeated". The threshold is a server-side Split Key attribute.
- Code: `P/join_split_key.rs:164-169,366-377` rejects any reference without a caller-supplied `split_key_threshold` and requires
  `count ≥ max(threshold)`. The wire format is unaffected, but valid requests cannot be sent without out-of-band attribute knowledge.

### B-22 — Inconsistent response-parsing tolerance (Info)
- These parsers reject any extra or vendor member: Locate (`P/locate.rs:433`); Modify/Set Attribute ("exactly one member",
  `P/modify_attribute.rs:219-229`, `P/set_attribute.rs:195-205`); and the empty-payload ops Log/Logout/Ping/Process/Obliterate
  (`P/log.rs:133`, `P/logout.rs:86`, `P/ping.rs:70`, `P/process.rs:88`, `P/kmip30_operations.rs:601-607`).
- Most other parsers ignore unknown members (e.g. `P/obtain_lease.rs:278`, `P/cryptographic_operation.rs:500`). Message Extension is
  separate, but in-payload vendor tags (0x54xxxx) are handled inconsistently.

### B-23 — Fluent builder coverage (Info)
- `C/fluent.rs` has no Set Endpoint Role or PKCS#11 methods (no matches for "endpoint"/"pkcs"). Both are reachable only via
  `ClientRequest::set_endpoint_role` / `ClientRequest::pkcs11` (`C/execute.rs:499,535`).

### B-24 — S2C Query request with no Query Function accepted (Low)
- Spec: §6.2.4 "Query Function — Yes, MAY be repeated".
- Code: `P/server_to_client/query.rs:103-127` accepts an empty list and silently skips non-Enumeration Query Function items. The C2S encoder
  enforces ≥1 (`P/query.rs:169-175`).

### B-25 — QAR response parsing laxity (Low)
- Code: in `P/query_async_requests.rs:217-280`, a second occurrence of a known member falls through to `_ => {}` and is silently
  ignored. A successful response with no payload returns `Ok(vec![])` (`:197-199`). `try_from_response_item` (`:143-151`) does not
  check that the payload is present on success.

### B-26 — Set Defaults nested validation gap (Info)
- Spec: 2.1 §7.22 Table 374: Object Defaults "Object Type | Object Types — Yes", Attributes Yes.
- Code: `P/validation/nested.rs:87-139` gives both Object Type and Object Types `min_count: 0`, so the one-of requirement is not enforced
  (Attributes min 1 is enforced).

### B-27 — Request schemas are 2.1-only (Info)
- Code: `RequestPayloadSchema` is documented as "supported KMIP v2.1 client Request Payload" (`P/validation/schemas_generated.rs:47`).
  The tables encode 2.1 cardinalities, e.g. Revoke Revocation Reason min 1 (`:770-774`), Re-key Key Pair 0x420066 (`:759-767`),
  Locate without Object Class Mask (`:656-661`) and Query with Object Groups (`:717-720`). There is no 2.0/3.0 descriptor set, which
  is the root cause of B-04/B-05/B-15/B-17.

## 3. Coverage matrix

Legend: **Y** = complete and conformant for that version; **P** = present with deviations; **N** = non-conformant or fails against
conformant peers; **—** = operation not defined in that version and correctly rejected by `VersionGate`. Cell = request / response / issue IDs.

### C2S (§6.1)

| Operation | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Join Split Key | Y / Y / B-21 | Y / Y / B-21 | P / N / B-01, B-03, B-21 |
| Locate | Y / Y / B-22 | Y / Y / B-22 | Y / N / B-01, B-22 |
| Log | Y / Y / B-22 | Y / Y / B-22 | Y / Y / B-22 |
| Login | Y / Y | Y / Y | Y / Y |
| Logout | Y / Y / B-22 | Y / Y / B-22 | Y / Y / B-22 |
| MAC | Y / Y | Y / Y | P / N / B-01, B-03, B-04 |
| MAC Verify | Y / P / B-18 | Y / P / B-18 | P / N / B-01, B-03, B-04, B-18 |
| Modify Attribute | P / Y / B-02, B-22 | P / Y / B-02, B-22 | N / N / B-01, B-02, B-04 |
| Obliterate | — | — | P / Y / B-03, B-22 |
| Obtain Lease | Y / Y | Y / Y | P / Y / B-03, B-04 |
| Ping | — | Y / Y / B-22 | Y / Y / B-22 |
| PKCS#11 (op 0x33) | N / N / B-08, B-09, B-23 | N / N / B-08, B-09, B-23 | N / N / B-08, B-09, B-23 |
| Poll (no response table) | Y / P / B-19 | Y / P / B-19 | Y / P / B-19 |
| Process | — | Y / P / B-19, B-22 | Y / P / B-19, B-22 |
| Query (C2S) | Y / N / B-06 | Y / N / B-06 | P / P / B-15, B-16 |
| Query Asynchronous Requests | — | Y / N / B-07, B-25 | Y / N / B-07, B-25 |
| Recover | Y / Y | Y / Y | P / Y / B-03, B-04 |
| Register | Y / Y | Y / Y | P / Y / B-03 (Attributes UID only) |
| Revoke | Y / Y | Y / Y | P / Y / B-03, B-04, B-17 |
| Re-certify | P / Y / B-20 | P / Y / B-20 | P / Y / B-03, B-04, B-20 |
| Re-key | Y / Y | Y / Y | P / Y / B-03, B-04 |
| Re-key Key Pair | Y / Y | Y / Y | N / Y / B-05, B-03 |
| Re-Provision | Y / Y | Y / Y | Y / Y |
| RNG Retrieve | Y / Y | Y / Y | Y / Y |
| RNG Seed | Y / Y | Y / Y | Y / Y |
| Set Attribute | P / Y / B-02, B-22 | P / Y / B-02, B-22 | N / N / B-01, B-02, B-04 |
| Set Constraints | — | Y / Y | Y / Y |
| Set Defaults | — | Y / Y / B-26 | Y / Y / B-26 |
| Set Endpoint Role (C2S, op 0x32) | P / Y / B-10, B-23 | P / Y / B-10, B-23 | P / Y / B-10, B-23 |
| Sign | Y / Y | Y / Y | P / N / B-01, B-03, B-04 |
| Signature Verify | Y / P / B-18 | Y / P / B-18 | P / N / B-01, B-03, B-04, B-18 |
| Validate | Y / Y | Y / Y | P / Y / B-03 |

Notes: "Y" for 2.x requests with optional UIDs assumes the caller uses the TextString/Enumeration/Integer variants. Register 3.0 response
parsing accepts Identifier (`P/register.rs:564` → `P/lifecycle.rs:41-49`). The Validate request requires at least one Certificate or UID
by documented project policy (`P/validate.rs:141-150`); the spec makes both optional (Info only).

### S2C (§6.2) — server → client message (client parses) / client response (client builds)

| Operation | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Discover Versions | Y / Y | Y / Y | Y / Y |
| Notify | P / Y / B-12, B-14 | P / Y / B-12, B-14 | N / Y / B-01, B-12, B-14 |
| Put | P / Y / B-13, B-14 | P / Y / B-13, B-14 | P / Y / B-13, B-14 |
| Query | P / P / B-11, B-14, B-24 | P / P / B-11, B-14, B-24 | P / P / B-11, B-14, B-24 |
| Set Endpoint Role | Y / P / B-10, B-14 | Y / P / B-10, B-14 | Y / P / B-10, B-14 |

S2C dispatch op codes (`C/server_to_client.rs:32-36`): 0x1E, 0x1B, 0x1C, 0x18, 0x32 are correct. Unknown ops return Operation Not
Supported (`:547-556`).
