# KMIPKit review — Rust message layer, client, S2C, JSON/XML, fluent API

Scope: `crates/kmipkit-protocol/src/{message/*,version_gate.rs,version_codec.rs,version_span.rs,server_to_client/*}`,
`crates/kmipkit-client/src/{execute.rs,fluent.rs,server_to_client.rs,json_encoding*,xml_codec*}`, `crates/kmipkit/src/lib.rs`.
Repository: `files/kmipkit` (branch release/1.0.0-review, f19bdd6). All paths below are relative to the repo root.
Baseline: `files/baseline/{msgdiff.txt,versiondiff.txt,payloads.json,2.0.txt,2.1.txt,3.0.txt}`; Profiles v2.1 §5.4.1/§5.5.1.

The review was read-only. I verified each finding by reading the code. Anything I could not verify is marked **Needs confirmation**.

---

## 1. Summary of findings

| ID | Sev | Versions | Title |
|----|-----|----------|-------|
| RC-01 | High | 3.0 | Re-key Key Pair always encodes `Private Key Unique Identifier` (0x420066), but 3.0 requires `Unique Identifier` (0x420094). |
| RC-02 | High | 3.0 | Nothing enforces the 3.0 requirement that Unique Identifier is present (~25 ops). When the identifier is omitted, the request goes out without it, and the omission is not translated to the ID Placeholder enumeration. |
| RC-03 | Medium | 2.x, 3.0 | Attribute operations type the Unique Identifier as `Option<String>`, so the ID Placeholder enumeration and the Integer forms cannot be expressed. |
| RC-04 | Medium | 2.x, 3.0 | Request Batch Item **Ephemeral** can never be emitted. |
| RC-05 | Low | all | Request Header **Maximum Response Size** cannot be set by the caller (it is only auto-set for Create Split Key). |
| RC-06 | Low | all | Attestation Capable Indicator is hard-coded `True` with no opt-out. The request header cannot set Attestation Type or Server Correlation Value. |
| RC-07 | Low | all | The dedicated async follow-up path (`execute_poll/cancel/process/query_async_requests`) builds a header with no Authentication and no Client Correlation Value. |
| RC-08 | Info | 3.0 | A Batch Order Option set under 3.0 gets no dedicated pre-validation error. It is rejected later as a malformed message. |
| RC-09 | Info | 2.x/3.0 | Callers must assign Unique Batch Item IDs by hand for 2.x multi-item batches, and the same batch is then rejected under 3.0, so batches are not portable across versions. |
| RC-10 | Low | 3.0 | Query `Object Groups` (2.1-only) is allowed under 3.0. Revoke forces a Revocation Reason even though it is optional in 3.0. |
| RC-11 | Low | all | Discover Versions cannot send an empty payload, and the default offer is `[2.1]` regardless of the configured version. |
| RC-12 | Info | all | There is no automatic version negotiation. The version is chosen statically and the operation/tag gating is correct. |
| RC-13 | Medium | all | The S2C dispatcher ignores Batch Error Continuation Option (default Stop) and executes every item. |
| RC-14 | Medium | all | The S2C Query response nests Vendor Identification inside Server Information and never returns it at the top level. Several response fields are unsupported. |
| RC-15 | Low | all | The S2C Notify parser silently drops Attribute References in the Enumeration (Tag) form. |
| RC-16 | Low | all | `ServerResponseBuilder::with_maximum_response_size` is never applied. The response header does not echo correlation values. |
| RC-17 | Medium | 2.x, 3.0 (XML/JSON) | The XML and JSON decoders reject tag-named Attribute Reference enumeration values, which is the form used by the OASIS test vectors. |
| RC-18 | Low | all (JSON) | The JSON DateTime decoder requires a time zone, but the Profiles grammar makes it optional. |
| RC-19 | Low | all (XML) | The XML DateTime decoder rejects non-zero fractional seconds. |
| RC-20 | Medium | all | 19 of the 64 3.0 C2S operations have no fluent builder. |
| RC-21 | Medium | all | Protection Storage Masks are raw `Structure` everywhere, and `CreateKeyPairBuilder` has no Protection Storage Mask setters at all. |
| RC-22 | Low | all | Fluent API is inconsistent: identifier types, attribute types, where required arguments go, and the return type of the 3.0 builders. |
| RC-23 | Low | all | The `kmipkit` facade does not re-export `FluentBuildError`, the builder types or `WireEncoding`. |
| RC-24 | Info | 3.0 | Sign/Signature Verify typed models carry fields that are not in the 3.0 payload tables (**Needs confirmation**). |

---

## 2. Message structure per version (task item 1)

### 2.1 What is correct (verified)

- **Validator schemas match msgdiff.txt.** `crates/kmipkit-protocol/src/message/validation.rs:198-282`:
  - 2.x Request Header: 12 fields in spec order, ending with Batch Count.
  - 3.0 Request Header (`REQUEST_HEADER_FIELDS_V3`, :213-224) drops Batch Order Option and Batch Count.
  - 3.0 Response Header (:235-243) drops Batch Count.
  - The 3.0 Request and Response Batch Items (:258-282) drop Unique Batch Item ID.
  - The validator enforces field order and duplicates (`validate_fields` :850-900). It explicitly rejects reserved fields under major 3 (:468-476, :552-560, :621-631, :683-693).
- **Ephemeral type per version is correct in the model.**
  - The spec types it as Boolean in 2.0/2.1 (2.0.txt:49028 "…Boolean") and as the Ephemeral Enumeration in 3.0 (3.0.txt:76407-76428, §11.21: Data=1, Empty=2, Unique Identifier=3).
  - The validator uses Boolean for 2.x (:246, :253) and Enumeration for 3.0 (:260).
  - The views expose both forms (`message/batch.rs:60-74`).
- **The client does not emit 3.0-reserved fields.**
  - `build_request_header` emits Batch Count only when `major() < 3` (`crates/kmipkit-client/src/execute.rs:8929-8938`).
  - The async header omits Batch Count for 3.0 (:9103-9105).
  - Supplying a Unique Batch Item ID under 3.0 fails before sending with `BatchItemIdReservedInV3` (:8382).
  - The S2C `ServerResponseBuilder` omits Batch Count for 3.0 (`server_to_client/response_builder.rs:183-187`).
  - 3.0 responses are associated with requests by position, and the operation is checked (`execute.rs:9272-9289`).
- **Result Status/Reason handling follows Table 399 (2.1 §8.6).**
  - Result Reason is required on Failure (`KmipOperationResult::new`, validation.rs:750-756).
  - Result Message is rejected on Success or Pending, matching "OPTIONAL if Result Status is not Pending or Success" (:770-776).
  - A Response Payload is required unless the item failed. There are exceptions for a Check denial and a pending Poll (:757-783).
  - Asynchronous Correlation Value is required on Pending (:780-786).
- **Operation Pending handling.** Pending is accepted only when the request Asynchronous Indicator is Mandatory or Optional, and the correlation value must be present (`execute.rs:9321-9338`). Poll's Pending result is surfaced as `ClientBatchOutcome::Pending` (:9531-9545).
- **Message Extensions.**
  - Vendor Identification, Criticality Indicator and Vendor Extension are validated (validation.rs:797-848).
  - Request extensions must belong to the configured registry (execute.rs:8433-8444).
  - An unknown critical response extension produces an `UnsupportedValue` error (:9340-9346).
- **Request header fields that are emitted, in spec order** (execute.rs:8867-8940): Protocol Version, Maximum Response Size, Client Correlation Value, Asynchronous Indicator, Attestation Capable Indicator, Authentication, Batch Error Continuation Option, Batch Order Option, Time Stamp, Batch Count.
- **Response Header views** cover Time Stamp, Nonce, Server Hashed Password, Attestation Type, and the Client/Server Correlation Values (`message/header.rs:168-286`).

### RC-04 — Ephemeral cannot be emitted (Medium; 2.0, 2.1, 3.0; §8.3 / 3.0 §8.1.3, §11.21)
- **Evidence:**
  - `ClientBatchItem` has only `request`, `unique_batch_item_id` and `message_extensions` (`crates/kmipkit-client/src/execute.rs:1324-1328`).
  - `build_request_batch_item` writes Operation, Unique Batch Item ID, Request Payload and Message Extension, and never Ephemeral (:8953-8982).
  - `grep -i ephemeral crates/kmipkit-client/src` only hits the generated name table.
- **Impact:** The 2.x Boolean form and the 3.0 Enumeration form (Data/Empty/UID) are both unreachable from the client. The model can parse Ephemeral but no request can carry it.

### RC-05 — Maximum Response Size not caller-settable (Low; all; 2.1 §8.2, §9.12)
- **Evidence:**
  - `maximum_response_size_for_batch` returns `Some` only when the batch contains Create Split Key (execute.rs:8942-8951).
  - There is no `with_maximum_response_size` on `ClientBatch`, `RequestOptions` or the builders; the only `pub fn with_*` methods on `ClientBatch` are protocol_version, authentication, request_time_stamp, batch_order_option, batch_error_continuation_option, asynchronous_indicator and client_correlation_value.
- **Impact:** Profiles 2.1 test MSGENC-XML-M-1-21 requires setting this field (Profiles v2.1 §5.4.4.1).

### RC-06 — Attestation Capable Indicator hard-coded; no Attestation Type / Server Correlation Value (Low; all; 2.1 §9.3)
- **Evidence:**
  - `push(&mut header, ATTESTATION_CAPABLE_INDICATOR, Value::boolean(true))` is unconditional (execute.rs:8906-8910 and :9098-9102).
  - The doc comment at :5720-5724 says the client "does not generate or verify attestation evidence".
  - The request header has no field or setter for Attestation Type or Server Correlation Value.
- **Spec:** §9.3 says the indicator "SHALL have Boolean value True if the client is able to create an Attestation Credential object".
- **Impact:** Every request claims attestation capability, so servers may answer *Attestation Required*. The caller must then build the Attestation credential by hand. **Needs confirmation** whether this is intended policy; an opt-out would be safer.

### RC-07 — Async follow-up path drops Authentication and correlation (Low; all)
- **Evidence:** `build_async_request_message` (execute.rs:9069-9113) writes Protocol Version, Asynchronous Indicator, Attestation Capable Indicator and Batch Count only. It is used by `execute_poll*`, `execute_cancel*`, `execute_process*` and `execute_query_async_requests*` (:7883-8060, :8094).
- **Impact:** Servers that require per-message Authentication will reject these calls. A workaround exists: put `ClientRequest::poll/cancel/…` in a normal `ClientBatch`.

### RC-08 — Batch Order Option under 3.0 (Info)
- **Evidence:** `ClientBatch::with_batch_order_option` (execute.rs:1732) is emitted unconditionally (:8923-8925). The only rejection comes from `RequestMessage::try_from_ttlv` (validation.rs:468-476), which surfaces as a generic `MalformedMessage`.
- **Impact:** The behaviour is conformant (nothing is sent), but the error is not specific. This is unlike `BatchItemIdReservedInV3`.

### RC-09 — Unique Batch Item ID ergonomics (Info)
- **Evidence:** A 2.x multi-item batch without IDs fails with `MissingBatchItemId` (execute.rs:8383-8385). The same batch *with* IDs is rejected under 3.0 (:8382).
- **Impact:** The fluent `to_batch_item()` never assigns IDs, so callers have to version-branch their batch construction.

---

## 3. Version selection and gating (task item 2)

### What is correct (verified)
- **Version selection order:**
  1. `RequestOptions::protocol_version()`
  2. `ClientBatch::protocol_version()`
  3. `ClientConfiguration` default `V2_1`

  See `resolve_and_gate_version` (execute.rs:8326-8358) and `extension_registry.rs:325,334-352`. Only 2.0, 2.1 and 3.0 are accepted (`message/version.rs:129-131`).
- **The response version must equal the request version** (execute.rs:9409).
- **Operation gating is correct:**
  - `VersionGate::operation_span` (`version_gate.rs:103-118`) maps 0x36-0x3B to since-2.1 and 0x3C-0x42 to since-3.0. It uses the generated `versions::v2_1` and `versions::v3_0` addition tables (`named_values_generated.rs:3987-4050`).
  - PKCS#11 (0x33) is in the base table, so it is allowed in all versions.
  - Every batch item is gated before send (execute.rs:8343-8355).
  - The client's own operation constants are correct: 0x33 and 0x3C-0x42 (execute.rs:232, 245-251). They do not use the faulty `OperationCode` enum.
- **Payload tag gating:**
  - `validate_version_tags_in_structure` walks every request payload tag (execute.rs:8575-8588).
  - `validate_tag` blocks these 3.0-reserved tags under 3.0: Name Type/Value, Link, Linked Object Identifier, Object Group Member, Batch Count, Batch Order Option, Unique Batch Item ID (`version_gate.rs:176-198`).
  - I checked each of these against 3.0.txt tag table entries 42004A, 420054, 420055, 42000D, 420010, 420093 and 4200AC, which are all "(Reserved)" in 3.0.
  - 3.0-only tags (0x420190-0x4201CB) are blocked in 2.x (:159-161, :262-323). This covers Seed 0x4201C6 and Object Class Mask 0x42019F.
  - Query Function Credential Information is blocked for 2.x (execute.rs:8373-8380).
- **2.x ID Placeholder semantics in batches are supported:**
  - `uses_id_placeholder` and `is_id_placeholder_producer` (execute.rs:998-1104) implement omission and Enumeration(1) consumers.
  - `validate_id_placeholder_eligibility` (:8421-8431) requires an ordered batch and a prior producer.

### RC-01 — Re-key Key Pair uses the wrong identifier tag under 3.0 (High; 3.0; 3.0 §6.1.54 Table 419)
- **Spec:** The 3.0 request's first field is **Unique Identifier (Yes)** (3.0.txt:63225-63236; payloads.json). In 2.x it was Private Key Unique Identifier (No).
- **Evidence:**
  - `const PRIVATE_KEY_UNIQUE_IDENTIFIER: u32 = 0x0042_0066` is always pushed (`crates/kmipkit-protocol/src/rekey_key_pair.rs:17,138-143`).
  - The fluent setter is `private_key_unique_identifier` (fluent.rs:5916).
  - Tag 0x420066 is not reserved in 3.0, so the tag gate does not catch it.
- **Impact:** A 3.0 Re-key Key Pair request is non-conformant on the wire (wrong tag, and the required field is missing).

### RC-02 — 3.0 "Unique Identifier required" not enforced; ID Placeholder not translated (High; 3.0; versiondiff.txt)
- **Evidence:**
  - `ClientRequest::payload()` takes no version (execute.rs:1106-1190).
  - `VersionedCodec` / `CodecContext` (`version_codec.rs:8-30`) are declared and re-exported (`kmipkit/src/lib.rs:195,208`) but have **no implementor anywhere**.
  - Outside of message/header handling, the only `V3_0` checks in protocol and client code are in `query.rs`, `server_to_client/query.rs`, `version_gate.rs` and `execute.rs:8371-8383,9103,9426`.
  - The typed constructors accept `None`, for example `ActivateRequest::new(Option<UniqueIdentifier>)` and `DestroyRequest::new(Option<…>)`.
- **Impact:**
  - Under 3.0 the client sends Get, Activate, Destroy, Encrypt and the other affected operations without Unique Identifier, which 3.0 marks as required.
  - The 2.x "omit to mean ID Placeholder" convention is not rewritten to Unique Identifier = Enumeration `ID Placeholder`, which is the only form 3.0 allows.
  - The affected operations are: Activate, Add/Adjust/Delete/Modify/Set Attribute, Archive, Check, Decrypt, Destroy, Encrypt, Export, Get, Get Attributes, Get Attribute List, Get Usage Allocation, MAC, MAC Verify, Obtain Lease, Re-certify, Re-key, Re-key Key Pair, Recover, Revoke, Sign, Signature Verify.

### RC-03 — Attribute operations cannot carry the Enumeration or Integer Unique Identifier forms (Medium; 2.x, 3.0)
- **Evidence:**
  - `AddAttributeRequest { unique_identifier: Option<String> }` (`add_attribute.rs:25,33`). The same applies to Adjust (`adjust_attribute.rs:71`), Delete (`delete_attribute.rs:34`), Modify (`modify_attribute.rs:36`), Set (`set_attribute.rs:34`) and Get Attribute List (`get_attribute_list.rs:32`).
  - The fluent setters take `&str` (fluent.rs:4297, 4596, 4667, 4809, 4924, 6889, 7039), while every other builder takes `UniqueIdentifier`.
- **Impact:**
  - In 3.0, an ID Placeholder can only be expressed as the Enumeration value, so these operations cannot use ID Placeholder at all.
  - In 2.x, the Enumeration and Integer Unique Identifier forms are also unavailable for these operations.

### RC-10 — Smaller 3.0 payload deltas (Low; 3.0)
- **Query Object Groups:**
  - Tag 0x420166 has span "since 2.1" with no removal (`version_gate.rs:158`).
  - `QueryRequest::with_object_groups` and `QueryBuilder::object_groups` (fluent.rs:6535) are therefore sent under 3.0, although the 3.0 Query request has only Query Function (versiondiff.txt).
- **Revoke:**
  - `RevokeRequest::new(revocation_reason)` (`revoke.rs:75`) and `RequestBuilder::revoke(reason)` (fluent.rs:621) make Revocation Reason mandatory.
  - It is optional in 3.0.
  - The result is over-strict, not a wire error.

### RC-11 — Discover Versions offer (Low; all; §6.1.20/§6.2.1)
- **Evidence:**
  - `DEFAULT_OFFER = [2.1]` (`discover_versions.rs:24`), and `protocol_versions()` substitutes it when the list is empty (:65-71).
  - `with_versions` rejects an empty list (:51-54).
  - `DiscoverVersionsBuilder::protocol_versions` documents the same behaviour (fluent.rs:6644-6651).
- **Impact:** The client can never send the spec-allowed empty request, which asks the server to return all supported versions. A client configured for 3.0 still offers only 2.1 by default.

### RC-12 — No negotiation (Info)
- There is no automatic Discover Versions step or downgrade, which is by design (execute.rs:5715-5718 doc).
- The 3.0 fluent builders (fluent.rs:7217-7270) do not select 3.0 themselves. With the default 2.1 configuration they fail the gate until the caller sets `RequestOptions`.

---

## 4. Server-to-Client (task item 3)

### Capability (verified)
- **Receiving:**
  - `ClientListener::bind_raw_tls` and `bind_https`, `ClientListenerConnection::recv_batch` and `send_response`, and `RoleReversedSession` (`crates/kmipkit-client/src/server_to_client.rs:570-830`).
  - `IncomingServerBatch::from_encoded_bytes` accepts TTLV, JSON and XML and validates the message (:166-298).
- **Typed parsing** covers Discover Versions, Notify, Put, Query and Set Endpoint Role. Other operations become `Unknown` (:226-286).
- **Responding:**
  - The `ServerRequestHandler` trait has one method per S2C operation (:330-398).
  - `ServerRequestDispatcher::dispatch` (:423-560) builds the response with `ServerResponseBuilder::with_version(request version)`. It echoes Unique Batch Item ID (2.x) and Operation, and answers unknown operations with Operation Failed / Operation Not Supported (0x05).
- **Builders:** `ServerResponseBuilder` (`protocol/src/server_to_client/response_builder.rs`) emits Time Stamp, and Batch Count only for 2.x.
- **Conclusion:** The library can act as the client-side endpoint for all five S2C operations, with the gaps below.

### RC-13 — Batch Error Continuation ignored by the dispatcher (Medium; all; 2.1 §9.6)
- **Evidence:** `dispatch` iterates `batch.items()` and handles every item regardless of earlier failures (server_to_client.rs:431-557). It never reads `header().effective_batch_error_continuation_option()`.
- **Spec:** The default is Stop: after a failure, the remaining items are not processed.
- **Impact:** A failed Put followed by dependent items still runs those items. There is also no Undo support.

### RC-14 — S2C Query response non-conformant for Query Server Information (Medium; all; §6.2.4)
- **Spec:** "Vendor Identification … SHALL be returned if Query Server Information is requested" as a top-level Text String. Server Information is a separate vendor-specific Structure (payloads.json `S2C:Query` response).
- **Evidence:**
  - `ServerQueryResponse::respond` puts Vendor Identification *inside* a Server Information Structure (`server_to_client/query.rs:170-180`).
  - The encoder emits only Operation, Object Type, Server Information and Extension Information (:226-271).
  - Attestation Type, RNG Parameters, Profile Information, Validation Information, Capability Information and Client Registration Method cannot be supplied: `ServerCapabilities` (:26-79) has no setters for them, and the other Query Functions are ignored (`_ => {}`, :188).

### RC-15 — Notify drops Enumeration-form Attribute References (Low; all; §5.5 Table 161, §6.2.2)
- **Evidence:** `ServerNotifyRequest::try_from_request_item` captures `AttributeReference` only when its value is a `Structure` (`server_to_client/notify.rs:91-99`).
- **Spec:** An Attribute Reference is either a Structure (Vendor Identification, Attribute Name) **or** an Enumeration (Tag) (2.1.txt:24463-24500).
- **Impact:** Deleted-attribute references in the Tag form are silently lost.

### RC-16 — Response builder details (Low; all)
- `with_maximum_response_size` stores a value that `build()` never uses (`response_builder.rs:70-73,156-205`).
- The response header never echoes Client or Server Correlation Value, and the dispatcher has no way to set them. Echoing is optional per §8.5.

---

## 5. JSON and XML encodings (task item 4)

### Conformant points (verified against Profiles v2.1 §5.4.1 and §5.5.1)
- **Name normalization:** `normalize()` implements rules 1-6 of §5.4.1.1 (`json_encoding/names.rs:6-38`; `xml_codec/names.rs:6`). For example, "IV/Counter/Nonce" becomes `IVCounterNonce`, "Re-key" becomes `ReKey`, and "PKCS#11" becomes `PKCS_11`.
- **Tag catalog:** The tag and enumeration catalog (`wire_names_generated.rs`) includes the 2.1 and 3.0 tags and operations (0x3C-0x42 are named correctly), and has no duplicate names.
- **Hex formats:**
  - Tags use 3-byte `0x` hex (writer.rs:81; XML encoder.rs:112-114).
  - Byte Strings have no prefix (writer.rs:152; encoder.rs:172).
  - Enumerations fall back to 4-byte hex (writer.rs:137-145; encoder.rs:159-166).
  - In JSON, Long Integer is a Number below 2^52 and hex otherwise (writer.rs:122-128).
  - Big Integer must be a multiple of 8 bytes (writer.rs:129-134; encoder.rs:153-158).
- **Masks:** JSON joins components with `|` (writer.rs:162-182) and XML with a space (encoder.rs:68-93). Unknown bits fall back to hex.
- **Decoder leniency:**
  - JSON accepts a missing `type` (defaults to Structure) and a `null` Structure value.
  - JSON Integer accepts a Number or hex. Enumeration accepts a Number, hex or a name. Boolean accepts `true`/`false` or a 16-digit hex value (json_encoding.rs:338-482).
  - XML accepts the generic `<TTLV tag=…>` form, the namespace `urn:oasis:tc:kmip:xmlns`, and an omitted `type` for Structures (xml_codec/decoder.rs:54-140).
- **Emitted forms:**
  - JSON DateTime is emitted as hex (writer.rs:153), which is allowed by §5.5.1.6.11 (Info: less readable than ISO-8601).
  - XML DateTime is emitted as ISO-8601 with `Z` (values.rs:225-251), as required.

### RC-17 — Tag-valued Attribute Reference enumeration names not supported (Medium; 2.x, 3.0; Profiles §5.4.1.6.7 / §5.5.1.6.7)
- **Evidence:**
  - The catalog has `T 42013B Attribute Reference` (`wire_names_generated.rs:298`) but no `F` (enumeration-family) record for it.
  - So `xml_codec/names.rs:95-104` `enum_value` returns `INVALID_VALUE` for a name, and so does the JSON `scalar` Enumeration branch (json_encoding.rs:430-441).
- **Evidence from fixtures:**
  - The OASIS vectors in this repo use `<AttributeReference type="Enumeration" value="ActivationDate"/>` (45 occurrences, `verification/conformance/oasis/kmip-2.1/fixtures/*.xml`).
  - The test-support parser special-cases this (`crates/kmipkit-test-support/src/oasis_crypto_fixtures.rs:896`), but the production codec does not.
- **Impact:** Decoding, for example, a Get Attribute List or Get Attributes response from a server that uses names fails. The encoder emits hex, which is acceptable.

### RC-18 — JSON DateTime time zone (Low; all; §5.5.1.6.11)
- **Spec:** The grammar `… ((('+'|'-') hh ':' mm) | 'Z')?` makes the zone optional.
- **Evidence:** `scalars::date_time` fails if neither `Z` nor `±` is present (`json_encoding/scalars.rs:80-90`).
- XML correctly requires a zone, because §5.4.1.6.11 says "SHALL always be time zoned".

### RC-19 — XML DateTime fractional seconds (Low; all; §5.4.1.6.11)
- **Evidence:** `parse_datetime` rejects any non-zero fraction (`xml_codec/values.rs:207-212`).
- **Spec:** xsd:dateTime allows fractions. The JSON clause says fractional seconds "should be ignored (truncated)".
- **Impact:** Peers that send `…:00.123Z` cause the decode to fail.

Info: the 3.0 Ephemeral enumeration has no `F` family (`wire_names_generated.rs:321`), so it is always emitted as hex. This is valid.

---

## 6. High-level fluent API (task item 5)

Entry point: `Client::request() -> RequestBuilder` (fluent.rs:6332). Its operation methods are at fluent.rs:375-697. Every builder offers `with_options`, `with_asynchronous_indicator`, `validate`, `build`/`build_request`, `to_batch_item` and `execute`. The typed models' setters are listed per file in `crates/kmipkit-protocol/src/*.rs`. Fields below are the KMIP 3.0 request fields from payloads.json (§6.1.x).

Legend:
- **FB** = a `RequestBuilder` method exists.
- **All?** = every spec request field can be set through the builder.
- **Typed-only** = there is no fluent builder, only `ClientRequest::<op>(…)` / `ClientBatchItem::new(ClientRequest::…)` with the typed `*Request` model.
- **PSM** = Protection Storage Masks.

| # | Operation | FB | All? | Typed-only | Notes |
|---|-----------|----|------|-----------|-------|
| 1 | Activate | `activate()` | Yes | – | UID is optional setter; 3.0 "required" not enforced (RC-02). |
| 2 | Add Attribute | `add_attribute()` | Partial | – | UID `&str` (RC-03); New Attribute via `attribute_item(Item)` / `vendor_attribute`. |
| 3 | Adjust Attribute | `adjust_attribute()` | Partial | – | UID `&str` (RC-03); `attribute_reference`, `adjustment_type`, `adjustment_value(AttributeAdjustmentValue)`. |
| 4 | Archive | `archive()` | Yes | – | |
| 5 | Cancel | No | – | Yes | `ClientRequest::cancel(CancelRequest::new(&[u8]))`; also `Client::execute_cancel*` (execute.rs:7928). |
| 6 | Certify | No | – | Yes | `CertifyRequest`: Attributes **raw `Structure`**, PSM raw `Structure`, Certificate Request Type `u32`. |
| 7 | Check | `check()` | Yes | – | `cryptographic_usage_mask(i32)` does not use the crate's own `CryptographicUsageMask` type (fluent.rs:6385). |
| 8 | Create | `create()` (+ `create_symmetric_key()` convenience) | Yes | – | PSM raw `Structure` (fluent.rs:739). |
| 9 | Create Credential | `create_credential(attrs, object)` | Partial | – | Credential Type is derived from `object`. There is no explicit Credential Type setter in the builder, and `object` is mandatory although the spec marks it optional. `validate()` is a no-op. |
| 10 | Create Group | `create_group(attrs)` | Yes | – | `build()` returns `ClientRequest`, not a typed request (fluent.rs:7244-7248). |
| 11 | Create Key Pair | `create_key_pair()` | **No** | – | Has `seed`, the three attribute sets, and name/usage helpers. **No Common/Private/Public PSM setters** (fluent.rs:3626-3998), although `CreateKeyPairRequest` has them (create_key_pair.rs:94-108). |
| 12 | Create Split Key | `create_split_key()` | Yes | – | PSM raw `Structure` (fluent.rs:3435). |
| 13 | Create User | `create_user(attrs)` | Yes | – | Same 3.0 builder quirks as #10. |
| 14 | Deactivate | `deactivate(uid)` | Yes | – | Deactivation Reason is a **raw `Structure`** (fluent.rs:7379). |
| 15 | Decapsulate | `decapsulate(uid, data)` | Yes | – | |
| 16 | Decrypt | `decrypt()` | Yes | – | Both typed and raw Cryptographic Parameters setters. |
| 17 | Delegated Login | No | – | Yes | `DelegatedLoginRequest::new(rights: Structure)`; Usage Limits as raw `Structure`. |
| 18 | Delete Attribute | `delete_attribute()` | Partial | – | UID `&str` (RC-03). |
| 19 | Derive Key | `derive_key()` | Yes | – | |
| 20 | Destroy | `destroy(uid)` | Yes | – | The required argument goes in the constructor, unlike Activate/Archive/Recover, which use setters. |
| 21 | Discover Versions | `discover_versions()` | Partial | – | An empty Protocol Version list cannot be sent (RC-11). |
| 22 | Encapsulate | `encapsulate(uid)` | Yes | – | |
| 23 | Encrypt | `encrypt()` | Yes | – | |
| 24 | Export | No | – | Yes | `ExportRequest`: Key Wrapping Specification as raw `Structure`. |
| 25 | Get | `get(uid)` / `get_request()` | Yes | – | Two entry points. Key Wrapping Specification is a raw `Structure` (fluent.rs:4068). `build()` returns `GetRequest` without a `Result`, unlike the other builders. |
| 26 | Get Attributes | `get_attributes()` | Partial | – | UID `&str` (RC-03). |
| 27 | Get Attribute List | `get_attribute_list()` | Partial | – | UID `&str` (RC-03). |
| 28 | Get Constraints | `get_constraints()` | Yes | – | No fields. |
| 29 | Get Usage Allocation | `get_usage_allocation()` | Yes | – | |
| 30 | Hash | `hash()` | Yes | – | |
| 31 | Import | No | – | Yes | `ImportRequest::new(uid, object_type, …)` plus `with_replace_existing`, `with_key_wrap_type`. |
| 32 | Interop | No | – | Yes | `InteropRequest::new(u32, SecretText)`. |
| 33 | Join Split Key | No | – | Yes | PSM raw `Structure`; Secret Data Type `u32`. |
| 34 | Locate | `locate(attrs)` | Yes | – | Has both `object_group_member` (2.x) and `object_class_mask` (3.0); each is version-gated. |
| 35 | Log | No | – | Yes | `LogRequest::new(SecretText)`. |
| 36 | Login | No | – | Yes | Usage Limits as raw `Structure`. |
| 37 | Logout | No | – | Yes | `LogoutRequest::new(Ticket)`. |
| 38 | MAC | `mac()` | Yes | – | |
| 39 | MAC Verify | `mac_verify()` | Yes | – | |
| 40 | Modify Attribute | `modify_attribute()` | Partial | – | UID `&str` (RC-03). |
| 41 | Obliterate | `obliterate(uid)` | Yes | – | |
| 42 | Obtain Lease | `obtain_lease()` | Yes | – | |
| 43 | Ping | `ping()` | Yes | – | `to_batch_item()` returns the item directly, not a `Result`, unlike most builders. |
| 44 | PKCS#11 | No | – | Yes | Function, Interface and Input Parameters are all raw `Structure`. |
| 45 | Poll | No | – | Yes | Also `Client::execute_poll*`. The typed result does not decode the original operation's payload; the caller gets the raw payload. |
| 46 | Process | No | – | Yes | `Client::execute_process*`. |
| 47 | Query | `query()` | Yes | – | `object_groups` is accepted under 3.0, where it is not a spec field (RC-10). |
| 48 | Query Asynchronous Requests | No | – | Yes | `QueryAsyncRequestsRequest::new().with_correlation_values().with_operations()`. |
| 49 | Recover | `recover()` | Yes | – | |
| 50 | Register | `register()` | Yes | – | PSM raw `Structure` (fluent.rs:2900). |
| 51 | Revoke | `revoke(reason)` | Yes | – | Reason is mandatory in the constructor although optional in 3.0 (RC-10). |
| 52 | Re-certify | `recertify()` | Yes | – | Attributes **raw `Structure`** (fluent.rs:6096), unlike the `AttributeSet` used elsewhere. PSM raw `Structure`. |
| 53 | Re-key | `rekey()` | Yes | – | Attributes raw `Structure` (fluent.rs:5828). PSM raw `Structure`. |
| 54 | Re-key Key Pair | `rekey_key_pair()` | Partial | – | Uses the 2.x field name `private_key_unique_identifier`, which is the wrong tag under 3.0 (RC-01). Three PSM setters, all raw `Structure`. |
| 55 | Re-Provision | No | – | Yes | Certificate Request and Certificate as raw `Structure`. |
| 56 | RNG Retrieve | `rng_retrieve()` | Yes | – | |
| 57 | RNG Seed | `rng_seed()` | Yes | – | |
| 58 | Set Attribute | `set_attribute()` | Partial | – | UID `&str` (RC-03). |
| 59 | Set Constraints | No | – | Yes | `SetConstraintsRequest::new(Structure)`. |
| 60 | Set Defaults | No | – | Yes | `SetDefaultsRequest::with_defaults_information(Structure)`. |
| 61 | Set Endpoint Role | No | – | Yes | `SetEndpointRoleRequest::new(EndpointRole)`. |
| 62 | Sign | `sign()` | Yes | – | Typed-model extras such as `with_deterministic` are not exposed (RC-24). |
| 63 | Signature Verify | `signature_verify()` | Yes | – | Same as #62. |
| 64 | Validate | No | – | Yes | `ValidateRequest`: Certificate as raw `Structure`. |

Totals:
- 45 of 64 operations have a fluent builder.
- 19 are typed-only: Cancel, Certify, Delegated Login, Export, Import, Interop, Join Split Key, Log, Login, Logout, PKCS#11, Poll, Process, Query Async Requests, Re-Provision, Set Constraints, Set Defaults, Set Endpoint Role, Validate.
- Of the 45, 10 cannot set every field or have a significant typing limitation: #2, 3, 9, 11, 18, 21, 26, 27, 40, 54, 58.
- Every operation has at least the typed `ClientRequest` route.

### RC-20 — Missing fluent builders (Medium; all)
- **Evidence:** `RequestBuilder` (fluent.rs:375-697) has no methods for the 19 operations listed above. These include common 2.x operations such as Export, Import, Certify, Validate, Login and Logout, and also Set Endpoint Role (C2S).

### RC-21 — Protection Storage Masks untyped; Create Key Pair cannot set them (Medium; all)
- **Evidence:**
  - Every PSM setter takes `kmipkit_ttlv::Structure`: fluent.rs:739, 2900, 3435, 5835, 6104, and the RekeyKeyPair setters. The protocol setters are the same (create.rs:131, register.rs:98, rekey.rs:78, recertify.rs:112, join_split_key.rs:117, create_key_pair.rs:94-108, rekey_key_pair.rs:106-120).
  - No `ProtectionStorageMasks` type exists (grep).
  - `CreateKeyPairBuilder` has no PSM setter at all.
- **Impact:** Callers must hand-build the TTLV (a Structure of Protection Storage Mask Integers).

### RC-22 — Fluent inconsistencies (Low; all)
- **Unique Identifier type:** `&str` in the attribute builders versus `UniqueIdentifier` elsewhere (RC-03).
- **Attributes type:** `Structure` in Re-key and Re-certify versus `AttributeSet` in Create, Register, Derive Key, Locate and the 3.0 builders.
- **Where required arguments go:**
  - In the constructor: `destroy(uid)`, `get(uid)` (plus a separate `get_request()`), `revoke(reason)`, `locate(attrs)`, and all 3.0 builders.
  - As setters: Activate, Archive and Recover.
- **3.0 builders** (`impl_kmip30_builder_methods!`, fluent.rs:7217-7270): `build()` returns `ClientRequest` instead of the typed request, `validate()` always returns `Ok(())`, and there is no `build_request`.
- **Return-type mismatches:** `to_batch_item()` returns `Result` for most builders but a bare `ClientBatchItem` for Ping, Get Constraints and the 3.0 builders. `GetBuilder::build()` returns `GetRequest` and `GetBuilder::validate()` returns `ValidationReport` (fluent.rs:4075-4081), unlike the other builders.
- **Untyped values:** Check's usage mask is `i32` rather than `CryptographicUsageMask`. Deactivation Reason is a raw `Structure`.

### RC-23 — Facade does not expose fluent and encoding types (Low; all)
- **Evidence:** `crates/kmipkit/src/lib.rs:186-209` re-exports `Client`, `ClientBatch`, the S2C types and others, but not `RequestBuilder`, the `*Builder` types, `FluentBuildError`, `CryptographicUsageMask`, `AttributeAdjustmentValue` or `WireEncoding` (grep finds no match). `WireEncoding` is required by `IncomingServerBatch::from_encoded_bytes` and `ClientConfiguration::with_wire_encoding`.
- **Impact:** Facade users can call `client.request()…`, but cannot name builder or error types, or select JSON/XML, without depending on `kmipkit-client` or `kmipkit-transport` directly.

### RC-24 — Sign / Signature Verify extra fields (Info, Needs confirmation; 3.0)
- **Evidence:** `SignRequest` and `SignatureVerifyRequest` have `with_deterministic`, `with_context_string`, `with_external_mu` and `with_random` (`sign.rs:120-141`, `signature_verify.rs:129-150`).
- These fields are not in the 3.0 §6.1.62/§6.1.63 request tables in payloads.json, and the fluent builders do not expose them. I did not check whether 3.0 defines them elsewhere, for example inside Cryptographic Parameters.
