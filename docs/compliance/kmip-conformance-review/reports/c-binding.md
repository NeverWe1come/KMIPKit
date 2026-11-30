# KMIPKit C binding review (bindings/c + crates/kmipkit-ffi)

Scope: `bindings/c/include/{kmipkit.h,kmipkit_fluent.h,kmipkit_named_value_helpers_generated.h,kmipkit_standard_attributes_generated.h}`,
`bindings/c/{README.md,docs/,tests/,CMakeLists.txt}`, `crates/kmipkit-ffi/src/**`, compared with KMIP 2.0 / 2.1 / 3.0 (baseline
`payloads.json`, `versiondiff.txt`, `msgdiff.txt`, spec text) and the Rust core (`kmipkit-protocol`, `kmipkit-client`).
Repository commit f19bdd6, read-only.

Paths below are relative to the repository root (`.../files/kmipkit`). Spec text references point to `baseline/<ver>.txt:<line>`.

## Method (what was verified)

* Extracted all 894 function symbols declared in the four public headers and cross-checked them against the
  `#[no_mangle] extern "C"` definitions in `crates/kmipkit-ffi/src` (including macro-generated ones). Every declared
  symbol has an implementation. Two exported symbols have **no** header declaration (see C-17).
* For each operation, read the C prototype and the FFI body to see which core request fields are set, and compared
  with the per-version request/response field tables in `payloads.json`.
* Compared every `KMIPKIT_ENUMERATION_*`, `KMIPKIT_V2_1_*`, `KMIPKIT_V3_0_*` constant with the §11 enumeration tables
  of each spec version (scripted value-set comparison, then manual confirmation of every difference).
* Syntax-checked the headers with `gcc -std=c11 -Wall -Wextra -pedantic` and `g++ -std=c++17` (both clean).
* Checked how C version selection reaches the core version gate (`resolve_and_gate_version`, `validate_batch`,
  `validate_request_message_version_tags`, `RequestMessage` header validation).

## Overall summary

* **Operation coverage is complete:** every one of the 64 KMIP 3.0 C2S operations and all 5 S2C operations has at least one C
  entry point that builds the request. Almost every operation also has a typed response accessor.
  Exceptions are noted in the matrix: Get Constraints, Interop, Log, Set Constraints and Set Defaults are TTLV-only,
  and PKCS#11, Query, Poll and Query Asynchronous Requests are only partly typed.
* **Version selection works only per client:** `kmipkit_client_configuration_with_protocol_version(major, minor)` sets the version.
  The core gate then rejects operations that the selected version does not have, rejects 3.0-only tags under 2.x, and rejects 3.0-reserved tags under 3.0.
  It also handles the 3.0 header changes (Batch Count is omitted, Unique Batch Item ID is rejected, Batch Order Option is rejected).
  C has no way to override the version per request or per batch, although the Rust core supports both.
* **Gaps in the 3.0 payload changes:** C cannot set Locate Object Class Mask, Create Key Pair Seed, or the
  Discover Versions Protocol Version list. The Rust core and its fluent API support all three.
  Re-key Key Pair keeps the 2.x field tag under 3.0 (inherited from core). Under 3.0, C still lets callers leave out a Unique Identifier that 3.0 marks REQUIRED.
  The `kmipkit_unique_identifier_v1_t` record cannot encode 3.0 Reference or Name Reference identifiers.
* **API layering:** there are high-level builders or one-call helpers for about 30 operations. About 25 operations have only low-level typed
  constructors, and 7 draft routes also accept raw generic TTLV. Many constructors require hand-built `kmipkit_ttlv_structure_t` input for
  Attributes, Cryptographic Parameters, Key Wrapping Specification, Protection Storage Masks, Derivation Parameters, Usage Limits, Rights, Ticket and
  Constraints. Ownership rules, naming and ABI suffixes are inconsistent.
* **Documentation is broken:** the README quick example uses 8 identifiers that do not exist. The memory-ownership doc names a non-existent
  `_free()` family and a non-existent `kmipkit_last_error_get_v1`. No success status constant is defined.
* **Enumeration values are correct:** the header values match §11 for all three versions, including PKCS#11 = 0x33 and Create Group..Decapsulate = 0x3C..0x42.
  One value is missing: KMIP 3.0 Unique Identifier enumeration 0x12 "Re-Provision" (inherited from core).

---

## Coverage matrix

Legend:
* **API level**
  * HL = high-level fluent builder or one-call `kmipkit_client_*` helper
  * LT = low-level typed constructor (`kmipkit_client_batch_item_*` or `kmipkit_*_request_create`)
  * GT = generic TTLV payload route only
  * — = missing
* **All fields**
  * ✓ = every spec request field is settable from C, typed or via a TTLV handle
  * ◐ = some fields are missing or wrong (see the note)
  * T = some fields can only be passed as a hand-built TTLV structure or item
* **Parse response**
  * typed = dedicated accessor(s) cover every spec response field
  * ◐ = only part of the response is typed
  * TTLV = only `_ttlv` or `response_payload_ttlv` access
* **Versions:** protocol versions in which the core gate allows the C route (driven by the client configuration version).
* All batch items are executed through `kmipkit_client_execute[_with_options_v1]` unless a one-call helper is listed.

### C2S operations (KMIP 3.0 §6.1 list, 64 operations)

| # | Operation (code) | Build request (C symbols) | All fields | Parse response | API level | Versions |
|---|---|---|---|---|---|---|
| 1 | Activate (0x12) | `client_batch_item_activate`, `client_activate_by_id_v1[_with_options_v1]` | ✓ (3.0: NULL UID still accepted, C-07) | typed `response_activate` | HL | 2.0/2.1/3.0 |
| 2 | Add Attribute (0x0D) | `client_batch_item_add_attribute[_from_request]`, `add_attribute_request_create`, `add_attribute_builder_*` | ◐ UID Text String only (C-08); New Attribute T/typed | typed | HL | 2.0/2.1/3.0 |
| 3 | Adjust Attribute (0x30) | `client_batch_item_adjust_attribute[_from_request]`, `adjust_attribute_request_create` | ◐ UID Text String only | typed | LT | 2.0/2.1/3.0 |
| 4 | Archive (0x15) | `client_batch_item_archive`, `client_archive_by_id_v1[...]` | ✓ (C-07) | typed | HL | all |
| 5 | Cancel (0x19) | `cancel_request_create`, `client_batch_item_cancel_from_request`, `client_execute_cancel[_with_options_v1]` | ✓ | typed (`async_operation_outcome_cancel_response_v1`: Cancellation Result, ACV) | HL | all |
| 6 | Certify (0x06) | `client_batch_item_certify` | ✓ T (Attributes, PSM) | typed `response_certify` + `_ttlv` | LT | all |
| 7 | Check (0x09) | `client_batch_item_check` | ✓ (C-07) | typed (all 4 fields) | LT | all |
| 8 | Create (0x01) | `client_batch_item_create`, `create_builder_*`, `symmetric_key_builder_*`, `client_create_symmetric_key_v1[...]` | ✓ T (Attributes/PSM) / typed via builders | typed (Object Type, UID) | HL | all |
| 9 | Create Credential (0x3F) | `client_batch_item_create_credential` (GT), `..._create_credential_from_fields`, `create_credential_object_*` + `create_credential_builder_create`, `client_create_credential_v1[...]` | ✓ (Credential Type derived from the object; non-spec `object_type_raw` arg, C-13) | typed UID | HL/LT/GT | 3.0 |
| 10 | Create Group (0x3C) | `..._create_group` (GT), `..._create_group_from_attributes`, `create_group_builder_create`, `client_create_group_v1[...]` | ✓ | typed UID | HL/LT/GT | 3.0 |
| 11 | Create Key Pair (0x02) | `client_batch_item_create_key_pair` (6 TTLV groups), `create_key_pair_builder_*`, `client_create_key_pair_v1[...]`, `..._with_common_attributes_v1` | ◐ **3.0 Seed missing** (C-03) | typed (both UIDs) | HL | all (Seed 3.0 unreachable) |
| 12 | Create Split Key (0x28) | `client_batch_item_create_split_key` | ✓ T | typed (`create_split_key_count/_unique_identifier_at`) | LT | all |
| 13 | Create User (0x3E) | `..._create_user` (GT), `..._create_user_from_attributes`, `create_user_builder_create`, `client_create_user_v1[...]` | ✓ | typed UID | HL/LT/GT | 3.0 |
| 14 | Deactivate (0x40) | `..._deactivate` (GT), `..._deactivate_from_fields`, `deactivate_builder_create` + `kmip30_operation_builder_set_deactivation_{reason,date}`, `client_deactivate_v1[...]` | ✓ T (Deactivation Reason as TTLV structure) | typed UID | HL/LT/GT | 3.0 |
| 15 | Decapsulate (0x42) | `..._decapsulate` (GT), `..._decapsulate_from_fields`, `decapsulate_builder_create` (+`set_cryptographic_parameters`, `set_attributes`), `client_decapsulate_v1[...]` | ✓ | typed UID | HL/LT/GT | 3.0 |
| 16 | Decrypt (0x20) | `client_batch_item_decrypt`, `decrypt_builder_create` + `crypto_operation_builder_*` | ✓ (all 9) | typed (UID, Data, Correlation) | HL | all |
| 17 | Delegated Login (0x2F) | `client_batch_item_delegated_login` | ✓ T (Rights, Usage Limits) | typed (Ticket type/value) + `_ttlv` | LT | all |
| 18 | Delete Attribute (0x0F) | `..._delete_attribute[_from_request]`, `delete_attribute_request_create`, `delete_attribute_builder_*` | ◐ UID Text String only | typed | HL | all |
| 19 | Derive Key (0x05) | `client_batch_item_derive_key` | ✓ T (Derivation Parameters, Attributes) | typed UID + `_ttlv` | LT | all |
| 20 | Destroy (0x14) | `client_batch_item_destroy`, `client_destroy_by_id_v1[...]` | ✓ (C-07) | typed | HL | all |
| 21 | Discover Versions (0x1E) | `client_batch_item_discover_versions(out_item)` | ◐ **Protocol Version list cannot be supplied** (C-05) | typed (`..._discover_versions_supported_versions`) | LT | all |
| 22 | Encapsulate (0x41) | `..._encapsulate` (GT), `..._encapsulate_from_fields`, `encapsulate_builder_create`, `client_encapsulate_v1[...]` | ✓ | typed (UID, Data; `encapsulate_data`) | HL/LT/GT | 3.0 |
| 23 | Encrypt (0x1F) | `client_batch_item_encrypt`, `encrypt_builder_create` + `crypto_operation_builder_*` | ✓ (all 8) | typed (UID, Data, IV, Correlation, AE Tag) | HL | all |
| 24 | Export (0x2B) | `client_batch_item_export` | ✓ T (Key Wrapping Specification) | typed (Object Type, UID) + Attributes/Object as TTLV | LT | all |
| 25 | Get (0x0A) | `client_batch_item_get`, `client_get_by_id_v1[...]` (UID only) | ✓ T (KWS) | typed (Object Type, UID) + Object as TTLV | HL (UID-only) / LT | all |
| 26 | Get Attributes (0x0B) | `..._get_attributes[_from_request]`, `get_attributes_request_create`, `client_get_attributes_v1[...]` | ◐ UID Text String only | typed (UID) + Attributes TTLV | HL | all |
| 27 | Get Attribute List (0x0C) | `..._get_attribute_list[_from_request]`, `client_get_attribute_list_v1[...]` | ◐ UID Text String only | typed (UID, references) | HL | all |
| 28 | Get Constraints (0x38) | `client_batch_item_get_constraints` | ✓ (no fields) | **TTLV only** (`get_constraints_ttlv`) | LT | 2.1/3.0 |
| 29 | Get Usage Allocation (0x11) | `client_batch_item_get_usage_allocation` | ✓ | typed + `_ttlv` | LT | all |
| 30 | Hash (0x27) | `client_batch_item_hash`, `hash_builder_create` | ✓ | typed (Data, Correlation) | HL | all |
| 31 | Import (0x2A) | `client_batch_item_import` | ✓ T (Attributes, Object) | typed UID | LT | all |
| 32 | Interop (0x34) | `client_batch_item_interop` | ✓ | TTLV (empty payload) | LT | all |
| 33 | Join Split Key (0x29) | `client_batch_item_join_split_key` + `split_key_reference_create` | ✓ T | typed UID | LT | all |
| 34 | Locate (0x08) | `client_batch_item_locate`, `locate_builder_*`, `client_locate_v1[...]` | ◐ 2.x ✓; **3.0 Object Class Mask missing**, and Object Group Member is rejected under 3.0 (C-04) | typed (Located Items, UIDs) | HL | all (3.0 partial) |
| 35 | Log (0x2C) | `client_batch_item_log` | ✓ | TTLV (empty) | LT | all |
| 36 | Login (0x2D) | `client_batch_item_login` | ✓ T (Usage Limits) | typed (Ticket) | LT | all |
| 37 | Logout (0x2E) | `client_batch_item_logout(ticket TTLV)` | ✓ T (Ticket as TTLV, although Login returns a typed ticket; C-12) | typed (present) | LT | all |
| 38 | MAC (0x23) | `client_batch_item_mac`, `mac_builder_create` | ✓ | typed | HL | all |
| 39 | MAC Verify (0x24) | `client_batch_item_mac_verify`, `mac_verify_builder_create` | ✓ | typed | HL | all |
| 40 | Modify Attribute (0x0E) | `..._modify_attribute[_from_request]`, `modify_attribute_request_create` | ◐ UID Text String only | typed | LT | all |
| 41 | Obliterate (0x3D) | `..._obliterate` (GT), `..._obliterate_from_identifier`, `obliterate_builder_create`, `client_obliterate_v1[...]` | ✓ | typed (empty) | HL/LT/GT | 3.0 |
| 42 | Obtain Lease (0x10) | `client_batch_item_obtain_lease` | ✓ | typed (UID, Lease Time, Last Change Date) | LT | all |
| 43 | Ping (0x3B) | `client_batch_item_ping`, `ping_builder_*`, `client_ping_v1` (no `_with_options`) | ✓ | typed (present) | HL | 2.1/3.0 |
| 44 | PKCS#11 (0x33) | `client_batch_item_pkcs11[_with_extensions_v1]` | ✓ T (Function, Interface, Input Parameters) | ◐ Correlation Value typed; Function/Interface/Output/Return Code TTLV | LT | all |
| 45 | Poll (0x1A) | `poll_request_create`, `client_batch_item_poll_from_request`, `client_execute_poll[...]` | ✓ | ◐ outcome metadata typed; the returned original-operation payload is TTLV only | HL | all |
| 46 | Process (0x3A) | `process_request_create`, `client_batch_item_process_from_request`, `client_execute_process[...]` | ✓ | typed outcome (empty payload) | HL | 2.1/3.0 |
| 47 | Query (0x18) | `client_batch_item_query[_with_limits]` | ✓ for 2.0/2.1; ◐ Object Groups is not rejected under 3.0 (C-09) | ◐ generic field iterator (`query_field_count/_at`: tag, kind, enum, item) + `query_ttlv` | LT | all |
| 48 | Query Asynchronous Requests (0x39) | `query_async_requests_request_create/_with_*`, `..._from_request`, `client_execute_query_async_requests[...]` | ✓ | ◐ metadata typed; Asynchronous Request list TTLV only | HL | 2.1/3.0 |
| 49 | Recover (0x16) | `client_batch_item_recover`, `client_recover_by_id_v1[...]` | ✓ (C-07) | typed | HL | all |
| 50 | Register (0x03) | `register_request_create`, `..._with_protection_storage_masks`, `..._with_opaque_object_context`, `client_batch_item_register`, `*_from_fields` object helpers | ✓ T (Attributes) | typed UID + `_ttlv` | LT | all |
| 51 | Revoke (0x13) | `revocation_reason_create`, `revoke_request_create`, `client_batch_item_revoke`, `revoke_builder_*`, `client_revoke_by_id_v1[...]` | ◐ Revocation Reason is always mandatory (optional in 3.0; C-10) | typed | HL | all |
| 52 | Re-certify (0x07) | `client_batch_item_recertify` | ✓ T | typed + `_ttlv` | LT | all |
| 53 | Re-key (0x04) | `client_batch_item_rekey` | ✓ T | typed + `_ttlv` | LT | all |
| 54 | Re-key Key Pair (0x1D) | `client_batch_item_rekey_key_pair` | ◐ 2.x ✓; **3.0 sends Private Key Unique Identifier instead of the REQUIRED Unique Identifier** (C-06) | typed (both UIDs) | LT | all (3.0 non-conformant) |
| 55 | Re-Provision (0x35) | `client_batch_item_reprovision` | ✓ T (Certificate Request, Certificate) | typed (optional UID) | LT | all |
| 56 | RNG Retrieve (0x25) | `client_batch_item_rng_retrieve` | ✓ | typed (Data) | LT | all |
| 57 | RNG Seed (0x26) | `client_batch_item_rng_seed` | ✓ | typed (Data Length) | LT | all |
| 58 | Set Attribute (0x31) | `..._set_attribute[_from_request]`, `set_attribute_request_create`, `set_attribute_builder_*` | ◐ UID Text String only | typed | HL | all |
| 59 | Set Constraints (0x37) | `client_batch_item_set_constraints` | ✓ T (Constraints) | TTLV (empty) | LT | 2.1/3.0 |
| 60 | Set Defaults (0x36) | `client_batch_item_set_defaults` (NULL = absent) | ✓ T (Defaults Information) | TTLV (empty) | LT | 2.1/3.0 |
| 61 | Set Endpoint Role (0x32) | `client_batch_item_set_endpoint_role`, `client_set_endpoint_role[_with_options_v1]` | ✓ plus a **non-spec Vendor Identification** input (C-11) | typed (Endpoint Role, non-spec Vendor Identification) | HL | all |
| 62 | Sign (0x21) | `client_batch_item_sign`, `sign_builder_create` | ✓ | typed | HL | all |
| 63 | Signature Verify (0x22) | `client_batch_item_signature_verify`, `signature_verify_builder_create` | ✓ | typed (UID, Validity, Data, Correlation) | HL | all |
| 64 | Validate (0x17) | `client_batch_item_validate` | ✓ T (Certificates) | typed (Validity Indicator) + `_ttlv` | LT | all |

Operation codes in the first column were taken from the header constants. Section 5 verifies them against §11 (Table 583 in 3.0).

### S2C operations (§6.2, all versions)

| Operation | C entry points | All fields | Response / reply construction | API level | Versions |
|---|---|---|---|---|---|
| Discover Versions | `incoming_server_batch_item_discover_versions`, dispatcher `handler_v4/v5.handle_discover_versions` (requested list in, supported list out), `s2c_discover_versions_negotiate[_v2]`, `s2c_discover_versions_request_validate` | ✓ | typed (handler returns the version list) | HL (dispatcher) | all |
| Notify | `incoming_server_batch_item_notify` (UID only), `handler_v5.handle_notify` (UID + Attributes TTLV + deleted Attribute Reference TTLV), `s2c_notify_request_validate` | ✓ T | result only (no payload) | HL / T | all |
| Put | `incoming_server_batch_item_put[_v2]` (Put Function, UID, Replaced UID, Object item, Attributes), `handler_v5.handle_put`, `s2c_put_effective_function` | ✓ T | result only | HL | all |
| Query | `incoming_server_batch_item_query` (Query Function bitmask), `handler_v6.handle_query` + `s2c_capabilities_v2_t`, `s2c_query_respond_with_capabilities_v1/v2`, `s2c_query_respond_ttlv` | ✓ (bitmask covers only standard functions 1..n) | ◐ typed reply covers only Operation, Object Type, Vendor Identification and Extension Information. Server Information, Attestation Type, RNG Parameters, Profile/Validation/Capability Information and Client Registration Method need `s2c_build_response_ttlv` (C-15) | HL / GT | all |
| Set Endpoint Role | `incoming_server_batch_item_set_endpoint_role`, `handler_v5.handle_set_endpoint_role` | ✓ (+ non-spec Vendor Identification) | typed role | HL | all |

---

## Findings

### C-01 — README quick example does not compile (identifiers do not exist)
* Severity: **High** (documentation and adoption) · Versions: all · Spec: n/a
* Evidence: `bindings/c/README.md:11-38` uses `kmipkit_transport_config_new_raw_tls`, `kmipkit_client_new_default`,
  `kmipkit_status_t`, `KMIPKIT_OK`, `kmipkit_client_discover_versions`, `kmipkit_discover_versions_response_t`,
  `kmipkit_discover_versions_response_free`, `kmipkit_transport_config_free` and `kmipkit_client_free`.
  None of these are declared in any header (symbol diff). The real API is `kmipkit_transport_config_create_v1` (`kmipkit.h:3897`),
  `kmipkit_client_configuration_create` + `kmipkit_client_create` (`kmipkit.h:3237,3247`),
  `kmipkit_client_batch_item_discover_versions` (`kmipkit.h:2571`), and the `*_release` destructors (`kmipkit.h:2049` ff.).
* The only usage example in the README is fictional, so a C user copying it gets compile errors immediately. The README also claims
  "full KMIPKit 2.0/2.1/3.0 client surface", which C-03 to C-06 contradict.

### C-02 — Ownership/error docs name non-existent APIs; no success status constant exported
* Severity: **Medium** · Versions: all
* Evidence: `bindings/c/docs/native-library.md:10` ("call the matching `kmipkit_<type>_free()`"). No `_free(` exists in any header.
  The destructors are `kmipkit_*_release`. `native-library.md:13-14` references `kmipkit_last_error_get_v1()`, but only
  `kmipkit_last_error_get` (`kmipkit.h:3616`) exists. `kmipkit.h:3608` documents a return of `KMIPKIT_SUCCESS`, yet neither that macro nor
  `KMIPKIT_OK` is defined (only `KMIPKIT_ERROR_*` = 1..10 at `kmipkit.h:2121-2130`). The tests define their own
  (`bindings/c/tests/extension_registry.c:140`).

### C-03 — KMIP 3.0 Create Key Pair `Seed` cannot be set from C
* Severity: **Medium** · Versions: 3.0 · Spec: 3.0 §6.1.11 Create Key Pair request (`versiondiff.txt`, "Seed", No)
* Evidence: none of `kmipkit_client_batch_item_create_key_pair` (`kmipkit.h:2520`), `kmipkit_create_key_pair_builder_*`
  (`kmipkit.h:3421-3431`) or `kmipkit_create_key_pair_request_v1_t` (`kmipkit_fluent.h:17-28`) has a Seed input.
  The core supports it (`crates/kmipkit-protocol/src/create_key_pair.rs:113-116` `with_seed`; `crates/kmipkit-client/src/fluent.rs:3675`),
  and `with_seed` is never called in `crates/kmipkit-ffi/src` (grep). The only `seed` in `kmipkit.h:1639` is the
  Cryptographic Parameters field, which is a different structure.

### C-04 — KMIP 3.0 Locate `Object Class Mask` cannot be set; the 2.x `Object Group Member` path is rejected under 3.0
* Severity: **Medium** · Versions: 3.0 · Spec: 3.0 §6.1.34 Locate request (2.1 §6.1.28) (Object Class Mask replaces Object Group Member)
* Evidence: `kmipkit_client_batch_item_locate` (`kmipkit.h:2639`; FFI `crates/kmipkit-ffi/src/extension_registry.rs:6643-6676`) and
  `kmipkit_locate_builder_set_object_group_member` (`kmipkit.h:4180`) expose only Object Group Member. The core 3.0 tag gate
  rejects that tag under 3.0 (`crates/kmipkit-protocol/src/version_gate.rs:185`). The core has
  `LocateRequest::with_object_class_mask` (`crates/kmipkit-protocol/src/locate.rs:65`) and the fluent `object_class_mask`
  (`crates/kmipkit-client/src/fluent.rs:5565`), but the FFI never calls either. The header only exports the constants
  `KMIPKIT_V3_0_OBJECT_CLASS_MASK_{USER,SYSTEM}` (`kmipkit.h:850-851`).

### C-05 — Discover Versions request cannot carry the client's Protocol Version list
* Severity: **Medium** · Versions: 2.0/2.1/3.0 · Spec: §6.1.21 (3.0) / §6.1.16 (2.1) Discover Versions request, "Protocol Version" (No, MAY be repeated)
* Evidence: `kmipkit_client_batch_item_discover_versions(kmipkit_client_batch_item_t **out_item)` (`kmipkit.h:2571`) takes no input.
  The FFI builds `ClientBatchItem::discover_versions()` (`crates/kmipkit-ffi/src/extension_registry.rs:4670-4681`). The core provides
  `DiscoverVersionsRequest::with_versions` (`crates/kmipkit-protocol/src/discover_versions.rs:51`) and the fluent `protocol_versions`
  (`crates/kmipkit-client/src/fluent.rs:6648`). A C client can only ask "all versions"; it cannot offer its own list for the server to intersect.

### C-06 — Re-key Key Pair under 3.0 encodes `Private Key Unique Identifier` instead of the REQUIRED `Unique Identifier` (inherited)
* Severity: **High** · Versions: 3.0 · Spec: 3.0 §6.1.54 Re-key Key Pair request (2.1 §6.1.47) (`versiondiff.txt`: 3.0 `Unique Identifier` Yes)
* Evidence: `kmipkit_client_batch_item_rekey_key_pair(const kmipkit_unique_identifier_v1_t *private_key_unique_identifier, ...)`
  (`kmipkit.h:2742`) maps to the core, which always uses tag 0x420066 (`crates/kmipkit-protocol/src/rekey_key_pair.rs:17`).
  The tag is still allocated in 3.0, so the version tag gate does not catch this. A 3.0 request is therefore missing its required field.
  C has no generic escape hatch for non-draft operations (only the 7 draft 3.0 operations accept a raw payload), so C callers cannot work around it.

### C-07 — 3.0 makes Unique Identifier REQUIRED in about 25 requests, but C still accepts NULL
* Severity: **Medium** · Versions: 3.0 · Spec: `versiondiff.txt` (Activate, Archive, Check, Decrypt, Destroy, Encrypt, Export, Get, Get Attributes,
  Get Attribute List, Get Usage Allocation, MAC, MAC Verify, Modify/Add/Set/Delete/Adjust Attribute, Obtain Lease, Re-certify, Re-key,
  Recover, Revoke, Sign, Signature Verify: 2.x "No", 3.0 "Yes")
* Evidence: the header documents "a null Unique Identifier leaves the optional field absent" (`kmipkit.h:2455`, `2470`, ...).
  The macro implementation passes `Option` straight through (`crates/kmipkit-ffi/src/extension_registry.rs:5526-5540`). No 3.0-specific
  presence check was found in the FFI or in `validate_batch` (`crates/kmipkit-client/src/execute.rs:8361-8392`).
  **Needs confirmation:** it is unclear whether per-request `validate_local_shape` rejects this under 3.0. From the code read, it is not version-aware.

### C-08 — Attribute operations accept only Text String Unique Identifiers, so 3.0 ID Placeholder chaining is impossible
* Severity: **Medium** · Versions: 2.0/2.1 (Enumeration/Integer UID), 3.0 (ID Placeholder is an enumeration and UID is REQUIRED)
* Spec: 2.1 §4.58 Unique Identifier "Text String, Enumeration or Integer" (`baseline/2.1.txt:22520`); 3.0 §4.68
* Evidence: `copy_optional_text_identifier` rejects non-text kinds (`crates/kmipkit-ffi/src/extension_registry.rs:5446-5454`).
  It is used by Add/Adjust/Delete/Modify/Set Attribute, Get Attributes and Get Attribute List (e.g. `extension_registry.rs:6380`, `6401`)
  and by the `*_request_create` variants in `client_abi.rs`. The header notes "must be a Text String" (`kmipkit.h:2459,2464`).
  This mirrors the core's `Option<String>` (`crates/kmipkit-protocol/src/add_attribute.rs:25`, `delete_attribute.rs:26`,
  `adjust_attribute.rs:61`). In 3.0 a batch such as `Create` + `Add Attribute(ID Placeholder)` cannot be expressed:
  omitting the UID violates REQUIRED, and the enumeration form is rejected.

### C-09 — Query `Object Groups` (2.1-only) is accepted under 3.0
* Severity: **Low** · Versions: 3.0 · Spec: 3.0 §6.1.47 / 2.1 §6.1.40 Query request; `versiondiff.txt` (Object Groups only in 2.1)
* Evidence: `kmipkit_client_batch_item_query(..., has_object_groups, object_groups, ...)` (`kmipkit.h:2711`). The tag gate puts
  0x420166 in the "since 2.1" span (`version_gate.rs:157`), so 2.0 is rejected correctly, but 3.0 is not.
  `validate_batch` only checks the Credential Information query function (`execute.rs:8372-8379`).
  **Needs confirmation** against the core reviewers.

### C-10 — Revoke always requires a Revocation Reason (optional in 3.0); reason ownership is inconsistent
* Severity: **Low** (spec), **Medium** (ownership pitfall) · Versions: 3.0 (spec part); all (ownership)
* Evidence:
  * `kmipkit_revoke_builder_create(uint32_t reason, ...)` (`kmipkit.h:4192`) and `kmipkit_revoke_request_create(..., kmipkit_revocation_reason_t *reason, ...)`
    (`kmipkit.h:3824`) cannot omit the reason. The core also requires it (`crates/kmipkit-protocol/src/revoke.rs:67,75`).
  * `kmipkit_revoke_request_create` **consumes** the `reason` handle (`owned_payload` at `crates/kmipkit-ffi/src/extension_registry.rs:7511-7512`;
    documented only in the Rust doc comment at line 7498, not in the header).
  * `kmipkit_client_revoke_by_id_v1` takes the same `kmipkit_revocation_reason_t *` but only **borrows** it
    (`reference_handle` at `crates/kmipkit-ffi/src/extension_registry/client_abi/fluent.rs:1181`).
  * Identical C signatures with opposite ownership invite leaks or stale-handle errors. The handle registry makes a double release
    safe (`consume_owner`, `extension_registry.rs:1501-1511`), so this is not memory-unsafe.

### C-11 — C2S Set Endpoint Role exposes a non-spec `Vendor Identification` request/response field (inherited)
* Severity: **Low** · Versions: all · Spec: 2.1 Table 349 Set Endpoint Role Request Payload has only Endpoint Role (`baseline/2.1.txt:46729`); same in 2.0 and 3.0
* Evidence: `kmipkit.h:4516-4517`, `kmipkit.h:4588-4589`. The FFI emits it (`crates/kmipkit-ffi/src/extension_registry/client_abi.rs:3094-3103`)
  through core `SetEndpointRoleRequest::with_vendor_identification` (`crates/kmipkit-protocol/src/set_endpoint_role.rs:19,96,140`, tag 0x42009D).
  The S2C handler v5 also carries it (`kmipkit.h` `handler_v5.handle_set_endpoint_role`).

### C-12 — Many spec structures are reachable only as hand-built generic TTLV
* Severity: **Medium** (ergonomics) · Versions: all
* Evidence (all in `kmipkit.h`):
  * **Attributes / Protection Storage Masks:** `kmipkit_ttlv_structure_t *` in create (2500), create_key_pair (2520), certify (2488), rekey (2737),
    rekey_key_pair (2742), recertify (2726), create_split_key (2524), join_split_key (2634), import (2623), derive_key (2565), register (3822 area).
    The 3.0 constructors take the typed `kmipkit_attribute_set_t` instead (2508, 2516, 2532, 2548), which is inconsistent within one header.
  * **Cryptographic Parameters:** TTLV structure in encrypt/decrypt/sign/mac/hash (2552-3192). A typed `kmipkit_cryptographic_parameters_t`
    exists but is only accepted by the crypto builder and the 3.0 builders.
  * **Key Wrapping Specification:** get/export (2587, 2598). There is no typed helper; `key_wrapping_data_from_fields` is for Key Wrapping Data.
  * **Derivation Parameters, Usage Limits, Rights:** login/delegated_login (2556, 2647).
  * **Ticket:** logout (2651). Login returns a typed ticket (type + bytes), but Logout requires it re-wrapped into TTLV.
  * **Constraints / Defaults Information:** 3180, 3184.
  * **Deactivation Reason:** `kmipkit_fluent.h` `set_deactivation_reason(kmipkit_ttlv_structure_t*)`.
  * **PKCS#11 Function / Interface / Input Parameters:** 2688.
* The responses for Get Constraints, Interop, Log, Set Constraints and Set Defaults are only available through `*_ttlv` accessors (`kmipkit.h:2879, 2915, 2945, 3118, 3123`).
  The same holds for PKCS#11 Function/Interface/Output/Return Code (`kmipkit.h:3028` ff.), the Query response (generic iterator `kmipkit.h:3037`),
  the Poll original-operation payload and the Query Asynchronous Requests list (`async_operation_outcome_response_payload_ttlv`).

### C-13 — Create Credential `_from_fields`: non-spec `object_type_raw` argument and unrecorded error returns
* Severity: **Low** · Versions: 3.0 · Spec: 3.0 §6.1.9 Table 277 (Credential Type, Attributes, credential object; there is no Object Type field)
* Evidence: `kmipkit.h:2508`. In `crates/kmipkit-ffi/src/extension_registry/client_abi.rs:2988-3010` the `object_type_raw` value is used only
  to discriminate the object item. The two validation failures `return ERROR_INVALID_INPUT;` (lines 3006, 3009) bypass `record_ffi_error`,
  unlike the rest of the ABI, so `kmipkit_last_error_get` will not reflect them.

### C-14 — No per-request or per-batch protocol-version (or encoding) override in C; version and type inconsistencies in the gate API
* Severity: **Medium** · Versions: all
* Evidence:
  * `kmipkit_request_options_v1_t` (`kmipkit.h:1803-1810`) carries only timeouts. `request_options_from_v1` maps only timeouts
    (`crates/kmipkit-ffi/src/extension_registry/client_abi.rs:802-819`), although core `RequestOptions` has `protocol_version` and `wire_encoding`
    (`crates/kmipkit-transport/src/config.rs:725-739`).
  * There is no `kmipkit_client_batch_*` setter for the core `ClientBatch::with_protocol_version` (`crates/kmipkit-client/src/execute.rs:1645,1687`).
    The only selector is `kmipkit_client_configuration_with_protocol_version` (`kmipkit.h:3243`; FFI `extension_registry.rs:4315-4338`), which
    accepts any `int32` pair and defers validation to execute time (`is_catalogued`, `crates/kmipkit-protocol/src/message/version.rs:50-52`).
  * The default is 2.1 (`crates/kmipkit-client/src/extension_registry.rs:314`).
  * No `KMIPKIT_PROTOCOL_VERSION_*` constants exist.
  * Version-gate prototypes mix `int32_t` (`kmipkit.h:4497-4498`) and `uint32_t` (`4592-4594`) for major/minor.
  * Encoding override exists only in the oddly named `kmipkit_client_execute_with_options(..., int32_t encoding_override, ...)` (`kmipkit.h:3341`),
    while `kmipkit_client_execute_with_options_v1` (`3321`) takes the options struct.
* Consequence: a C application that talks to mixed 2.x/3.0 servers needs one client per version, and per-operation 3.0 routes on a 2.1 client fail
  locally (this is correct gating, but it has no override).

### C-15 — S2C Query typed reply covers only 4 of 11 response fields
* Severity: **Low** · Versions: all · Spec: §6.2.x Query response (Operation … Client Registration Method)
* Evidence: `kmipkit_s2c_capabilities_v1_t`/`_v2_t` (`kmipkit.h:1931-1943` and the `_v2` struct) hold operations, object types, vendor id,
  extension tags and Extension Information. Server Information, Attestation Type, RNG Parameters, Profile/Validation/Capability Information
  and Client Registration Method require hand-building TTLV through `kmipkit_s2c_build_response_ttlv` (`kmipkit.h:4505`).
  The `uint32_t query_function_flags` bitmask (`client_abi.rs:11721`) cannot represent extension Query Function values.

### C-16 — Unique Identifier record cannot represent 3.0 `Reference` / `Name Reference` encodings
* Severity: **Medium** · Versions: 3.0 · Spec: 3.0 §4.68 ("When a Unique Identifier is used to refer to a managed object … encoding should be
  Reference (or Name Reference)", `baseline/3.0.txt:38146-38170`); Encryption Key Information UID type "Reference or Name Reference or
  Unique Identifier Enumeration or Integer" (`baseline/3.0.txt:8852`)
* Evidence: `kmipkit_unique_identifier_kind_t` has TEXT_STRING, ENUMERATION, INTEGER and IDENTIFIER only (`kmipkit.h:80-84`).
  The FFI mapping rejects anything else (`crates/kmipkit-ffi/src/extension_registry.rs:5281-5309`), and the core enum mirrors this
  (`crates/kmipkit-protocol/src/create.rs:75-84`). The TTLV item types REFERENCE and NAME_REFERENCE exist (`kmipkit.h:76-77`), but no typed
  request can use them. **Needs confirmation:** behaviour when a 3.0 server *returns* Reference-typed UIDs through the typed response accessors.

### C-17 — Header/export drift and test-hook export
* Severity: **Low** · Versions: n/a
* Evidence:
  * `kmipkit_ttlv_value_view_copy_bytes` is exported (`crates/kmipkit-ffi/src/extension_registry.rs:11149`) but declared in no header.
  * `kmipkit_test_client_batch_item_encoded_operation` is exported under `feature = "coverage-c-consumer"` (`client_abi.rs:1157-1159`). Acceptable,
    but it ships in the shared library if that feature is enabled.

### C-18 — KMIP 3.0 C fluent consumer test is never built or run
* Severity: **Medium** (verification gap) · Versions: 3.0
* Evidence: `bindings/c/tests/fluent_kmip30_consumer.c` (410 lines, with its own `kmip30_fluent_test_api.h`, which says "Temporary consumer declarations")
  is listed neither in `crates/kmipkit-ffi/build.rs:14-105` nor in `bindings/c/CMakeLists.txt`. The 3.0 HL C API (`kmipkit_fluent.h:39-71`) therefore
  has no compiled C consumer in CI. Most other `tests/*.c` files are compiled only via `build.rs`. The CMake package builds 3 tests, and the
  coverage consumer only behind an `OFF` option (`CMakeLists.txt:32-46`).

### C-19 — API ergonomics, naming and ABI-suffix inconsistencies
* Severity: **Low/Info** · Versions: all
* Evidence (all in `kmipkit.h` unless noted):
  * **Builders split across headers:** Create/Ping/3.0 builders are in `kmipkit_fluent.h`; Locate/Revoke/CreateKeyPair/SymmetricKey/attribute/crypto builders are in `kmipkit.h`.
  * **`execute` vs `execute_one` vs `execute_v1`:** `kmipkit_create_builder_execute_one_v1` and `kmipkit_symmetric_key_builder_execute_one_v1` exist only for 2 builders (`kmipkit_fluent.h:90-95`).
  * **Missing `_v1` suffix:** `kmipkit_client_set_endpoint_role` (4588) has none, while its options sibling is `_with_options_v1`.
    `kmipkit_client_ping_v1` (`kmipkit_fluent.h:112`) has no `_with_options` variant.
  * **Versioned symbol families coexist:** `server_request_dispatcher_dispatch_v1..v6` with handler structs v1..v6 (4566-4571), `incoming_server_batch_item_put`/`_put_v2`,
    `s2c_discover_versions_negotiate`/`_v2`, `metadata_v1`/`_v2`, `cryptographic_parameters_from_fields_v1`/`_v2`, `s2c_query_respond_with_capabilities_v1`/`_v2`.
    All of these coexist in a 1.0 header with no deprecation marking.
  * **Immutable-style and mutable builders are mixed:** `query_async_requests_request_with_*` and `register_request_with_*` return new handles
    (the latter "consumes" the input, `kmipkit.h:3816-3818`), while `*_builder_set_*` mutates in place.
  * **Inconsistent batch-item constructor sources:** some take typed handles (`kmipkit_revoke_request_t`, `kmipkit_register_request_t`), others take
    positional `has_*`/value pairs with up to 11 arguments (e.g. `create_split_key` 2524, `rekey_key_pair` 2742).
  * **Requirement-ID noise:** most prototypes are preceded by long requirement-ID comment lines (e.g. `kmipkit.h:2457`, `2633`).
    Prose docs cite "KMIP 2.1 §…" only and do not state 2.0/3.0 applicability per function.
  * **Version-dependent batch rules are undocumented in the header:** 2.x multi-item batches require
    `kmipkit_client_batch_item_with_unique_batch_item_id` on every item, while 3.0 rejects it
    (`crates/kmipkit-client/src/execute.rs:8380-8387`). `kmipkit_client_batch_set_order_option` (`kmipkit.h:3231`) is rejected locally under 3.0
    (`crates/kmipkit-protocol/src/message/validation.rs:468-476`).
  * **Inconsistent required/optional UID handling:** `kmipkit_client_get_by_id_v1` etc. require a UID
    (`required_lifecycle_identifier`, `fluent.rs:1180`), while the batch-item equivalents allow NULL.
  * **Ephemeral cannot be set:** no Request Batch Item `Ephemeral` setter exists (also absent from the core `ClientBatchItem`), although
    `request_batch_item_view_ephemeral*` readers exist (4488-4490).
  * **Header fields not settable:** Request Header Server Correlation Value and Attestation Type cannot be set from C, and Attestation Capable Indicator is always sent true
    (core `execute.rs:9099-9102`, `8906-8910`).

### C-20 — KMIP 3.0 Unique Identifier enumeration value 0x12 "Re-Provision" missing (inherited)
* Severity: **Low** · Versions: 3.0 · Spec: 3.0 §11.60 Table 607 (`baseline/3.0.txt:117700-117812`: … 0x11 Re-key Key Pair Public Key,
  **0x12 Re-Provision**, 0x13 Create User, 0x14 Create Group, 0x15 Create Credential)
* Evidence: the header defines `KMIPKIT_ENUMERATION_UNIQUE_IDENTIFIER_*` 1..0x11 (`kmipkit.h:750-766`) and `KMIPKIT_V3_0_UNIQUE_IDENTIFIER_*`
  0x13..0x15 only (`kmipkit.h:885-887`). The core generated table is also missing it (`crates/kmipkit-protocol/src/named_values_generated.rs:4440-4444`).

---

## 3. Version handling summary (item 3)

* **Version selection:** `kmipkit_client_configuration_with_protocol_version(cfg, major, minor, &out)` → `kmipkit_client_create`. The default is 2.1.
  There is no per-batch or per-request override (C-14).
* **Operation gating:** done in the core `resolve_and_gate_version` (`crates/kmipkit-client/src/execute.rs:8327-8356`) using `VersionGate::validate_operation`.
  * 3.0-only ops (0x3C..0x42) are rejected on 2.x clients.
  * 2.1 ops (0x36..0x3B) are rejected on 2.0 clients.
  * The 3.0 fluent helpers explicitly rely on this ("The 2.1 default is retained and rejects this 3.0 route before transport",
    `crates/kmipkit-ffi/src/extension_registry/client_abi/fluent_kmip30.rs:440-441`).
* **Field and tag gating:** done in `validate_request_message_version_tags` (`execute.rs:8540-8582`).
  * It rejects 3.0-introduced tags under 2.x and 3.0-reserved tags (Object Group Member, Name/Link sub-tags) under 3.0.
  * It does **not** cover semantic changes in which the same tag stays allocated: C-06 (Re-key Key Pair UID), C-07 (UID REQUIRED),
    C-09 (Query Object Groups) and C-10 (Revoke reason optional).
* **3.0 message header:**
  * Batch Count is omitted when major ≥ 3 (`execute.rs:8929-8937`).
  * Unique Batch Item ID is rejected in 3.0 (`execute.rs:8380-8382`).
  * Batch Order Option is rejected by `RequestMessage` validation (`message/validation.rs:468-476`).
  * The response side reads `response_header_view_batch_count`/`wire_batch_count` (`kmipkit_response_header_view_*`).
  * Response header fields beyond Protocol Version, Time Stamp and Batch Count (Nonce, Server Hashed Password, Attestation Type,
    correlation values) are available only through `kmipkit_client_batch_item_response_header_ttlv` (`kmipkit.h:2901`).
* **Probing API:** C callers can query `kmipkit_version_gate_validate_operation/_tag/_operation_span/_tag_span` before building a request (`kmipkit.h:4497-4498, 4592-4594`).

## 4. API level summary (item 4)

| Level | Operations |
|---|---|
| High-level builder / one-call helper | Activate, Add Attribute, Archive, Cancel, Create, Create Credential, Create Group, Create Key Pair, Create User, Deactivate, Decapsulate, Decrypt, Delete Attribute, Destroy, Encapsulate, Encrypt, Get (UID-only), Get Attributes, Get Attribute List, Hash, Locate, MAC, MAC Verify, Obliterate, Ping, Poll, Process, Query Async Requests, Recover, Revoke, Set Attribute, Set Endpoint Role, Sign, Signature Verify (34) |
| Low-level typed constructor only | Adjust Attribute, Certify, Check, Create Split Key, Delegated Login, Derive Key, Discover Versions, Export, Get Constraints, Get Usage Allocation, Import, Interop, Join Split Key, Log, Login, Logout, Modify Attribute, Obtain Lease, PKCS#11, Query, Register, Re-certify, Re-key, Re-key Key Pair, Re-Provision, RNG Retrieve, RNG Seed, Set Constraints, Set Defaults, Validate (30) |
| Additional generic-TTLV route | Create Credential, Create Group, Create User, Deactivate, Decapsulate, Encapsulate, Obliterate (opt-in 3.0 draft payload routes, "does not validate operation-specific schema", e.g. `kmipkit.h:2501-2503`) |
| Missing | none |

**Rust parity of fluent builders:** `crates/kmipkit-client/src/fluent.rs` has builders that C lacks for Activate, Adjust Attribute, Archive, Check, Create Split Key,
Derive Key, Destroy, Discover Versions, Get, Get Attributes, Get Attribute List, Get Constraints, Get Usage Allocation, Modify Attribute, Obtain Lease,
Query, Re-certify, Recover, Register, Re-key, Re-key Key Pair, RNG Retrieve and RNG Seed. Some are partly offset by `kmipkit_client_*_by_id_v1` one-call helpers.

## 5. Enumeration / constant values (item 5)

* **Operation:** `KMIPKIT_ENUMERATION_OPERATION_*` (`kmipkit.h:444-502`) holds the 59 values 0x01..0x3B. All match 2.0 Table/2.1 Table/3.0 Table 583.
  * **PKCS#11 = 51 (0x33) is present** (`kmipkit.h:481`).
  * `KMIPKIT_V2_1_OPERATION_*` (`789-794`) duplicates 0x36..0x3B.
  * `KMIPKIT_V3_0_OPERATION_*` (`860-866`) define Create Group 0x3C, Obliterate 0x3D, Create User 0x3E, Create Credential 0x3F, Deactivate 0x40,
    Encapsulate 0x41 and Decapsulate 0x42. All are correct, and there are no KEM Encrypt/Decrypt constants. The C ABI does **not** inherit the core `OperationCode` bug.
  * The base `ENUMERATION_OPERATION_*` block includes the 2.1-only codes without a 2.0 marker. A 2.0 user must consult `kmipkit_version_gate_operation_span` (Info).
* **Scripted §11 comparison** (all enumerations parsed from the 2.0/2.1/3.0 text against `ENUMERATION_*` ∪ `V2_1_*` ∪ `V3_0_*`):
  * Values: no wrong values. Object Type 3.0 (0x0B..0x10), Credential Type (7 Password, 8 Certificate) and Query Function 3.0 (0x0F Credential Information)
    are all verified.
  * Differences found: only "(Reserved)" rows, plus C-20 (UID enum 0x12 Re-Provision missing in 3.0).
  * One reported Validation Type difference was a parser artefact. It was manually confirmed correct: values 1..5 vs `baseline/3.0.txt` Table 614.
* **Version namespaces:** there is no `KMIPKIT_V2_0_*` namespace. Values removed or reserved in 3.0 (e.g. Name Type, Link sub-tags) are not marked in the header (Info).

## 6. Parity gaps vs Rust core (item 6)

| Rust core capability | C status |
|---|---|
| `CreateKeyPairRequest::with_seed` / fluent `seed` | missing (C-03) |
| `LocateRequest::with_object_class_mask` / fluent `object_class_mask` | missing (C-04) |
| `DiscoverVersionsRequest::with_versions` / fluent `protocol_versions` | missing (C-05) |
| `RequestOptions::with_protocol_version` / `with_wire_encoding` | missing; only a separate `encoding_override` entry point (C-14) |
| `ClientBatch::with_protocol_version` / `force_kmip_version` | missing (C-14) |
| 23 additional fluent builders | missing (section 4) |
| Typed responses for Get Constraints, Query (typed struct), Query Async Requests list, PKCS#11 fields | TTLV only (C-12) |
| Core defects mirrored in C | Re-key Key Pair 3.0 tag (C-06), text-only UID for attribute ops (C-08), Revoke reason mandatory (C-10), non-spec Set Endpoint Role Vendor Identification (C-11), missing Reference/Name Reference UID kinds (C-16), UID enum 0x12 (C-20) |
