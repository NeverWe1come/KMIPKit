# KMIPKit Python binding review (bindings/python) — KMIP 2.0 / 2.1 / 3.0 and Rust-core parity

Scope: `bindings/python/src/kmipkit/**` (CFFI wrappers, `fluent.pyi`, README, tests), cross-checked against
`bindings/c/include/*.h`, `crates/kmipkit-ffi`, `crates/kmipkit-client` (fluent.rs, execute.rs), `crates/kmipkit-protocol`
and the normative baseline (`baseline/payloads.json`, `versiondiff.txt`, `msgdiff.txt`, spec text).
Commit f19bdd6, read-only. Paths below are relative to the repository root; `py/` = `bindings/python/src/kmipkit/`.

## 0. Method and ABI-symbol check

* Extracted every `lib.kmipkit_*` / `_client_lib.kmipkit_*` reference in `py/` (508 symbols) and every function declared in the
  private CFFI `cdef` (`py/_client_ffi.py`, 644 symbols) and compared with `bindings/c/include/*.h` (894 symbols) and the
  `#[no_mangle]`/macro-generated exports in `crates/kmipkit-ffi/src`.
* Result: **no Python wrapper calls a symbol missing from the Rust FFI crate.** Only one symbol is absent from the public C
  header: `kmipkit_ttlv_value_view_copy_bytes` (finding PY-L-08). The 33 "missing in Rust grep" hits were all macro-generated
  (`managed_object_constructor!`, `client_abi/fluent.rs` re-exports) and were verified present.
* All `kmipkit_client_batch_item_*` builders and all `kmipkit_client_batch_item_response_*` accessors declared in the C header are
  consumed by Python (no unused C typed-route).

## 1. Coverage matrix (64 C2S + 5 S2C operations)

Legend — **Build**: Python API that builds the request item (function in `py/extensions.py` unless stated; fluent = `py/fluent.py`
`Request.*`). **Fields**: all spec request fields settable (per version). **Parse**: typed response accessor
(`BatchItemResult.*` in `py/client.py` unless stated). **Level**: F = fluent builder, T = typed function only, G = generic TTLV
only, M = missing. **Ver**: versions in which the Rust core version gate (`VersionGate::validate_operation`,
`crates/kmipkit-client/src/execute.rs:8084/8345`) lets the request be sent.

| # | Op (code) | Build | Fields | Parse | Level | Ver |
|---|---|---|---|---|---|---|
| 1 | Create (0x01) | `client_batch_item_create`, fluent `create()`/`create_symmetric_key()` | Yes | `create_object_type`, `unique_identifier` | F | 2.0/2.1/3.0 |
| 2 | Create Key Pair (0x02) | `client_batch_item_create_key_pair`, fluent `create_key_pair()` | **No — 3.0 `Seed` missing** (PY-M-02); fluent lacks the 3 PSM fields | private/public UID | F (partial) | all |
| 3 | Register (0x03) | `RegisterRequest` + `client_batch_item_register`, fluent `register()` | Yes | `register_response.unique_identifier` | F | all |
| 4 | Re-key (0x04) | `client_batch_item_rekey`, fluent `rekey()` | Yes | `rekey_response` | F | all |
| 5 | Derive Key (0x05) | `client_batch_item_derive_key` | Yes | `derive_key_response` | T | all |
| 6 | Certify (0x06) | `client_batch_item_certify` | Yes | `certify_response` | T | all |
| 7 | Re-certify (0x07) | `client_batch_item_recertify`, fluent `recertify()` | Yes | `recertify_response` | F | all |
| 8 | Locate (0x08) | `client_batch_item_locate`, fluent `locate()` | **No — 3.0 `Object Class Mask` missing; only 2.x `Object Group Member`** (PY-M-03) | `locate_response()` (located_items, UIDs) | F (partial) | all |
| 9 | Check (0x09) | `client_batch_item_check` | Yes | `check_response` (all 4 fields) | T | all |
| 10 | Get (0x0A) | `client_batch_item_get`, fluent `get_request()` (full) / `get()` (UID only) | Yes | `get_response()` | F | all |
| 11 | Get Attributes (0x0B) | `client_batch_item_get_attributes`, fluent `get_attributes()` | Yes | `get_attributes_response` | F | all |
| 12 | Get Attribute List (0x0C) | `client_batch_item_get_attribute_list`, fluent | Yes | `get_attribute_list_response` | F | all |
| 13 | Add Attribute (0x0D) | `client_batch_item_add_attribute`, fluent `add_attribute()` | Yes | `add_attribute_response` | F | all |
| 14 | Modify Attribute (0x0E) | `client_batch_item_modify_attribute` | Yes | `modify_attribute_response` | T | all |
| 15 | Delete Attribute (0x0F) | `client_batch_item_delete_attribute`, fluent | Yes | `delete_attribute_response` | F | all |
| 16 | Obtain Lease (0x10) | `client_batch_item_obtain_lease` | Yes | `obtain_lease_response` (UID, lease time, last change) | T | all |
| 17 | Get Usage Allocation (0x11) | `client_batch_item_get_usage_allocation` | Yes | `get_usage_allocation_response` | T | all |
| 18 | Activate (0x12) | `client_batch_item_activate`, fluent `activate()` | Yes (UID optional, see PY-M-07 for 3.0) | `activate_response` | F | all |
| 19 | Revoke (0x13) | `RevokeRequest` + `client_batch_item_revoke`, fluent `revoke()` | **3.0: Revocation Reason cannot be omitted** (PY-L-01) | `revoke_response` | F | all |
| 20 | Destroy (0x14) | `client_batch_item_destroy`, fluent `destroy()` (generic `Operation`) | Yes | `destroy_response` | F | all |
| 21 | Archive (0x15) | `client_batch_item_archive`, fluent `archive()` | Yes | `archive_response` | F | all |
| 22 | Recover (0x16) | `client_batch_item_recover`, fluent `recover()` | Yes | `recover_response` | F | all |
| 23 | Validate (0x17) | `client_batch_item_validate` | Yes | `validate_response` | T | all |
| 24 | Query (0x18) | `client_batch_item_query(functions, object_groups)` | Yes (2.1 Object Groups; not version-gated, PY-L-05) | `typed_query_response()` — **no Credential Information (3.0)** (PY-M-04) | T | all |
| 25 | Cancel (0x19) | `CancelRequest` + `client_batch_item_cancel_from_request`, `Client.execute_cancel` | Yes | `AsyncCancelResponse.cancellation_result` + echo | T | all |
| 26 | Poll (0x1A) | `PollRequest` + `client_batch_item_poll_from_request`, `Client.execute_poll` | Yes | `AsyncPollResponse`: `is_pending` + raw TTLV only (original op response not re-typed) | T (resp G) | all |
| 27 | Re-key Key Pair (0x1D) | `client_batch_item_rekey_key_pair`, fluent `rekey_key_pair()` | 2.x Yes; **3.0 field is `Unique Identifier` but only Private Key UID tag is encoded** (PY-M-05) | `rekey_key_pair_response` | F | all |
| 28 | Discover Versions (0x1E) | `client_batch_item_discover_versions()` | **No — Protocol Version list cannot be supplied** (PY-M-01) | `supported_versions` | T (no-arg) | all |
| 29 | Encrypt (0x1F) | `client_batch_item_encrypt`, fluent `encrypt()` | Yes | `encrypt_response` (all 5) | F | all |
| 30 | Decrypt (0x20) | `client_batch_item_decrypt`, fluent `decrypt()` | Yes | `decrypt_response` | F | all |
| 31 | Sign (0x21) | `client_batch_item_sign`, fluent `sign()` | Yes | `sign_response` | F | all |
| 32 | Signature Verify (0x22) | `client_batch_item_signature_verify`, fluent | Yes | `signature_verify_response` (validity, data, corr.) | F | all |
| 33 | MAC (0x23) | `client_batch_item_mac`, fluent `mac()` | Yes | `mac_response` | F | all |
| 34 | MAC Verify (0x24) | `client_batch_item_mac_verify`, fluent | Yes | `mac_verify_response` | F | all |
| 35 | RNG Retrieve (0x25) | `client_batch_item_rng_retrieve` | Yes | `rng_retrieve_response()` | T | all |
| 36 | RNG Seed (0x26) | `client_batch_item_rng_seed` | Yes | `rng_seed_response()` | T | all |
| 37 | Hash (0x27) | `client_batch_item_hash`, fluent `hash()` | Yes | `hash_response` | F | all |
| 38 | Create Split Key (0x28) | `client_batch_item_create_split_key`, fluent `create_split_key()` | Yes | `split_key_unique_identifiers` | F | all |
| 39 | Join Split Key (0x29) | `client_batch_item_join_split_key` | Yes | `join_split_key_response` | T | all |
| 40 | Import (0x2A) | `client_batch_item_import` | Yes | `import_response` | T | all |
| 41 | Export (0x2B) | `client_batch_item_export` | Yes | `export_response` (type, UID, attrs, object) | T | all |
| 42 | Log (0x2C) | `client_batch_item_log` | Yes | `log_response` (empty) | T | all |
| 43 | Login (0x2D) | `client_batch_item_login` | Yes | `login_response` (ticket) | T | all |
| 44 | Logout (0x2E) | `client_batch_item_logout` | Yes | `logout_response` (bool) | T | all |
| 45 | Delegated Login (0x2F) | `client_batch_item_delegated_login` | Yes | `delegated_login_response` | T | all |
| 46 | Adjust Attribute (0x30) | `client_batch_item_adjust_attribute` | Yes | `adjust_attribute_response` | T | all |
| 47 | Set Attribute (0x31) | `client_batch_item_set_attribute`, fluent `set_attribute()` | Yes | `set_attribute_response` | F | all |
| 48 | Set Endpoint Role (0x32, C2S) | `client_batch_item_set_endpoint_role`, `Client.set_endpoint_role` | Yes (+ non-standard Vendor Identification, PY-L-04) | `set_endpoint_role_response` | T | all |
| 49 | PKCS#11 (0x33) | `client_batch_item_pkcs11` | Yes | `pkcs11_response` (all 5) | T | all |
| 50 | Interop (0x34) | `client_batch_item_interop` | Yes | `interop_response` (empty) | T | all |
| 51 | Re-Provision (0x35) | `client_batch_item_reprovision` | Yes | `reprovision_response` | T | all |
| 52 | Set Defaults (0x36) | `client_batch_item_set_defaults` | Yes | `set_defaults_response` (empty) | T | 2.1/3.0 |
| 53 | Set Constraints (0x37) | `client_batch_item_set_constraints` | Yes | `set_constraints_response` (empty) | T | 2.1/3.0 |
| 54 | Get Constraints (0x38) | `client_batch_item_get_constraints` | Yes | `get_constraints_response.response_ttlv` (Constraints only as raw TTLV) | T (resp G) | 2.1/3.0 |
| 55 | Query Asynchronous Requests (0x39) | `QueryAsyncRequestsRequest` + `..._from_request` | Yes | `AsyncQueryAsyncRequestsResponse`: `is_pending` + raw only | T (resp G) | 2.1/3.0 |
| 56 | Process (0x3A) | `ProcessRequest` + `..._from_request`, `Client.execute_process` | Yes | `AsyncProcessResponse` (`is_pending`, member count, raw) | T (resp G) | 2.1/3.0 |
| 57 | Ping (0x3B) | `client_batch_item_ping`, fluent `ping()` | Yes (empty) | `ping_response` | F | 2.1/3.0 |
| 58 | Create Group (0x3C) | `client_batch_item_create_group[_from_attributes]`, fluent `create_group()` | Yes | `create_group_response`, `kmip30_identifier` | F | 3.0 |
| 59 | Obliterate (0x3D) | `client_batch_item_obliterate[_from_identifier]`, fluent | Yes | `obliterate_response` (bool) | F | 3.0 |
| 60 | Create User (0x3E) | `client_batch_item_create_user[_from_attributes]`, fluent | Yes | `create_user_response` | F | 3.0 |
| 61 | Create Credential (0x3F) | `client_batch_item_create_credential[_from_fields]`, fluent + `CreateCredentialObject` (5 alternatives) | Yes | `create_credential_response` | F | 3.0 |
| 62 | Deactivate (0x40) | `client_batch_item_deactivate[_from_fields]`, fluent | Yes | `deactivate_response` | F | 3.0 |
| 63 | Encapsulate (0x41) | `client_batch_item_encapsulate[_from_fields]`, fluent | Yes | `encapsulate_response` (UID, Data) | F | 3.0 |
| 64 | Decapsulate (0x42) | `client_batch_item_decapsulate[_from_fields]`, fluent | Yes | `decapsulate_response` | F | 3.0 |
| S1 | S2C Discover Versions | `ServerRequestHandler.handle_discover_versions`, `IncomingServerBatch.discover_versions_item` (`py/server_to_client.py:323,1104`) | Yes | handler returns version list | T (handler) | all |
| S2 | S2C Notify | `handle_notify(uid, attributes_ttlv, deleted_references_ttlv)`; `notify_item()` returns UID only | Partly (raw TTLV bytes for Attributes / Attribute Reference) | n/a (no payload) | T/G | all |
| S3 | S2C Put | `handle_put(PutItemDetails)`, `put_item()` | Yes (function, UID, replaced UID, object, attributes) | n/a | T | all |
| S4 | S2C Query | `handle_query(query_function_flags)` → `S2cCapabilities` | **Response: only Operation, Object Type, Vendor Identification, Extension Information** (PY-M-08) | — | T (partial) | all |
| S5 | S2C Set Endpoint Role | `handle_set_endpoint_role`, `set_endpoint_role_item()` | Yes | `S2cEndpointRoleResponse` | T | all |

Totals: 64/64 C2S operations have a working typed request builder whose C symbol exists; 34 have a fluent builder
(`Request.*`), 30 are typed-function only; none are generic-only or missing. 5/5 S2C operations have a handler path.
Field gaps: Discover Versions (request), Create Key Pair (3.0 Seed), Locate (3.0 Object Class Mask), Revoke (3.0 optional reason),
Re-key Key Pair (3.0 tag), Query response (3.0 Credential Information), S2C Query response.

## 2. Findings

### High

**PY-H-01 — README quick example does not match the API (all versions).** Spec ref: n/a (documentation).
Evidence: `bindings/python/README.md:11-32`; `py/__init__.py:10-34` (no top-level `Client`, `ClientConfiguration`,
`TransportConfiguration`, `WireEncoding`); `py/client.py:1080` (class is `TransportConfig`, no `raw_tls` builder);
`py/client.py:3411-3420` (`Client.create_symmetric_key(limits, *, algorithm, length, usage_mask, ...)` returns `BatchResult`, not a
builder); `py/client.py:3502` (`activate_by_id`, there is no `Client.activate`); `py/protocol.py:1-20` (no `KeyUsage` /
`CryptographicAlgorithm` exports; `KeyUsage` lives in `py/key_usage.py:8`). Every line of the only usage example would raise
`ImportError`/`AttributeError`; `ClientConfiguration.defaults()` and the `Client(cfg, transport)` constructor also do not exist
(construction is `Client.create(...)`, `py/client.py:3567`).

### Medium

**PY-M-01 — Discover Versions request cannot carry Protocol Version list (2.0/2.1/3.0).** Spec: §6.1.x Discover Versions
request "Protocol Version (No, MAY be repeated)". Evidence: `py/extensions.py:1811` `client_batch_item_discover_versions()` takes no
argument; C ABI `bindings/c/include/kmipkit.h:2571` likewise. Rust core supports it:
`crates/kmipkit-client/src/fluent.rs:6626-6648` (`DiscoverVersionsBuilder::protocol_versions`). Python clients can only send the
empty form, so version negotiation (server returning the intersection) is impossible. Parity gap.

**PY-M-02 — Create Key Pair `Seed` (3.0) not settable.** Spec: 3.0 §6.1 Create Key Pair request "Seed (No)" (versiondiff.txt).
Evidence: `py/extensions.py:2568` (six fields only), C ABI `kmipkit.h:2520`; fluent `py/fluent.py:2055-2246` has no seed and no
protection-storage-mask setters. Core supports it: `crates/kmipkit-protocol/src/create_key_pair.rs:115` `with_seed`,
`crates/kmipkit-client/src/fluent.rs:3675` `seed()`. Parity gap.

**PY-M-03 — Locate 3.0 `Object Class Mask` not exposed; 2.x `Object Group Member` always used.** Spec: 3.0 Locate request
replaces Object Group Member by Object Class Mask (versiondiff.txt; §12.2 Table 616). Evidence: `py/extensions.py:3724`
(`object_group_member` kw only), `py/fluent.py:504`, C ABI `kmipkit.h:2639`. Core supports it:
`crates/kmipkit-protocol/src/locate.rs:162` `with_object_class_mask`, `crates/kmipkit-client/src/fluent.rs:5565`. Python 3.0 users
cannot search System objects (default "only User Objects"), and the generated constants `V3_0_OBJECT_CLASS_MASK_*`
(`py/protocol_values.py:3957-3958`) are unusable. Parity gap.

**PY-M-04 — Query response `Credential Information` (3.0) not typed.** Spec: 3.0 Query response "Credential Information (Yes, if
Query Credential Information)". Evidence: `py/client.py:1845-1961` `QueryResponse` has accessors for the 14 2.x fields only;
`py/protocol_values.py:4089` defines the tag and `:3999` the 3.0 Query Function, but data is only reachable via
`unknown_items()`/`raw_view()`. Core has the same gap (no accessor in `crates/kmipkit-protocol/src/query.rs`), so this is a spec gap
in both.

**PY-M-05 — Re-key Key Pair 3.0 field rename not handled.** Spec: 3.0 Re-key Key Pair request "Unique Identifier (Yes)" replaces
2.x "Private Key Unique Identifier (No)". Evidence: `py/extensions.py:2829` / `py/fluent.py:3213` only offer
`private_key_unique_identifier`; core always encodes tag 0x420066 (`crates/kmipkit-protocol/src/rekey_key_pair.rs:17`). Under 3.0
the request carries the 2.x tag. Needs confirmation of the exact 3.0 wire tag (table name changed; spec text treats it as Unique
Identifier). Core issue inherited by Python.

**PY-M-06 — Python `EphemeralMode` names contradict KMIP 3.0 §11.21 Table 564.** Spec: 3.0 Ephemeral Enumeration Data=0x01,
Empty=0x02, Unique Identifier=0x03. Evidence: `py/protocol_values.py:4183-4201` define `NO`, `IMMEDIATE`, `RETAIN_ON_FAILURE`
("No", "Immediate", "Retain on Failure"); re-exported in `py/protocol.py:20,278`. Numeric values coincide but the semantics/names are
wrong (copied from the core `crates/kmipkit-protocol/src/enums.rs:823-838`, which at least adds a `UNIQUE_IDENTIFIER` alias).

**PY-M-07 — 3.0 "Unique Identifier REQUIRED" not enforced (Needs confirmation).** Spec: 3.0 makes Unique Identifier "Yes" in ~25
requests (versiondiff.txt). Evidence: Python accepts `None` for every such builder (e.g. `py/extensions.py:3555`,
`_native_unique_identifier` returns NULL for None at `py/extensions.py:2520`; `py/fluent.py:359-383`). No version-aware required-field
check was found in `crates/kmipkit-client/src/execute.rs` (only `validate_batch` at `:8360-8392` handling Batch Item IDs and Query
Credential Information). A Python 3.0 client can therefore emit 3.0-invalid requests that omit the UID instead of using the
`ID Placeholder` enumeration (`UniqueIdentifier.enumeration(1)`).

**PY-M-08 — S2C Query response capability set is incomplete.** Spec: §6.2 Query response (all versions): Operation, Object Type,
Vendor Identification, Server Information, Extension Information, Attestation Type, RNG Parameters, Profile Information,
Validation Information, Capability Information, Client Registration Method. Evidence: `py/server_to_client.py:263-270`
`S2cCapabilities` (operations, object_types, vendor_identification, extension_tags, extension_information only);
`handle_query` receives a `query_function_flags` bitmask (`py/server_to_client.py:351-357, 1182`), not the list of Query Function
enumerations (extension query functions cannot be represented).

**PY-M-09 — Fluent API parity gap vs Rust `RequestBuilder` (11 ops).** Evidence: Rust `crates/kmipkit-client/src/fluent.rs:378-600`
provides `discover_versions`, `query`, `check`, `obtain_lease`, `modify_attribute`, `adjust_attribute`, `derive_key`,
`get_constraints`, `get_usage_allocation`, `rng_retrieve`, `rng_seed`; Python `Request` (`py/fluent.py:293-466`) has none of them
(typed functions only). Conversely the remaining 19 ops (Certify, Import, Export, Join Split Key, Log, Login, Logout, Delegated Login,
Validate, Interop, Re-Provision, Set Defaults, Set Constraints, Set Endpoint Role, PKCS#11, Cancel, Poll, Process, QAR) have no
fluent builder in either core or Python.

**PY-M-10 — `fluent.pyi` stub is stale and shadows the runtime module for type checkers.** Evidence: `py/fluent.pyi:33-35`
declares `activate/archive/recover -> Operation` but runtime returns `ActivateBuilder/ArchiveBuilder/RecoverBuilder`
(`py/fluent.py:359-372`); 13 runtime builders/`Request` methods are absent from the stub (`create_split_key`, `register`, `rekey`,
`rekey_key_pair`, `recertify`, `set_attribute`, `add_attribute`, `delete_attribute`, `get_attributes`, `get_attribute_list` and the
classes `ActivateBuilder … SetAttributeBuilder`); stub `CreateKeyPairBuilder.common_attribute` (`py/fluent.pyi:107`) does not exist
at runtime; stub `SignBuilder` (`py/fluent.pyi:43`) omits `_DigestInput` present at runtime (`py/fluent.py:2544`); stub
`RevokeBuilder` (`py/fluent.pyi:206-212`) omits `unique_identifier`/`revocation_message`. With `py.typed` + `.pyi` present, mypy/pyright
use only the stub, so valid code fails type checking and invalid code passes.

**PY-M-11 — Ephemeral cannot be set on client requests (all versions).** Spec: Request Batch Item "Ephemeral (No)" in 2.0/2.1
(Boolean) and 3.0 (Enumeration). Evidence: no setter in `py/extensions.py` `ClientBatchItem` (`:418-450`) or `py/client.py` `Batch`
(`:1669-1817`); only server-side read views `py/messages.py:718-760`. Core `ClientBatchItem` (`crates/kmipkit-client/src/execute.rs:1330-1625`)
also lacks it — spec gap in both.

### Low

**PY-L-01 — Revoke reason mandatory although optional in 3.0.** Spec: 3.0 Revoke "Revocation Reason (No)". Evidence:
`py/extensions.py:497-506` (`reason` required), `py/fluent.py:580-590` (`reason_code` required). Same in core
(`crates/kmipkit-client/src/fluent.rs:621` `revoke(reason)`).

**PY-L-02 — Python `Operation` / `ObjectType` / `UniqueIdentifier` classes are 2.1-only; 3.0 values live in flat constants.**
Spec: 3.0 §11.37 Table 584 (0x3C..0x42), §11.35 Table 582 (0x0B..0x10), §11.60 Table 607. Evidence: `py/protocol_values.py:1`
("Generated KMIP 2.1 named values"), `Operation` `:1220-1404` stops at 0x3B, `ObjectType` `:1175-1209` stops at 0x0A;
3.0 values only as `V3_0_OPERATION_*` (`:3767-3773`, values verified correct), `V3_0_OBJECT_TYPE_*` (`:3797-3802`, correct).
`Operation.name(0x3C)` returns None. PKCS#11 0x33 is present and correct (`:1323`). No wrong operation code found (unlike core
`OperationCode` KemEncrypt/KemDecrypt).

**PY-L-03 — Missing 3.0 Unique Identifier enumeration `Re-Provision` (0x12).** Spec: 3.0 §11.60 Table 607 (…0x11 Re-key Key Pair
Public Key, 0x12 Re-Provision, 0x13 Create User, 0x14 Create Group, 0x15 Create Credential). Evidence: `py/protocol_values.py:4043-4045`
define 0x13..0x15 only; class `UniqueIdentifier` ends at 0x11.

**PY-L-04 — Set Endpoint Role: non-standard Vendor Identification and wrong citation.** Spec: 3.0 §6.1.61 Tables 440/441 (Endpoint
Role only). Evidence: `py/extensions.py:3138-3141` (docstring cites "§6.1.58, Table 402" = Set Attribute in 3.0) and optional
`vendor_identification`; `py/client.py:2996-3000`; `py/server_to_client.py:248-252`. Mirrors core
`crates/kmipkit-protocol/src/set_endpoint_role.rs:96-153`.

**PY-L-05 — Query `Object Groups` not restricted to 2.1 (Needs confirmation).** Spec: Object Groups exists only in 2.1 Query request.
Evidence: `py/extensions.py:2257` accepts `object_groups` for any version; core tag span is open-ended "since 2.1"
(`crates/kmipkit-protocol/src/version_gate.rs:158`), so 3.0 requests can carry it.

**PY-L-06 — 3.0 message-header handling is implicit; `Batch.set_ordered` fails late under 3.0.** Spec: 3.0 Request Header drops
Batch Order Option/Batch Count; Batch Item drops Unique Batch Item ID (msgdiff.txt). Evidence: core omits Batch Count for 3.0
(`crates/kmipkit-client/src/execute.rs:8925-8934`) and rejects Unique Batch Item ID (`:8380-8381`), but encodes Batch Order Option
unconditionally (`:8923-8924`), relying on message validation (`crates/kmipkit-protocol/src/message/validation.rs:468-476`) to
reject it. `py/client.py:1773-1781` `set_ordered` / `py/extensions.py:1768` `with_unique_batch_item_id` do not document the 3.0
restriction. Not exposed at all: Maximum Response Size, Server Correlation Value, Attestation Type (Attestation Capable Indicator is
hard-coded `true`, `execute.rs:8907-8911`) — parity with core, spec gap.

**PY-L-07 — Version selection is untyped and gating is only enforced natively at execute time.** Evidence: default 2.1
(`py/extensions.py:337-341`); `with_protocol_version` accepts any `ProtocolVersion` (`:352-370`, forwarded to
`ProtocolVersion::from_raw`, `crates/kmipkit-ffi/src/extension_registry.rs:4331`); 3.0 builders' `_require_kmip30_client` only checks
`isinstance(client, Client)` (`py/fluent.py:840-842`). Gating does work (test
`bindings/python/tests/test_fluent_kmip30.py:391-407` expects `ClientExecutionError` NOT_SENT), but there is no `ProtocolVersion.V2_0/V2_1/V3_0`
constant set and no pre-execute validation; 2.0 is never exercised by the Python tests (no `ProtocolVersion(2, 0)` in `tests/`).

**PY-L-08 — CFFI declares a symbol absent from the public C header.** Evidence: `py/_client_ffi.py:82`
`kmipkit_ttlv_value_view_copy_bytes`, used in `py/ttlv.py:522`; exported in `crates/kmipkit-ffi/src/extension_registry.rs:11149` and listed in
`bindings/shared/public-api.json`, but not declared in `bindings/c/include/kmipkit.h`. Works today; header/manifest drift.

**PY-L-09 — Ergonomics.** (a) Exceptions carry no message: `py/errors.py:241-246` `raise exception_type()`; misuse raises
`InvalidInputError()` instead of `TypeError/ValueError` with context. (b) `Client.request()` is typed `-> Any` (`py/client.py:3405`),
erasing fluent typing. (c) Naming inconsistency: `CreateBuilder.with_asynchronous_indicator` (`py/fluent.py:779`) vs
`asynchronous_indicator` elsewhere; `get()`/`destroy()` return a generic `Operation` while `activate()` returns a dedicated builder.
(d) `Request.revoke(first, second=None)` is positional-polymorphic (`py/fluent.py:405-420`). (e) Every `execute` requires an explicit
`ttlv.CodecLimits` argument. (f) Two divergent `CredentialType` types: `py/protocol_values.py:251` (no 0x07/0x08) vs
`py/credentials.py:70-77` (has 3.0 Password/Certificate). (g) `client_batch_item_create_credential_from_fields` requires an
`object_type` that is not a spec field (used only to classify the object, `crates/kmipkit-ffi/src/extension_registry/client_abi.rs:2990-2999`).
Context managers are provided on most handles/builders (`__enter__/__exit__`, e.g. `py/fluent.py:562,827,912,2042,2464,2672`) — OK.

### Info

**PY-I-01 — Response dispatch uses literal operation codes** (`py/client.py:4640-4914`, e.g. `== 50` for Set Endpoint Role) rather than
`protocol_values.Operation`; all codes checked are correct (incl. 0x33 PKCS#11, 0x3C..0x42).
**PY-I-02 — Poll/Process/QAR/Get Constraints responses are generic TTLV** (`py/client.py:1596-1666, 2884-2890`); acceptable but
not typed (Poll should re-surface the original operation's typed response).
**PY-I-03 — S2C UID buffers fixed at 256 bytes** (`py/server_to_client.py:1121, 1136-1139`); longer Unique Identifiers rely on native
error handling (Needs confirmation of behaviour).
**PY-I-04 — C fluent "execute_v1" convenience entry points** (`kmipkit_client_*_v1`, `kmipkit_ping_builder_*`) in
`bindings/c/include/kmipkit_fluent.h` are not used by Python (Python uses equivalent batch-item paths); no functional gap.

## 3. Version handling summary (item 3)

* Selection: `ClientConfiguration.with_protocol_version(ProtocolVersion(maj, min))`; default 2.1. 2.0, 2.1 and 3.0 all accepted.
* Operation gating: native (`VersionGate::validate_operation`), verified by test for 3.0 ops under 2.1. 2.1-only ops under 2.0
  rely on the same gate (not tested from Python).
* Field gating: only Query Credential Information (3.0) and Unique Batch Item ID (3.0) are version-checked in core; Object Groups,
  missing 3.0 UIDs, Object Group Member vs Object Class Mask, Re-key Key Pair tag are not (PY-M-03/05/07, PY-L-05).
* 3.0 header: Batch Count omitted, Unique Batch Item ID rejected, Batch Order Option rejected only by message validation (PY-L-06).
  Response parsing of 3.0 headers/batch items is native; `ResponseHeaderView.wire_batch_count()` (`py/messages.py:638`) is optional.

## 4. Enum/constant check (item 5)

| Item | Python | Spec | Status |
|---|---|---|---|
| Operation 0x01..0x3B (incl. PKCS#11 0x33) | `Operation` class | 2.1 §11.36 | Correct |
| Operation 0x3C..0x42 | `V3_0_OPERATION_*` only | 3.0 §11.37 T584 | Correct values, not in class (PY-L-02) |
| Object Type 0x0B..0x10 | `V3_0_OBJECT_TYPE_*` only | 3.0 §11.35 T582 | Correct values, not in class |
| Credential Type 0x07/0x08 | `V3_0_CREDENTIAL_TYPE_*`, `credentials.CredentialType` | 3.0 §11.11 T551 | Correct |
| Query Function 0x0F | `V3_0_QUERY_FUNCTION_QUERY_CREDENTIAL_INFORMATION` | 3.0 §11.46 T591 | Correct |
| Data 0x08/0x09 | `V3_0_DATA_ENCAPSULATE/DECAPSULATE` | 3.0 §11.13 T553 | Correct |
| Unique Identifier 0x12 Re-Provision | missing | 3.0 §11.60 T607 | **Missing** (PY-L-03) |
| Ephemeral 1/2/3 | No/Immediate/Retain on Failure | 3.0 T564 Data/Empty/Unique Identifier | **Wrong names** (PY-M-06) |
| Object Class Mask User/System | `V3_0_OBJECT_CLASS_MASK_*` = 1/2 | 3.0 §12.2 T616 | Correct (unusable, PY-M-03) |

## 5. Parity vs Rust core (item 6)

| Capability | Rust core | Python |
|---|---|---|
| Discover Versions with Protocol Version list | `DiscoverVersionsBuilder::protocol_versions` | Missing (PY-M-01) |
| Create Key Pair Seed | `CreateKeyPairBuilder::seed` | Missing (PY-M-02) |
| Locate Object Class Mask | `LocateBuilder::object_class_mask` | Missing (PY-M-03) |
| Fluent: query, check, obtain_lease, modify/adjust_attribute, derive_key, get_constraints, get_usage_allocation, rng_retrieve/seed | Present | Typed function only (PY-M-09) |
| `ClientBatchItem::new(ClientRequest)` for any typed request | Present | Per-op functions only (all 64 covered) |
| ClientBatch header options (auth, timestamp, order, error continuation, async indicator, client correlation) | Present | Present |
| Unique Batch Item ID / message extensions | Present | Present (`with_unique_batch_item_id`, `with_extension`) |
| Ephemeral, Maximum Response Size, Server Correlation Value | Absent | Absent (spec gap in both, PY-M-11 / PY-L-06) |
