# KMIP conformance review: handoff

Branch `fix/kmip-conformance-review` (PR #288, draft, base `release/1.0.0-review`).
The review report is [README.md](README.md); the detailed per-area reports are in [reports/](reports/).
This document lists every finding, what was already fixed (commit), and **step-by-step instructions** for the rest.

## 0. Environment (verified commands)

```bash
# Pinned OpenSSL (needed for the full workspace build)
python3 verification/security/openssl/build.py
export OPENSSL_DIR=$HOME/.cache/kmipkit/openssl/3.5.9 OPENSSL_STATIC=1

cargo fmt --all -- --check
cargo clippy --workspace -- -D warnings
cargo test --workspace --no-fail-fast

# C consumer build + CTest (includes fluent_kmip30_consumer.c)
cargo build -p kmipkit-ffi
cmake -S bindings/c -B bindings/c/build
cmake --build bindings/c/build
ctest --test-dir bindings/c/build --output-on-failure

# Python binding (editable install + mypy --strict + pytest)
(cd bindings/python && maturin develop)
bindings/python/.venv/bin/mypy --strict --follow-imports=silent \
  bindings/python/src/kmipkit/fluent_remaining.py \
  bindings/python/src/kmipkit/fluent.pyi \
  bindings/python/tests/test_fluent_full_parity.py
bindings/python/.venv/bin/pytest -q bindings/python/tests   # 1443 passing

# Java binding (builds the JNI library)
mvn -q --batch-mode --file bindings/java/pom.xml test      # 795 passing (1 pre-existing skipped)

# Public API & request-validation checks
bindings/python/.venv/bin/python -B verification/api/generate.py --check
bindings/python/.venv/bin/python -B verification/api/extension_fixtures/generate.py --check
bindings/python/.venv/bin/python -B verification/request_validation/generate.py --check
bindings/python/.venv/bin/python -B verification/request_validation/generate.py --version 3.0 --check
```

Rules followed so far, keep following them:
- C ABI changes are **additive only** (new `_v2` / new symbols); old symbols delegate to the new ones.
  Every new exported C function must be wrapped in `ffi_entrypoint(|| …)` and registered as a
  `c-symbol` declaration in `bindings/shared/public-api.json` (test
  `every_exported_c_function_starts_inside_the_shared_panic_boundary` enforces both).
  Re-serialize the manifest with `json.dumps(m, indent=2, ensure_ascii=False) + "\n"` (byte-identical round trip).
- New functions must also be declared in `bindings/c/include/kmipkit.h` / `bindings/c/include/kmipkit_fluent.h` **and**
  `bindings/shared/fixtures/api/generated/kmipkit_internal.h`.
- Python: functions called through `client.py` use the hand-written cdef in
  `bindings/python/src/kmipkit/_client_ffi.py` (add declarations there); functions called through
  `extensions._make_handle` use the generated maturin cffi module (nothing to declare).
- Renamed public names keep a deprecated alias.
- One commit per fix, with the `Co-authored-by` trailer.

## 1. Status table

✅ = done in this branch · 🟡 = partially done · ❌ = not started · ⚪ = decided not to change

| ID | Finding (severity) | Versions | Status | Commit / Notes |
|---|---|---|---|---|
| K-01 | KMIP 3.0 Unique Identifier model (Identifier/Reference/Name Reference) missing; parsers rejected Identifier (Critical) | 3.0 | ✅ | f6eefb1, 7e85682 |
| K-02 | UID REQUIRED in 3.0 not enforced; omission must become explicit ID Placeholder (High) | 3.0 | ✅ | f6eefb1 |
| K-03 | Attribute operations accepted only text UIDs (no ID Placeholder) (High) | all | ✅ | f6eefb1, 7e85682 |
| K-04 | Re-key Key Pair 3.0 sent Private Key UID (0x420066) instead of UID (0x420094) (High) | 3.0 | ✅ | f6eefb1 |
| K-05 | Query rejected responses without Protection Storage Masks (official vectors omit it) (High) | all | ✅ | d50cbe0 |
| K-06 | Query Async Requests Submission Date parsed as Date Time instead of Date Time Extended (High) | 2.1, 3.0 | ✅ | 4484a09 |
| K-07 | PKCS#11 fields wrapped in Structures; official vectors are flat (High) | all | ✅ | 47011ce |
| K-08 | Wrong public Rust enums (OperationCode KemEncrypt/KemDecrypt, no PKCS#11, KemAlgorithmCode extras, ObjectTypeCode, EphemeralMode names, QueryFunction alias) (High) | all | ✅ | 9acbc07 |
| K-09 | README quick examples broken in C/Java/Python; `fluent.pyi` stale; README "59 operations" claim (High) | docs | ✅ | 744d8a4, d94afe6; `fluent.pyi` updated & mypy `--strict` clean |
| G-01 | 3.0 Ephemeral enumeration and UID `Re-Provision (0x12)` missing from generated named values | 3.0 | ✅ | 263a716 |
| M-01 | Seed (Create Key Pair), Object Class Mask (Locate) not exposed in C/Java/Python | 3.0 | ✅ | 96401fd |
| M-02 | Discover Versions: client version list not settable in bindings; empty request impossible (A-09) | all | ✅ | 96401fd |
| M-03 | Ephemeral not settable on batch items | all | ✅ | 6a21830 |
| M-04 | Max Response Size / Server Correlation Value / Attestation Type not settable; Attestation Capable Indicator always true | all | ✅ (default still true, now configurable) | 6a21830 |
| M-05 | Cryptographic Parameters 3.0: Internal, External Mu, Random missing; Seed is not a member | 3.0 | ✅ | `kmipkit_cryptographic_parameters_{create,fields}_v3` + Java/Python wrappers |
| M-06 | Key Wrapping Specification 3.0: Attribute Reference instead of Attribute Name; Key Information UID encodings | 3.0 | ✅ | 161a923 |
| M-07 | Request validation schemas only accept 2.1 UID types (B-27) | 3.0 | ✅ | `validate_structure_for_version` + `generate.py --version 3.0 --check` |
| M-08 | Create Key Pair 3.0 rejects different key lengths for ML-KEM / ML-DSA / SLH-DSA (A-07) | 3.0 | ✅ | ce3d7d6 |
| M-09 | Create Split Key treats Pending/Undone as success then reports malformed (A-08) | all | ✅ | d8892d7 |
| M-10 | Certify rejects request with no UID and no CSR (means "use ID Placeholder") (A-06) | 2.x | ✅ | 4bede16 |
| M-11 | Set Endpoint Role adds non-spec Vendor Identification (C2S and S2C) (B-10) | all | ✅ Standard-only policy on the client configuration and S2C dispatcher. Compatibility remains available through the existing constructors. | See §4 |
| M-12 | S2C Query reply puts Vendor Identification inside Server Information; most fields not settable (B-11) | all | ✅ | `server_to_client/query.rs` + `kmipkit_s2c_capabilities_v3_t` + Java/Python `S2cCapabilities` |
| M-13 | S2C dispatcher ignores Batch Error Continuation Option (runs every item) | all | ✅ | `effective_batch_error_continuation_option` in `server_to_client.rs` |
| M-14 | S2C Notify drops Attribute References in Enumeration form (B-12) | all | ✅ | Rust (`attribute_reference_items`), C `handle_notify_v2`, Java `AttributeReference.parseAttributeReferences`/`deletedAttributeReferenceList`, Python `parse_notify_attribute_references` |
| M-15 | JSON/XML decoders reject Attribute Reference written as tag name (e.g. `"ActivationDate"`) | all | ✅ | `json_encoding/names.rs` + `xml_codec` |
| M-16 | Generic validator types Attribute Reference as Enumeration only (A-20) | all | ✅ | `schemas_generated.rs` uses `0x011` (`TYPE_ENUMERATION \| TYPE_STRUCTURE`) |
| M-17 | Query Object Groups (2.1-only) accepted under 3.0 (B-15) | 3.0 | ✅ | df0f02b |
| M-18 | Revoke requires Revocation Reason; optional in 3.0 | 3.0 | ✅ | `RevokeRequest::without_reason` + C/Java/Python wrappers |
| M-19 | Batch Order Option encoded under 3.0 then rejected only by message validation | 3.0 | ✅ | df0f02b |
| M-20 | Derive Key bans ID Placeholder in 3.0; output-attribute rule too strict (A-13/A-14) | 3.0 | ✅ | `DeriveKeyRequest::with_id_placeholder` |
| M-21 | Some response parsers reject extra/extension fields (A-12) | all | ✅ | `get.rs`, `get_attribute_list.rs`, and sibling parsers ignore unknown fields (`locate.rs` retains rejection required by `object_read_negative_vectors.rs`) |
| M-22 | 3.0 system-object models weak cross-field checks; draft builders `validate()` always OK (A-18) | 3.0 | ✅ | `validate_request()` in `fluent.rs` |
| M-23 | Poll/Cancel/Process dedicated path sends no Authentication | all | ✅ | `AsyncRequestHeader` + `execute_{poll,cancel,process}_with_header` |
| M-24 | JSON decoder requires time zone; XML decoder rejects fractional seconds | all | ✅ | `json_encoding/scalars.rs` (`+/-14:00` bounds, optional zone) + `xml_codec` |
| F-01 | Fluent builders missing for 19 ops in every language (Cancel, Certify, Delegated Login, Export, Import, Interop, Join Split Key, Log, Login, Logout, PKCS#11, Poll, Process, QAR, Re-Provision, Set Constraints, Set Defaults, Set Endpoint Role, Validate) | API | ✅ | `fluent_remaining.rs`, `fluent_parity.rs`, Java `org.kmipkit.fluent`, Python `fluent_remaining.py` (64/64 ops) |
| F-02 | C/Java/Python lack 11 builders Rust has (Query, Check, Obtain Lease, Modify/Adjust Attribute, Derive Key, Get Constraints, Get Usage Allocation, RNG Retrieve/Seed, …) | API | ✅ | All 30 remaining C/Java/Python fluent builders implemented & parity-tested |
| F-03 | Protection Storage Masks raw Structure; Create Key Pair builder has no PSM setter; Re-key/Re-certify attributes as Structure | API | ✅ | `ProtectionStorageMasks` + C/Java/Python PSM & `attribute_set` setters |
| F-04 | `kmipkit` facade does not re-export builders, `FluentBuildError`, `WireEncoding` | API | ✅ | Re-exported from `crates/kmipkit/src/lib.rs` |
| F-05 | C/Java: protocol version only per client (no per-batch/request override as in Rust) | API | ✅ | `kmipkit_client_batch_set_protocol_version` + `ClientBatch.protocolVersion(...)` |
| F-06 | C: Attributes/CryptoParams/KWS built by hand as TTLV; ownership docs cite non-existent `_free`/`kmipkit_last_error_get_v1`; `revoke` ownership inconsistent; `fluent_kmip30_consumer.c` never built | C | ✅ | Typed C builders, `kmipkit_client_batch_item_revoke` pre-consume validation, `CMakeLists.txt` + CTest |
| F-07 | Java/Python: 3.0 operations not named in `KmipValues.Operation` / Python `Operation` class | Java/Py | ✅ | `KmipValues.Operation` + `protocol_values.Operation` |
| F-08 | Response gaps: Get Constraints, Interop, Log, Set Constraints, Set Defaults only raw TTLV in C; Poll/QAR raw in Java/Python | API | ✅ | Typed C response helpers + Java/Python `poll_response` / `query_async_requests_response` |
| T-01 | Tag name "Derivation Object Link" spelled "Derivation Base Object Link" | 3.0 | ⚪ kept for API stability | `json_encoding/names.rs` accepts both `"Derivation Object Link"` and `"Derivation Base Object Link"` |
| D-01 | Delete Attribute accepts neither Current Attribute nor Attribute Reference (A-17) | all | ⚪ kept: table marks both optional, project tests rely on it | — |
| D-02 | Two FFI exports not declared in any C header (C-17); `kmipkit_ttlv_value_view_copy_bytes` missing from public header | C | ✅ | Declared in `bindings/c/include/kmipkit.h` & `kmipkit_internal.h` |
| CI-01 | Manifest `public-api.json` still declares `kmipkit.protocol_values.EphemeralMode*` (moved to `kmipkit.protocol`) | tooling | ✅ | Fixed in `public-api.json` and regenerated `_generated/public_api.py` |
| CI-02 | `verification/api/generate.py --check` and `generate_named_values.py --write` already fail on the base branch | tooling | ✅ | Reconciled `public-api.json` (KMIP 3.0 std attrs, new C symbols, schema normalization) & `generate.py --check` passes |

## 2. What each finished commit changed (for reviewers)

- **263a716** `verification/conformance/catalog/kmip-versioned-values.json` gained 3.0 Ephemeral (Table 565) and UID 0x12; outputs regenerated with `generate_named_values.py --write` (the script ends with a harmless error about `specs/…traceability.json`, which does not exist on this branch). Hand-written EphemeralMode moved out of generated files: Java `protocol/EphemeralMode.java`, Python `kmipkit.protocol.EphemeralMode`, C defines in `kmipkit.h` (old names kept as aliases).
- **9acbc07** `crates/kmipkit-protocol/src/enums.rs`, `query.rs`.
- **4484a09** `query_async_requests.rs` (value now in microseconds).
- **f6eefb1** `create.rs` (`UniqueIdentifier` helpers: `id_placeholder`, `as_text`, `into_value`, `from_value_view`, `from_item`, `is_wire_encoding`, `for_major_version`), ~20 per-operation copies replaced, attribute ops store `Option<UniqueIdentifier>` with `with_unique_identifier`/`unique_identifier_value`, new `crates/kmipkit-client/src/request_version_adapter.rs` called from `build_request_batch_item` (execute.rs).
- **7e85682** C kinds 5/6, FFI/JNI/Java/Python accept every UID encoding; JNI `unique_identifier_kind_has_text`.
- **d50cbe0** `query.rs` no longer requires PSM.
- **47011ce** `pkcs11.rs` flat wire form + typed helpers.
- **96401fd** `kmipkit_client_batch_item_{create_key_pair_v2,locate_v2,discover_versions_with_versions}`, Java/Python wrappers, `DiscoverVersionsRequest::empty()`.
- **6a21830** `ClientBatchItem::with_ephemeral`, `ClientBatch::{with_maximum_response_size, with_server_correlation_value, with_attestation_capable_indicator, with_attestation_type}` + C/Java/Python.
- **161a923** `cryptographic_parameters.rs` (Internal/External Mu/Random), `validation/schema.rs` (`allowed_types`, new type bits), `validation/nested.rs`, adapter for Key Wrapping Specification.

## 3. Completion notes (post-161a923)

All `M-*`, `F-*`, `D-02`, `CI-01`, and `CI-02` items listed as pending at `161a923` are now implemented and verified across Rust, C, Java, and Python:
- **64/64 fluent builders & typed helpers**: `crates/kmipkit-client/src/{fluent,fluent_remaining}.rs`, `crates/kmipkit/src/lib.rs`, `crates/kmipkit-ffi/src/extension_registry/client_abi/fluent_parity.rs`, `bindings/c/include/kmipkit_fluent.h` (with `fluent_kmip30_consumer.c` wired into `bindings/c/CMakeLists.txt` & CTest), `bindings/java/src/main/java/org/kmipkit/fluent/*`, and `bindings/python/src/kmipkit/{fluent,fluent_remaining}.py` + `fluent.pyi`.
- **S2C Query / Notify / Dispatcher**: `server_to_client/query.rs` (`VendorIdentification` top-level & §6.2.4 fields), `effective_batch_error_continuation_option`, `AttributeReference.parseAttributeReferences` / `deletedAttributeReferenceList` in Java, and `parse_notify_attribute_references` in Python.
- **Validation & Parsers**: `validation/schema.rs` (`validate_structure_for_version` + `verification/request_validation/generate.py --version 3.0 --check`), `get.rs` / `get_attribute_list.rs` ignoring unknown future fields, `AsyncRequestHeader` authentication on Poll/Cancel/Process, `json_encoding/scalars.rs` timezone bounds, and `DeriveKeyRequest::with_id_placeholder`.
- **API Manifest & Strict Typing**: `bindings/shared/public-api.json` and `public-api.schema.json` reconciled for KMIP 3.0 standard attributes, new C symbols, and `EphemeralMode`; `verification/api/generate.py --check`, `extension_fixtures/generate.py --check`, and `mypy --strict` pass.

## 4. Findings not fixed by design / needing a decision
- D-01 Delete Attribute with no selector: spec table marks both optional; kept as-is per existing project tests.
- T-01 `DerivationBaseObjectLink`: kept as enum identifier for API stability; `json_encoding/names.rs` accepts both `"Derivation Object Link"` and `"Derivation Base Object Link"`.
- `LocateResponse` unknown-field handling: `locate.rs` retains rejection of unexpected non-location fields required by `crates/kmipkit-protocol/tests/object_read_negative_vectors.rs`.
- Attestation Capable Indicator default `true`: kept for compatibility, configurable since `6a21830`.
- PKCS#11 wire validation follows the flat fields in `PKCS11-M-1-20.xml`, `PKCS11-M-1-21.xml`, and `PKCS11-M-1-30.xml`. The normal request validator and successful response parser require scalar fields. Existing builder inputs and typed response views can still represent a scalar with a single-member Structure. The profiles' flat vectors differ from the structures shown in KMIP 2.1 §§7.26–7.30, Tables 378–382.
- Set Endpoint Role uses compatibility by default in existing clients and dispatchers. Select `with_strict_endpoint_role` on a client configuration (Java `withStrictEndpointRole`) or create the strict S2C dispatcher to require exactly one assigned Endpoint Role at ingress. A strict dispatcher emits only Endpoint Role in a success payload. The strict client rejects an outbound request containing a vendor identifier before transmission.
- KMIP 3.0 is a working draft (13 Jul 2026); re-check tables when it is published.
