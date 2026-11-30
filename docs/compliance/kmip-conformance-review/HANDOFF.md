# KMIP conformance review: handoff

Branch `fix/kmip-conformance-review` (PR #288, draft, base `release/1.0.0-review`).
The review report is [README.md](README.md); the detailed per-area reports are in [reports/](reports/).
This document lists every finding, what was already fixed (commit), and **step-by-step instructions** for the rest.

## 0. Environment (verified commands)

```bash
# Pinned OpenSSL (needed for the full workspace build)
python3 verification/security/openssl/build.py
export OPENSSL_DIR=$HOME/.cache/kmipkit/openssl/3.5.9 OPENSSL_STATIC=1

cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --no-fail-fast            # ~4300 tests, 0 failing at 161a923

# Python binding (cffi 1.17.1 has no wheel for Python 3.14: use 3.13)
uv venv -p 3.13 /tmp/pyvenv
VIRTUAL_ENV=/tmp/pyvenv uv pip install -r bindings/python/requirements-coverage.txt
VIRTUAL_ENV=/tmp/pyvenv PATH=/tmp/pyvenv/bin:$PATH uv pip install --no-build-isolation --reinstall-package kmipkit bindings/python
cd /tmp && /tmp/pyvenv/bin/python -m pytest -q <repo>/bindings/python/tests   # 1435 passing
# Tests import the *installed* package: reinstall after every Python or Rust FFI change.

# Java binding (builds the JNI library)
mvn -q --batch-mode --file bindings/java/pom.xml test                          # 789 passing
```

Rules followed so far, keep following them:
- C ABI changes are **additive only** (new `_v2` / new symbols); old symbols delegate to the new ones.
  Every new exported C function must be wrapped in `ffi_entrypoint(|| …)` and registered as a
  `c-symbol` declaration in `bindings/shared/public-api.json` (test
  `every_exported_c_function_starts_inside_the_shared_panic_boundary` enforces both).
  Re-serialize the manifest with `json.dumps(m, indent=2, ensure_ascii=False) + "\n"` (byte-identical round trip).
- New functions must also be declared in `bindings/c/include/kmipkit.h` **and**
  `bindings/shared/fixtures/api/generated/kmipkit_internal.h`.
- Python: functions called through `client.py` use the hand-written cdef in
  `bindings/python/src/kmipkit/_client_ffi.py` (add declarations there); functions called through
  `extensions._make_handle` use the generated maturin cffi module (nothing to declare).
- Renamed public names keep a deprecated alias.
- One commit per fix, with the `Co-authored-by` trailer.

## 1. Status table

✅ = done in this branch · 🟡 = partially done (see section 3) · ❌ = not started · ⚪ = decided not to change

| ID | Finding (severity) | Versions | Status | Commit |
|---|---|---|---|---|
| K-01 | KMIP 3.0 Unique Identifier model (Identifier/Reference/Name Reference) missing; parsers rejected Identifier (Critical) | 3.0 | ✅ | f6eefb1, 7e85682 |
| K-02 | UID REQUIRED in 3.0 not enforced; omission must become explicit ID Placeholder (High) | 3.0 | ✅ | f6eefb1 |
| K-03 | Attribute operations accepted only text UIDs (no ID Placeholder) (High) | all | ✅ | f6eefb1, 7e85682 |
| K-04 | Re-key Key Pair 3.0 sent Private Key UID (0x420066) instead of UID (0x420094) (High) | 3.0 | ✅ | f6eefb1 |
| K-05 | Query rejected responses without Protection Storage Masks (official vectors omit it) (High) | all | ✅ | d50cbe0 |
| K-06 | Query Async Requests Submission Date parsed as Date Time instead of Date Time Extended (High) | 2.1, 3.0 | ✅ | 4484a09 |
| K-07 | PKCS#11 fields wrapped in Structures; official vectors are flat (High) | all | ✅ | 47011ce |
| K-08 | Wrong public Rust enums (OperationCode KemEncrypt/KemDecrypt, no PKCS#11, KemAlgorithmCode extras, ObjectTypeCode, EphemeralMode names, QueryFunction alias) (High) | all | ✅ | 9acbc07 |
| K-09 | README quick examples broken in C/Java/Python; `fluent.pyi` stale; README "59 operations" claim (High) | docs | ✅ | 744d8a4, d94afe6 |
| G-01 | 3.0 Ephemeral enumeration and UID `Re-Provision (0x12)` missing from generated named values | 3.0 | ✅ | 263a716 |
| M-01 | Seed (Create Key Pair), Object Class Mask (Locate) not exposed in C/Java/Python | 3.0 | ✅ | 96401fd |
| M-02 | Discover Versions: client version list not settable in bindings; empty request impossible (A-09) | all | ✅ | 96401fd |
| M-03 | Ephemeral not settable on batch items | all | ✅ | 6a21830 |
| M-04 | Max Response Size / Server Correlation Value / Attestation Type not settable; Attestation Capable Indicator always true | all | ✅ (default still true, now configurable) | 6a21830 |
| M-05 | Cryptographic Parameters 3.0: Internal, External Mu, Random missing; Seed is not a member | 3.0 | 🟡 core done, C typed record pending | 161a923 |
| M-06 | Key Wrapping Specification 3.0: Attribute Reference instead of Attribute Name; Key Information UID encodings | 3.0 | ✅ | 161a923 |
| M-07 | Request validation schemas only accept 2.1 UID types (B-27) | 3.0 | ✅ (UID family) / 🟡 rest of 3.0 schemas | 161a923 |
| M-08 | Create Key Pair 3.0 rejects different key lengths for ML-KEM / ML-DSA / SLH-DSA (A-07) | 3.0 | ✅ | ce3d7d6 |
| M-09 | Create Split Key treats Pending/Undone as success then reports malformed (A-08) | all | ✅ | d8892d7 |
| M-10 | Certify rejects request with no UID and no CSR (means "use ID Placeholder") (A-06) | 2.x | ✅ | 4bede16 |
| M-11 | Set Endpoint Role adds non-spec Vendor Identification (C2S and S2C) (B-10) | all | ⚪ opt-in only (never sent unless the caller sets it); documented as non-standard | see git log |
| M-12 | S2C Query reply puts Vendor Identification inside Server Information; most fields not settable (B-11) | all | ❌ | — |
| M-13 | S2C dispatcher ignores Batch Error Continuation Option (runs every item) | all | ❌ | — |
| M-14 | S2C Notify drops Attribute References in Enumeration form (B-12) | all | 🟡 Rust core done (`attribute_reference_items`, `unique_identifier_value`); FFI/Java/Python S2C Notify views not extended | see git log |
| M-15 | JSON/XML decoders reject Attribute Reference written as tag name (e.g. `"ActivationDate"`) | all | ❌ | — |
| M-16 | Generic validator types Attribute Reference as Enumeration only (A-20) | all | ❌ | — |
| M-17 | Query Object Groups (2.1-only) accepted under 3.0 (B-15) | 3.0 | ✅ | df0f02b |
| M-18 | Revoke requires Revocation Reason; optional in 3.0 | 3.0 | 🟡 Rust core done (`RevokeRequest::without_reason`, 2.x send rejects it); C/Java/Python not exposed | see git log |
| M-19 | Batch Order Option encoded under 3.0 then rejected only by message validation | 3.0 | ✅ | df0f02b |
| M-20 | Derive Key bans ID Placeholder in 3.0; output-attribute rule too strict (A-13/A-14) | 3.0 | ❌ (needs confirmation) | — |
| M-21 | Some response parsers reject extra/extension fields (A-12) | all | ❌ | — |
| M-22 | 3.0 system-object models weak cross-field checks; draft builders `validate()` always OK (A-18) | 3.0 | ❌ | — |
| M-23 | Poll/Cancel/Process dedicated path sends no Authentication | all | ❌ | — |
| M-24 | JSON decoder requires time zone; XML decoder rejects fractional seconds | all | ❌ | — |
| F-01 | Fluent builders missing for 19 ops in every language (Cancel, Certify, Delegated Login, Export, Import, Interop, Join Split Key, Log, Login, Logout, PKCS#11, Poll, Process, QAR, Re-Provision, Set Constraints, Set Defaults, Set Endpoint Role, Validate) | API | ❌ | — |
| F-02 | C/Java/Python lack 11 builders Rust has (Query, Check, Obtain Lease, Modify/Adjust Attribute, Derive Key, Get Constraints, Get Usage Allocation, RNG Retrieve/Seed, …) | API | ❌ | — |
| F-03 | Protection Storage Masks raw Structure; Create Key Pair builder has no PSM setter; Re-key/Re-certify attributes as Structure | API | ❌ | — |
| F-04 | `kmipkit` facade does not re-export builders, `FluentBuildError`, `WireEncoding` | API | ❌ | — |
| F-05 | C/Java: protocol version only per client (no per-batch/request override as in Rust) | API | ❌ | — |
| F-06 | C: Attributes/CryptoParams/KWS built by hand as TTLV; ownership docs cite non-existent `_free`/`kmipkit_last_error_get_v1`; `revoke` ownership inconsistent; `fluent_kmip30_consumer.c` never built | C | ❌ | — |
| F-07 | Java/Python: 3.0 operations not named in `KmipValues.Operation` / Python `Operation` class | Java/Py | ❌ | — |
| F-08 | Response gaps: Get Constraints, Interop, Log, Set Constraints, Set Defaults only raw TTLV in C; Poll/QAR raw in Java/Python | API | ❌ | — |
| T-01 | Tag name "Derivation Object Link" spelled "Derivation Base Object Link" | 3.0 | ❌ (cosmetic) | — |
| D-01 | Delete Attribute accepts neither Current Attribute nor Attribute Reference (A-17) | all | ⚪ kept: table marks both optional, project tests rely on it | — |
| D-02 | Two FFI exports not declared in any C header (C-17); `kmipkit_ttlv_value_view_copy_bytes` missing from public header | C | ❌ | — |
| CI-01 | Manifest `public-api.json` still declares `kmipkit.protocol_values.EphemeralMode*` (moved to `kmipkit.protocol`) | tooling | ❌ | — |
| CI-02 | `verification/api/generate.py --check` and `generate_named_values.py --write` already fail on the base branch | tooling | ❌ (pre-existing) | — |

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

## 3. Step-by-step instructions for the remaining work

Each item: files, steps, tests, verification. Do them in this order (highest value first).

### K-09 Documentation (High, docs only)
1. `bindings/c/README.md`: rewrite the quick example using real symbols. Take them from
   `bindings/c/tests/client_abi_consumer.c` (copy the working sequence: create limits, registry,
   configuration, transport config, `kmipkit_client_create…`, batch, `kmipkit_client_batch_item_*`,
   `kmipkit_client_execute…`, release functions). Compile it: `gcc -std=c11 -Ibindings/c/include -c example.c`.
2. `bindings/java/README.md`: rewrite from `bindings/java/src/test/java/org/kmipkit/ClientFacadeTlsIntegrationTest.java`
   (uses `ClientBatch.create()`, `ClientBatchItem.*`, `client.execute(batch, limits)`). Make it compile
   by pasting it into a scratch test once.
3. `bindings/python/README.md`: rewrite from `bindings/python/tests/test_client.py` / `examples/`.
   Run it against nothing (construction only) to make sure imports resolve.
4. `bindings/python/src/kmipkit/fluent.pyi`: regenerate from `fluent.py`: for every public class/method in
   `fluent.py` add a stub with the real return type; remove methods that no longer exist. Check with
   `python -m mypy --strict` on a small usage file.
5. Root `README.md`: replace "all 59 C2S and S2C operations" with "the 51/57/64 client-to-server
   operations of KMIP 2.0/2.1/3.0 and the 5 server-to-client operations" and remove "full parity"
   until F-01/F-02 are done. Mirror in `docs/{en,es,fr,de}/00-index.md` if they repeat it.

### M-05 Cryptographic Parameters typed C record (remaining part)
Core is done. To make Internal/External Mu/Random settable without raw TTLV:
1. In `crates/kmipkit-ffi/src/lib.rs` add `kmipkit_cryptographic_parameters_fields_v3_t` = v2 fields
   + `internal_present/internal`, `external_mu_present/external_mu`, `random_present/random/random_length`.
2. In `extension_registry/cryptographic_parameters.rs` add `kmipkit_cryptographic_parameters_create_v3`
   and `kmipkit_cryptographic_parameters_fields_v3` (copy the v2 functions; call `with_internal`,
   `with_external_mu`, `with_random`; readback via `internal()`, `external_mu()`, `with_random`).
   Do not set `seed` from v3 (deprecated).
3. Declare in both C headers, register in manifest, add Java (`CryptographicParameters` builder in
   `org.kmipkit.protocol`) and Python wrappers following the v2 ones (grep `fields_v2`).
4. Tests: FFI round-trip test next to existing v2 tests (`grep -rn fields_v2 crates/kmipkit-ffi/tests`).

### M-07 Remaining 3.0 request schemas
`crates/kmipkit-protocol/src/validation/schemas_generated.rs` is generated by
`verification/request_validation/generate.py` from 2.1 only. Steps:
1. Make the generator accept `--version 3.0` reading `verification/conformance/oasis/kmip-3.0` tables
   (payload tables are §6.1; the extraction logic in section 0 of `baseline` notes: header row "Request Payload").
2. Emit a second descriptor set and select it in `validation/schema.rs` by protocol version
   (`ClientRequest::validation_report` needs the effective version: thread it from `execute.rs`).
3. Until then the client relies on `request_version_adapter.rs` for 3.0 shape changes.

### M-08 Create Key Pair 3.0 PQC lengths
1. `crates/kmipkit-protocol/src/create_key_pair.rs`: find the check that compares Cryptographic Length of
   private and public key attributes (grep `CRYPTOGRAPHIC_LENGTH`).
2. Skip the equality check when Cryptographic Algorithm is ML-KEM, ML-DSA or SLH-DSA
   (3.0 Cryptographic Algorithm values: see `KMIPKIT_V3_0_CRYPTOGRAPHIC_ALGORITHM_*` in `kmipkit.h`;
   KMIP 3.0 §6.1.11 Table 285 allows different lengths).
3. Test in `crates/kmipkit-protocol/tests/unit/create_key_pair*_tests.rs`.

### M-09 Create Split Key Pending/Undone
1. `crates/kmipkit-protocol/src/create_split_key.rs` `try_from_response_item`: only parse the success
   payload when Result Status is Success (0); for Pending (2) / Undone (3) keep result without payload
   (mirror `add_attribute.rs` `is_success` logic).
2. Test: response with status 2 + Asynchronous Correlation Value must convert without error.

### M-10 Certify without UID and CSR
1. `crates/kmipkit-protocol/src/certify.rs` and `profile.rs`
   `client_certify_omitted_request_requires_unique_identifier`: allow both absent for 2.x (means ID
   Placeholder). For 3.0 the adapter does not insert a placeholder (Certify UID stays optional in 3.0).
2. Update tests that assert rejection.

### M-11 Set Endpoint Role Vendor Identification
1. `crates/kmipkit-protocol/src/set_endpoint_role.rs` and `server_to_client/set_endpoint_role*.rs`:
   stop emitting Vendor Identification (not in §6.1.54/§6.2.5 tables). Keep accepting it on input.
2. FFI `kmipkit_client_batch_item_set_endpoint_role` has a vendor parameter: keep ABI, ignore/reject
   non-empty value (document), or add `_v2` without it. Update Java/Python accordingly.

### M-12..M-14 Server-to-client
- M-12: `crates/kmipkit-client/src/server_to_client.rs` (Query reply builder): emit Vendor Identification
  at payload top level (§6.2.4 response table order: Operation*, Object Type*, Vendor Identification,
  Server Information, Application Namespace*, Extension Information*, Attestation Type*, RNG Parameters*,
  Profile Information*, Validation Information*, Capability Information*, Client Registration Method*,
  Defaults Information, Protection Storage Masks). Add setters for the missing fields (generic TTLV items
  are acceptable), then expose through `kmipkit_s2c_capabilities_*` C records (new `_v2`), Java
  `S2cCapabilities`, Python `S2cCapabilities`.
- M-13: in the S2C dispatcher (grep `fn dispatch` in `server_to_client.rs`), read the request header
  Batch Error Continuation Option (default Stop=1): after a failed item, Stop → skip the rest (return
  Operation Failed / not executed per §8 rules); Continue → run all; Undo → treat as Stop.
- M-14: `crates/kmipkit-protocol/src/server_to_client/notify.rs`: accept Attribute Reference as Enumeration
  (tag form) as well as the Structure (name form); reuse `AttributeReference` parsing from `attribute_reference.rs`.

### M-15 / M-16 / M-24 Codecs and validator
- M-15: `crates/kmipkit-client/src/json_encoding*` and `xml_codec*`: when decoding an Attribute Reference
  Enumeration whose value is a string, map tag names (Profiles §5.4.1.4 / §5.5.1) through
  `wire_names_generated.rs` (tag name → tag value). Test with an OASIS XML fixture containing
  `<AttributeReference type="Enumeration" value="ActivationDate"/>`.
- M-16: `validation/schemas_generated.rs` / generator: type Attribute Reference as
  `TYPE_ENUMERATION | TYPE_STRUCTURE` (name form is a Structure).
- M-24: JSON DateTime parser: accept ISO-8601 without zone (treat as UTC); XML: accept fractional seconds.

### M-17..M-19 3.0 gating (all in `crates/kmipkit-client/src/request_version_adapter.rs` or `execute.rs`)
- M-17: in `adapt_request_payload`, for Query (0x18) under 3.0 reject Object Groups tag (0x420166).
- M-18: `crates/kmipkit-protocol/src/revoke.rs`: make Revocation Reason `Option` (new constructor
  `RevokeRequest::without_reason()`), reject absence when the effective version is 2.x (adapter: if
  op 0x13 and major<3 and no tag 0x420081 → error). Expose in bindings (`kmipkit_client_batch_item_revoke_v2`).
- M-19: in `build_request_header`, return an error when `batch_order_option` is set and major ≥ 3.

### M-20..M-23
- M-20 (needs spec confirmation): `derive_key.rs` placeholder ban; check KMIP 3.0 §6.1.19.
- M-21: list parsers using `fields.len() != N` (e.g. add/adjust/delete/modify/set attribute
  `parse_success_payload`): ignore unknown tags instead of failing.
- M-22: `kmipkit-client/src/fluent.rs` 3.0 builders (`create_group`, `create_user`, `create_credential`,
  `deactivate`, `encapsulate`, `decapsulate`, `obliterate`): implement `validate()` using the typed models
  in `kmip30_operations.rs` / `kem.rs`.
- M-23: `execute.rs` Poll/Cancel/Process dedicated path: accept an optional `Authentication` like `ClientBatch`.

### F-01..F-08 API completeness
Template for each missing Rust builder: copy an existing one in `crates/kmipkit-client/src/fluent.rs`
(e.g. `GetUsageAllocationBuilder`), add `RequestBuilder::<op>()`, setters for every request field of the
3.0 payload table (`docs/compliance/kmip-conformance-review/reports/rust-client.md` matrix lists them),
`build_request`, `validate`, `to_batch_item`, `execute`. Then:
- C: add `client_abi/fluent.rs` builder (grep `kmipkit_get_attribute_list_builder` for a template) and
  declare in both headers + manifest.
- Java: `bindings/java/src/main/java/org/kmipkit/fluent/<Op>Builder.java` + entry in `KmipClient`/request factory.
- Python: `bindings/python/src/kmipkit/fluent.py` + stub in `fluent.pyi`.
- F-03: add typed `ProtectionStorageMasks` (bitmask u32 list per §7.33) and use it in Create, Create Key
  Pair (add the missing setters), Register, Re-key, Re-certify, Derive Key, Create Split Key.
- F-04: add `pub use kmipkit_client::fluent::*; pub use kmipkit_client::{FluentBuildError, WireEncoding};`
  in `crates/kmipkit/src/lib.rs`.
- F-05: C `kmipkit_client_batch_set_protocol_version(batch, major, minor)` → `ClientBatch::with_protocol_version`;
  Java `ClientBatch.protocolVersion(...)`.
- F-07: add 3.0 operation constants to Java `KmipValues.Operation` and Python `protocol_values.Operation`
  via the generator (they exist as flat `V3_0_*`).

### CI-01 / CI-02 / D-02 Tooling (for whoever owns CI)
- Update `public-api.json` Python declarations `kmipkit.protocol_values.EphemeralMode*` →
  `kmipkit.protocol.EphemeralMode` (and `V3_0_EPHEMERAL_MODE_*` → `V3_0_EPHEMERAL_*`), then regenerate
  `bindings/python/src/kmipkit/_generated/public_api.py` and `bindings/java/.../generated/PublicApi.java`
  with `verification/api/generate.py --write` once that script works again.
- The new C symbols were registered as `declarationState: "declared"`; promote to `verified` after review.
- Run `python3 -B -m unittest discover -s verification/api/tests -p 'test_*.py'` and fix contract drift.

## 4. Findings not fixed by design / needing a decision
- D-01 Delete Attribute with no selector: spec table marks both optional; decide whether to reject client-side.
- Attestation Capable Indicator default `true`: arguably should default to omitted/false since the client
  cannot perform attestation; left `true` for compatibility, configurable since 6a21830.
- PKCS#11 flat encoding (47011ce) follows the official test vectors although §§7.26-7.30 tables show a
  wrapper Structure; confirm with the OASIS TC if possible.
- KMIP 3.0 is a working draft (13 Jul 2026); re-check tables when it is published.
