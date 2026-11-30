# KMIPKit Java binding review — KMIP 2.0 / 2.1 / 3.0 and Rust-core parity

Scope: `bindings/java` (src/main/java/org/kmipkit/**, native/kmipkit_jni.cpp, README, tests) at commit f19bdd6.
Baseline: `baseline/payloads.json`, `versiondiff.txt`, `msgdiff.txt`, spec texts `2.0.txt`/`2.1.txt`/`3.0.txt`.
Paths below are relative to the repository root `kmipkit/`. `BJ/` = `bindings/java/src/main/java/org/kmipkit/`.

## 0. Method and overall summary

* **Java to JNI:** I diffed every Java `native` declaration (584 names) against the `Java_org_kmipkit_*` symbols in
  `bindings/java/native/kmipkit_jni.cpp`. Only seven names had no literal symbol: `clientBatchItem{CreateGroup,Obliterate,CreateUser,CreateCredential,Deactivate,Encapsulate,Decapsulate}`.
  The `KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR` macro generates all seven (`bindings/java/native/kmipkit_jni.cpp:4576-4601`).
  Neither the JNI glue nor the FFI throws "unsupported" or "not implemented" for any operation constructor.
  **Result: no Java method is missing its native side.**
* **Requests:** all **64/64 C2S operations** have a Java request constructor in `ClientBatchItem` (the typed/extensions level).
  All **5 S2C operations** can be received and answered through `IncomingServerBatch` and `ServerRequestDispatcher`/`ServerRequestHandler`.
* **Typed responses:** 60/64 C2S operations have a typed response accessor on `ClientBatchItemResult`.
  Cancel, Poll, Process and Query Asynchronous Requests have typed accessors only through `Client.executeCancel/Poll/Process/QueryAsyncRequests` (`AsyncOperationOutcome`), not through `ClientBatchItemResult`.
* **Fluent API:** `org.kmipkit.fluent` covers **34/64** C2S operations. Destroy is covered only by the untyped `OperationBuilder`.
  The other 30 operations are available only at the typed level, and 12 of those have a fluent builder in Rust (`RequestBuilder`) but not in Java.
* **Version handling:** the protocol version is selected per `ClientConfiguration` (default 2.1).
  The Rust core enforces operation gating, tag gating, and the 3.0 header and batch-item rules, so Java inherits them.
  The 3.0 payload changes are not fully implemented: Seed, Object Class Mask, required Unique Identifier, optional Revocation Reason, and the Re-key Key Pair Unique Identifier.
* **Enum values:** the Java operation codes are correct, including PKCS#11 0x33 and 0x3C..0x42.
  Java does not reproduce the Rust `KemEncrypt`/`KemDecrypt` mis-assignment.
  Ephemeral (3.0) names are wrong, and the 3.0 Unique Identifier value "Re-Provision" (0x12) is missing.

Severity counts (F-06 counted as both High and Medium): High 3 · Medium 10 · Low 9 · Info 4.

---

## 1. Coverage matrix (op × build request / all request fields / parse response / API level / versions)

Legend
* **Build** = Java request constructor (`ClientBatchItem.*`, `BJ/extensions/ClientBatchItem.java`). ✔ = present; JNI side verified.
* **All req fields** = whether every field in `payloads.json` for that version can be set. ✔ = all; ◐ = partial (see note); ✘ = missing.
* **Parse resp** = typed accessor on `ClientBatchItemResult` (`BJ/extensions/ClientBatchItemResult.java`).
  T = all spec response fields typed; T+G = typed plus a generic TTLV copy; G = generic TTLV only; ◐ = partial.
* **API level** = **F** (fluent builder via `KmipClient.request()`, `BJ/fluent/FluentRequest.java`), **F◐** (fluent but limited), **X** (typed/extensions only), **G** (generic TTLV only).
* **Versions** = spec versions defining the operation, followed by Java availability. The core gates operations through `VersionGate.validate_operation` (`crates/kmipkit-client/src/execute.rs:8344-8355`).

| # | Operation (code) | Spec ver. | Build (Java) | All req fields | Parse resp | API level | Notes |
|---|---|---|---|---|---|---|---|
| 1 | Activate (0x12) | 2.0/2.1/3.0 | `activate(UID?)` | ✔ (2.x); ◐ 3.0 (UID optional, not required — F-07) | T `activateResponse` | F (`ActivateBuilder`, `activate(id)`) | |
| 2 | Add Attribute (0x0D) | all | `addAttribute(UID?, TtlvItem)` | ✔ 2.x; ◐ 3.0 (UID Text String only — F-08) | T (UID as String) | F (`AddAttributeBuilder`) | |
| 3 | Adjust Attribute (0x30) | all | `adjustAttribute(...)` | ✔ 2.x; ◐ 3.0 (F-07/F-08) | T | X | Rust has `adjust_attribute()` fluent (F-16) |
| 4 | Archive (0x15) | all | `archive(UID?)` | ✔ / ◐ 3.0 | T | F | |
| 5 | Cancel (0x19) | all | `cancel(CancelRequest)` | ✔ | ◐ only via `Client.executeCancel` → `AsyncCancelResponse` | X | F-13 |
| 6 | Certify (0x06) | all | `certify(...)` | ✔ | T+G | X | |
| 7 | Check (0x09) | all | `check(...)` | ✔ / ◐ 3.0 | T+G | X | Rust has `check()` fluent |
| 8 | Create (0x01) | all | `create(type, attrs, psm)` | ✔ | T | F (`CreateBuilder`, `createSymmetricKey`) | |
| 9 | Create Credential (0x3F) | 3.0 | `createCredentialFromFields`, `createCredential(TTLV)` | ✔ | T | F (`CreateCredentialBuilder`) | |
| 10 | Create Group (0x3C) | 3.0 | `createGroupFromAttributes`, `createGroup(TTLV)` | ✔ | T | F | |
| 11 | Create Key Pair (0x02) | all | `createKeyPair(6×TTLV)` | ✔ 2.x; **✘ Seed (3.0)** — F-02 | T | F◐ (`CreateKeyPairBuilder`: no PSM setters, no Seed) | F-02, F-17 |
| 12 | Create Split Key (0x28) | all | `createSplitKey(...)` | ✔ | ◐ `createSplitKeyUniqueIdentifiers()` | F (`CreateSplitKeyBuilder`) | |
| 13 | Create User (0x3E) | 3.0 | `createUserFromAttributes`, `createUser(TTLV)` | ✔ | T | F | |
| 14 | Deactivate (0x40) | 3.0 | `deactivateFromFields`, `deactivate(TTLV)` | ✔ (Reason is generic TTLV) | T | F | |
| 15 | Decapsulate (0x42) | 3.0 | `decapsulateFromFields` | ✔ | T | F | |
| 16 | Decrypt (0x20) | all | `decrypt(...)` | ✔ / ◐ 3.0 | T | F | |
| 17 | Delegated Login (0x2F) | all | `delegatedLogin(...)` | ✔ | T+G (ticket) | X | |
| 18 | Delete Attribute (0x0F) | all | `deleteAttribute(...)` | ✔ / ◐ 3.0 | T | F | |
| 19 | Derive Key (0x05) | all | `deriveKey(...)` | ✔ | T+G | X | Rust has `derive_key()` fluent |
| 20 | Destroy (0x14) | all | `destroy(UID?)` | ✔ / ◐ 3.0 | T | F◐ (`OperationBuilder` only; Rust has `DestroyBuilder`) | |
| 21 | Discover Versions (0x1E) | all | `discoverVersions()` | **✘ Protocol Version list cannot be sent** — F-01 | T `supportedVersions()` | X | Rust has `discover_versions().protocol_versions(...)` |
| 22 | Encapsulate (0x41) | 3.0 | `encapsulateFromFields` | ✔ | T | F | |
| 23 | Encrypt (0x1F) | all | `encrypt(...)` | ✔ / ◐ 3.0 | T | F | |
| 24 | Export (0x2B) | all | `export(...)` | ✔ / ◐ 3.0 | T+G (Any Object as TTLV) | X | |
| 25 | Get (0x0A) | all | `get(...)` | ✔ / ◐ 3.0 | T+G (object as TTLV) | F (`GetBuilder`; `get(id)` → `OperationBuilder`) | |
| 26 | Get Attribute List (0x0C) | all | `getAttributeList(UID?)` | ✔ / ◐ 3.0 (text UID only) | T | F | |
| 27 | Get Attributes (0x0B) | all | `getAttributes(UID?, refs)` | ✔ / ◐ 3.0 | T (UID String) + G attrs | F | |
| 28 | Get Constraints (0x38) | 2.1/3.0 | `getConstraints()` | ✔ (empty) | G (`responseTtlv`) | X | Rust has `get_constraints()` fluent |
| 29 | Get Usage Allocation (0x11) | all | `getUsageAllocation(...)` | ✔ / ◐ 3.0 | T+G | X | Rust has fluent |
| 30 | Hash (0x27) | all | `hash(...)` | ✔ | T+G | F | |
| 31 | Import (0x2A) | all | `importObject(...)` | ✔ | T+G | X | |
| 32 | Interop (0x34) | all | `interop(...)` | ✔ | G (empty payload) | X | |
| 33 | Join Split Key (0x29) | all | `joinSplitKey(...)` | ✔ | T+G | X | |
| 34 | Locate (0x08) | all | `locate(...)` | ✔ 2.x; **✘ Object Class Mask (3.0)** — F-03 | T | F◐ (`LocateBuilder.objectGroupMember` only) | Object Group Member is rejected for 3.0 by the core tag gate |
| 35 | Log (0x2C) | all | `log(bytes)` | ✔ | G (empty) | X | |
| 36 | Login (0x2D) | all | `login(...)` | ✔ | T+G | X | |
| 37 | Logout (0x2E) | all | `logout(ticket)` | ✔ | T (boolean) | X | |
| 38 | MAC (0x23) | all | `mac(...)` | ✔ / ◐ 3.0 | T+G | F | |
| 39 | MAC Verify (0x24) | all | `macVerify(...)` | ✔ / ◐ 3.0 | T+G | F | |
| 40 | Modify Attribute (0x0E) | all | `modifyAttribute(...)` | ✔ / ◐ 3.0 | T | X | Rust has fluent |
| 41 | Obliterate (0x3D) | 3.0 | `obliterateFromIdentifier` | ✔ | T (boolean, empty payload) | F | |
| 42 | Obtain Lease (0x10) | all | `obtainLease(UID?)` | ✔ / ◐ 3.0 | T+G | X | Rust has fluent |
| 43 | PKCS#11 (0x33) | all | `pkcs11(...)` | ✔ (structures as TTLV) | T+G | X | |
| 44 | Ping (0x3B) | 2.1/3.0 | `ping()` | ✔ | T (boolean) | F | |
| 45 | Poll (0x1A) | all | `poll(PollRequest)` | ✔ | ◐ `Client.executePoll` → payload as generic TTLV | X | F-13 |
| 46 | Process (0x3A) | 2.1/3.0 | `process(ProcessRequest)` | ✔ | ◐ via `Client.executeProcess` | X | F-13 |
| 47 | Query (0x18) | all | `query(int[], String[])` | ✔ (Object Groups also accepted in 3.0 — F-19) | T except Credential Information (3.0) — F-12 | X | Rust has fluent |
| 48 | Query Asynchronous Requests (0x39) | 2.1/3.0 | `queryAsyncRequests(...)` | ✔ | ◐ no typed Asynchronous Request list | X | F-13 |
| 49 | RNG Retrieve (0x25) | all | `rngRetrieve(int)` | ✔ | T+G | X | Rust has fluent |
| 50 | RNG Seed (0x26) | all | `rngSeed(bytes)` | ✔ | T+G | X | Rust has fluent |
| 51 | Re-Provision (0x35) | all | `reprovision(...)` | ✔ | T+G | X | |
| 52 | Re-certify (0x07) | all | `recertify(...)` | ✔ / ◐ 3.0 | T+G | F | |
| 53 | Re-key (0x04) | all | `rekey(...)` | ✔ / ◐ 3.0 | T+G | F | |
| 54 | Re-key Key Pair (0x1D) | all | `rekeyKeyPair(...)` | ✔ 2.x; **✘ 3.0 (wrong tag)** — F-04 | T+G | F | |
| 55 | Recover (0x16) | all | `recover(UID?)` | ✔ / ◐ 3.0 | T | F | |
| 56 | Register (0x03) | all | `register(RegisterRequest)` | ✔ | T+G | F | |
| 57 | Revoke (0x13) | all | `revoke(RevokeRequest)` | ✔ 2.x; ◐ 3.0 (Reason forced — F-05) | T+G | F◐ (reason required) | |
| 58 | Set Attribute (0x31) | all | `setAttribute(...)` | ✔ / ◐ 3.0 | T | F | |
| 59 | Set Constraints (0x37) | 2.1/3.0 | `setConstraints(TTLV)` | ✔ | G (empty) | X | |
| 60 | Set Defaults (0x36) | 2.1/3.0 | `setDefaults(TTLV?)` | ✔ | G (empty) | X | |
| 61 | Set Endpoint Role (0x32) | all | `setEndpointRole(role, vendor?)` | ✔ (+ non-spec Vendor Identification — F-20) | T | X | `Client.setEndpointRole` also exists |
| 62 | Sign (0x21) | all | `sign(...)` | ✔ / ◐ 3.0 | T+G | F | |
| 63 | Signature Verify (0x22) | all | `signatureVerify(...)` | ✔ / ◐ 3.0 | T+G | F | |
| 64 | Validate (0x17) | all | `validate(...)` | ✔ | T+G | X | |

Counts: F = 34 (Destroy counted as F◐), X = 30, G-only = 0, missing = 0.
2.0 has 51 C2S operations, 2.1 has 57 and 3.0 has 64. The core gate rejects the 2.1-only operations under 2.0 and the 3.0-only operations under 2.x.

### S2C operations (§6.2) — Java acts as the client endpoint receiving server requests

| Operation | Receive/parse request | Build response | All fields | Notes |
|---|---|---|---|---|
| Discover Versions | `IncomingServerBatch.itemDiscoverVersions`, `handleDiscoverVersions(clientVersions, out)` | ✔ via dispatcher; `S2cUtilities.negotiateDiscoverVersions*` | ✔ | |
| Notify | `handleNotify(item, uid, attributesTtlv, deletedAttributeReferencesTtlv)` | status only (no payload) | ✔ | default handler returns Operation Not Supported |
| Put | `IncomingServerBatch.itemPutV2`, `handlePut(putFunction, uid, replacedUid, objectTtlv, attributesTtlv)` | status only | ✔ | |
| Query | `handleQuery(item, queryFunctionFlags, S2cCapabilities)` | `S2cCapabilities`: Operation, Object Type, Vendor Identification, Extension Information only | ◐ — F-14 | |
| Set Endpoint Role | `handleSetEndpointRole(item, role, vendor?, S2cEndpointRoleResponse)` | ✔ | ✔ (+ non-spec vendor) | |

`BJ/extensions/ServerRequestHandler.java:8-50`, `BJ/extensions/IncomingServerBatch.java:41-100`, `BJ/extensions/S2cCapabilities.java:14-18`.

---

## 2. Findings

### F-01 — Discover Versions cannot carry the client's Protocol Version list
* Severity: **High** · Versions: 2.0, 2.1, 3.0 · Spec: §6.1.16 (2.1) / Discover Versions request payload: "Protocol Version — No, MAY be repeated".
* Evidence: `BJ/extensions/ClientBatchItem.java:70-73` (`discoverVersions()` has no parameters); `bindings/java/native/kmipkit_jni.cpp` → `kmipkit_client_batch_item_discover_versions(out)` (`crates/kmipkit-ffi/src/extension_registry.rs:4670-4680`) has no version input.
  Rust supports the list: `DiscoverVersionsRequest::with_versions` (`crates/kmipkit-protocol/src/discover_versions.rs:51`) and `DiscoverVersionsBuilder::protocol_versions` (`crates/kmipkit-client/src/fluent.rs:~6648`).
* Explanation: a Java client can only send an empty Discover Versions request, which asks the server for every version it supports. It cannot offer its own version list for negotiation as the spec allows. This is both a spec field gap and a Rust parity gap; the FFI is also missing this input.

### F-02 — Create Key Pair "Seed" (3.0) cannot be set
* Severity: **Medium** · Versions: 3.0 · Spec: 3.0 §6.1.x Create Key Pair request (versiondiff: Seed added, No).
* Evidence: `BJ/extensions/ClientBatchItem.java:476-489` (six TTLV structures, no Seed); `BJ/fluent/CreateKeyPairBuilder.java:47-210` (no `seed`).
  Rust has it: `crates/kmipkit-protocol/src/create_key_pair.rs:113-117` (`with_seed`) and `crates/kmipkit-client/src/fluent.rs:3673-3678` (`seed`). The FFI exposes no Create Key Pair seed input.
* Explanation: deterministic or seeded PQC key-pair generation (ML-KEM/ML-DSA seeds) is not reachable from Java.

### F-03 — Locate "Object Class Mask" (3.0) cannot be set; the only filter offered is rejected in 3.0
* Severity: **Medium** · Versions: 3.0 · Spec: 3.0 Locate request (Object Group Member replaced by Object Class Mask); tag 0x42019F.
* Evidence: `BJ/extensions/ClientBatchItem.java:946-964` and `BJ/fluent/LocateBuilder.java:49` expose only `objectGroupMember`.
  The core rejects tag 0x4200AC under 3.0 (`crates/kmipkit-protocol/src/version_gate.rs:185`). Rust supports `with_object_class_mask` (`crates/kmipkit-protocol/src/locate.rs:162`), but neither the FFI nor Java exposes it.
* Explanation: 3.0 Locate cannot filter by User/System object class from Java, which is a parity gap with Rust.

### F-04 — Re-key Key Pair under 3.0 sends "Private Key Unique Identifier" instead of "Unique Identifier"
* Severity: **High** · Versions: 3.0 · Spec: 3.0 Re-key Key Pair request — "Unique Identifier, Yes" (2.x: "Private Key Unique Identifier, No").
* Evidence: `BJ/extensions/ClientBatchItem.java:605-630` (`privateKeyUniqueIdentifier`); `BJ/fluent/RekeyKeyPairBuilder.java:27`.
  The core always encodes tag 0x420066 (`crates/kmipkit-protocol/src/rekey_key_pair.rs:17,141`) and does no version-dependent mapping (no reference in `crates/kmipkit-client/src`).
* Explanation: under 3.0 the payload uses the wrong tag and omits the required Unique Identifier, so a conformant 3.0 server should reject it. Java inherits this from the core and also keeps the 2.x name.

### F-05 — Revoke always requires Revocation Reason (optional in 3.0)
* Severity: **Low** · Versions: 3.0 · Spec: 3.0 Revoke request — Revocation Reason "No".
* Evidence: `BJ/extensions/RevokeRequest.java:24-25` throws if reason is null; `BJ/fluent/RevokeBuilder.java:25-31` takes the reason in the constructor. The core requires it as well (`crates/kmipkit-protocol/src/revoke.rs:67,75`).
* Explanation: a 3.0 Revoke without a reason cannot be expressed. This is over-restrictive but still interoperable.

### F-06 — Ephemeral cannot be set on a request batch item; 3.0 Ephemeral enumeration names are wrong
* Severity: **High** (names) / **Medium** (setter) · Versions: all (setter), 3.0 (names) · Spec: §8.3/§8.1.3 Request Batch Item "Ephemeral — No"; 3.0 §11.21 Table 564/565: Data=0x1, Empty=0x2, Unique Identifier=0x3. In 2.x Ephemeral is a Boolean.
* Evidence: `BJ/extensions/ClientBatchItem.java` has no ephemeral setter (only `withExtension`/`withUniqueBatchItemId`, `:1785-1812`). The Rust `ClientBatchItem` has none either (`crates/kmipkit-client/src/execute.rs:8953-8958` destructures `request, unique_batch_item_id, message_extensions`).
  `BJ/protocol/EphemeralMode.java:4-30` defines `NO=1, IMMEDIATE=2, RETAIN_ON_FAILURE=3` and cites "§3.44"; `BJ/protocol/KmipValues.java:4534-4541` re-exports these names. The same names come from `crates/kmipkit-protocol/src/enums.rs`.
* Explanation: the numeric values match, but the names and documented semantics ("destroy immediately", "retain on failure") are invented. The spec meanings are "omit Data", "empty payload" and "return only the UID", and the correct section is §11.21. Read-only views exist (`BJ/message/RequestBatchItemView.java:33-48`), but callers cannot ask for an ephemeral response.

### F-07 — 3.0 "Unique Identifier REQUIRED" is not enforced (about 25 operations)
* Severity: **Medium** · Versions: 3.0 · Spec: versiondiff — Activate, Add/Adjust/Delete/Modify/Set Attribute, Archive, Check, Decrypt, Destroy, Encrypt, Export, Get, Get Attribute List, Get Attributes, Get Usage Allocation, MAC, MAC Verify, Obtain Lease, Re-certify, Re-key, Re-key Key Pair, Recover, Revoke, Sign and Signature Verify change from "No" to "Yes".
* Evidence: the `@Nullable UniqueIdentifier` constructors (for example `BJ/extensions/ClientBatchItem.java:862, 876, 890, 904, 918, 1541, 1615, 1662`). Javadoc still says "optional" (for example `:861`).
  I found no version-dependent presence check in `crates/kmipkit-client/src/execute.rs:8360-8392` (`validate_batch`) or in `version_gate.rs`.
* Explanation: under 3.0, Java (through the core) sends payloads without the required UID and relies on 2.x implicit-placeholder semantics. In 3.0 the placeholder must be expressed as the Unique Identifier enumeration value "ID Placeholder".

### F-08 — Attribute operations accept only Text String UIDs, so the 3.0 "ID Placeholder" enumeration is impossible
* Severity: **Medium** · Versions: 3.0 (also limits 2.x Enumeration/Integer UIDs) · Spec: §2.x Unique Identifier (Text String / Enumeration / Integer); 3.0 Unique Identifier Enumeration (Table 607).
* Evidence: `BJ/extensions/ClientBatchItem.java:980-984, 999-1004, 1052-1056, 1083-1087, 1137-1141, 1174-1178, 1209-1213` reject non-TEXT_STRING UIDs.
  The fluent builders use `uniqueIdentifier(String)` (`BJ/fluent/AddAttributeBuilder.java:45`, `SetAttributeBuilder.java:45`, `DeleteAttributeBuilder.java:41`), and responses return `String` (`ClientBatchItemResult.java:1588-1665, 1415-1436`). The core models these as `Option<String>` (`crates/kmipkit-protocol/src/add_attribute.rs:25`, `set_attribute.rs:26`).
* Explanation: combined with F-07, a 3.0 batch such as Create followed by Add Attribute on the placeholder cannot be expressed from Java.

### F-09 — 3.0 Unique Identifier enumeration value Re-Provision (0x12) is missing
* Severity: **Low** · Versions: 3.0 · Spec: 3.0 §11.60 Table 607 (Re-Provision 0x00000012, Create User 0x13, Create Group 0x14, Create Credential 0x15).
* Evidence: `BJ/protocol/KmipValues.java:3572-3607` stops at 0x11; the 3.0 additions at `:4329-4345` define only 0x13-0x15.
* Explanation: the value 0x12 has no name or constant, so `v3_0UniqueIdentifierName(0x12)` returns null.

### F-10 — `KmipValues` is a 2.1 catalog; 3.0 operations are flat constants outside `Operation`
* Severity: **Low** · Versions: 3.0 · Spec: 3.0 §11.37 Table 584.
* Evidence: `BJ/protocol/KmipValues.java:3` ("Generated KMIP 2.1 named values"); `Operation` ends at `PING=0x3B` (`:1447`) and `Operation.name(0x3C..0x42)` returns null (`:1449-1512`). The 3.0 values exist only as `V3_0_OPERATION_*` (`:3950-3962`) plus `v3_0OperationName` (`:3964`).
* Explanation: the values are correct (Create Group 0x3C … Decapsulate 0x42, PKCS#11 0x33 at `:1431`). However, generic code that uses `KmipValues.Operation.name()` or `ClientBatchItem.operation()` (javadoc "KMIP 2.1 Operation Enumeration", `ClientBatchItem.java:63`) cannot name the 3.0 operations. Similarly, `Data`, `CredentialType`, `ObjectType` and `QueryFunction` keep their 3.0 additions in separate `V3_0_*` constants.

### F-11 — Message-header fields that cannot be set from Java
* Severity: **Medium** · Versions: all · Spec: §8.2/§8.1.2 Request Header.
* Evidence: `BJ/extensions/ClientBatch.java:23-140` offers only Authentication, Asynchronous Indicator, Time Stamp, Batch Order Option, Batch Error Continuation Option and Client Correlation Value.
  There is no setter for Maximum Response Size (the core sets it only for Create Split Key: `crates/kmipkit-client/src/execute.rs:8942-8951`), Server Correlation Value, Attestation Type, or Attestation Capable Indicator (always `true`: `execute.rs:8907-8911`). There is also no per-batch protocol version (F-15).
* Explanation: several Request Header fields defined in all three versions are unreachable. `addErrorContinuationValue` (`ClientBatch.java:110`) is also named and documented as if it took a list, but the spec field is a single Enumeration.

### F-12 — Query response "Credential Information" (3.0) has no typed accessor
* Severity: **Low** · Versions: 3.0 · Spec: 3.0 Query response (Credential Information, tag 0x4201B2).
* Evidence: `BJ/extensions/QueryResponse.java:18-31` (tag list has no 0x4201B2) and `:97-145` (accessors).
* Explanation: the field is reachable only through `unknownItems()`/`rawView()`, as an "unknown" field. The 2.1 fields are all typed, and the tag constants match the spec.

### F-13 — Async operations have no typed accessor on `ClientBatchItemResult`; QAR and Poll payloads are untyped
* Severity: **Medium** · Versions: all (Cancel/Poll), 2.1/3.0 (Process/QAR) · Spec: §6.1.5 Cancel, §6.1.39 Poll, Process, Query Asynchronous Requests.
* Evidence: `BJ/extensions/ClientBatchItemResult.java:136-788` has no cancel, poll, process or QAR accessor. Typed access exists only via `Client.executeCancel/Poll/Process/QueryAsyncRequests` → `AsyncOperationOutcome` (`BJ/extensions/AsyncOperationOutcome.java:94-115`).
  `AsyncQueryAsyncRequestsResponse.java:9-25` exposes only pending state and the correlation value, not the list of Asynchronous Request structures. A Poll result's inner operation response is returned as a generic `responsePayloadTtlv` (`AsyncOperationOutcome.java:86`).
  Rust offers `cancel_response`/`poll_response`/`process_response`/`query_async_requests_response` on the batch-item response (`crates/kmipkit-client/src/execute.rs`, impl list after line 1330).
* Explanation: these operations can be added to a `ClientBatch`, but their results can then only be read as raw TTLV. QAR responses always need manual TTLV walking.

### F-14 — The S2C Query response cannot advertise most spec fields
* Severity: **Low** · Versions: all · Spec: §6.2.4 S2C Query response (Server Information, Attestation Type, RNG Parameters, Profile Information, Validation Information, Capability Information, Client Registration Method).
* Evidence: `BJ/extensions/S2cCapabilities.java:14-18` (Operation, Object Type, Vendor Identification, Extension tags/Information only); `BJ/extensions/S2cUtilities.java:128-183`.
  `ServerRequestHandler.handleQuery` receives Query Functions as a `long` bitmask (`ServerRequestHandler.java:36-39`), so extension Query Function values (0x8XXXXXXX) cannot be represented. **Needs confirmation** of how the native layer maps them.
* Explanation: a Java endpoint answering a server's Query can describe only a subset of its capabilities.

### F-15 — Protocol version can be chosen only per configuration, not per batch or exchange
* Severity: **Medium** (parity) · Versions: all.
* Evidence: `BJ/extensions/ClientConfiguration.java:34` (default 2.1) and `:49` (`withProtocolVersion`). `ClientBatch` has no version API (`ClientBatch.java:23-140`), and `RequestOptions` contains only timeouts (`BJ/extensions/RequestOptions.java`).
  Rust has `ClientBatch::with_protocol_version`/`force_kmip_version` (`crates/kmipkit-client/src/execute.rs:1687-1702`) and `RequestOptions::protocol_version` (`execute.rs:8331-8334`).
* Explanation: a Java application must build a separate `ClientConfiguration` and `Client` (and therefore a separate connection) to mix 2.x and 3.0 exchanges, which also complicates post-Discover-Versions negotiation.

### F-16 — Fluent API covers only 34/64 operations; 12 Rust fluent builders are missing in Java
* Severity: **Medium** · Versions: all.
* Evidence: `BJ/fluent/FluentRequest.java:15-94`. The Rust `RequestBuilder` (`crates/kmipkit-client/src/fluent.rs:375-…`) also offers `discover_versions`, `query`, `check`, `obtain_lease`, `modify_attribute`, `adjust_attribute`, `derive_key`, `get_constraints`, `get_usage_allocation`, `rng_retrieve`, `rng_seed` and a dedicated `destroy` builder, none of which Java has.
* Explanation: 30 operations are available only through long positional `ClientBatchItem` factories with many nullable parameters (for example `decrypt` has 9 parameters and `rekeyKeyPair` has 8). Neither Rust nor Java provides a fluent builder for Cancel, Poll, Process, QAR, Certify, Delegated Login, Export, Import, Interop, Join Split Key, Log, Login, Logout, PKCS#11, Re-Provision, Set Constraints, Set Defaults, Set Endpoint Role or Validate.

### F-17 — Fluent field gaps compared with the typed layer
* Severity: **Low** · Versions: all / 3.0.
* Evidence and explanation:
  * `CreateKeyPairBuilder` has no Common/Private/Public Protection Storage Masks setters (`BJ/fluent/CreateKeyPairBuilder.java:47-190`), although the typed `createKeyPair` accepts them. It also has no Seed (F-02).
  * `FluentRequest.get(UniqueIdentifier)` returns an `OperationBuilder` without key-format, wrap or compression options, while the overload `get()` returns a full `GetBuilder` (`FluentRequest.java:44-45`). Two overloads with the same name return different builder types.
  * `destroy(id)` exists only as an `OperationBuilder` (`FluentRequest.java:46`).

### F-18 — Fluent ergonomics and consistency
* Severity: **Low** · Versions: n/a.
* Evidence and explanation:
  * **Lifecycle (AutoCloseable):** most builders are `AutoCloseable` (`TypedOperationBuilder`, `CryptoOperationBuilder`, `CreateKeyPairBuilder`, `Kmip30BuilderBase`). `OperationBuilder` (`BJ/fluent/OperationBuilder.java:10`) and `RevokeBuilder` (`BJ/fluent/RevokeBuilder.java:15`) are not, although `RevokeBuilder` holds no native state.
    `HashResponse`, `MacResponse`, `MacVerifyResponse`, `SignResponse`, `SignatureVerifyResponse` and `CreateKeyPairResponse` own or return `TtlvStructure` but do not implement `AutoCloseable`, while their siblings (`EncryptResponse`, `RekeyResponse`, …) do (`ClientBatchItemResult.java:1918-2050`). They rely on the `Cleaner` backstop (`BJ/internal/NativeHandle.java:15-26`).
  * **Naming:** there are four base hierarchies (`TypedOperationBuilder`, `AttributeCollectionBuilder`, `CryptoOperationBuilder`, `Kmip30BuilderBase`) plus standalone builders, with inconsistent method names. Examples: `asynchronousIndicator` vs `withAsynchronousIndicator` (`CreateBuilder.java:73`); `uniqueIdentifier(String)` vs `uniqueIdentifier(UniqueIdentifier)`; `objectType(long)` vs `RegisterRequest.create(int objectType, …)` (`BJ/extensions/RegisterRequest.java:22`).
  * **Return types:** `execute` returns the batch-level `ClientBatchResponse`, whereas Rust returns a single `ClientBatchItemResponse`. Only `CreateBuilder.executeOne` (`CreateBuilder.java:111-121`) returns an item result.
  * **Duplicate records:** `ProtocolVersion` exists as three different records (`BJ/extensions/ProtocolVersion.java:4`, `BJ/message/ProtocolVersion.java:4`, `BJ/protocol/VersionGate.java:16`), and `S2cUtilities` and `ServerRequestHandler` use the `VersionGate` one.
  * **UID kinds:** the crypto builders reject `UniqueIdentifier.Kind.IDENTIFIER` (`BJ/fluent/CryptoBuilderFields.java:46`), while the KMIP 3.0 builders accept it (`Kmip30OperationHandle.java:85-96`).
  * **Positive points:** required parameters are mostly constructor or factory arguments (for example `decapsulate(id, ciphertext)`, `locate(attributes)`). Exceptions are unchecked and consistent (`KmipException`/`InvalidInputException`/`ClientOperationException`). Nullability is annotated with JSpecify, and secret byte arrays are copied and wiped.

### F-19 — Query "Object Groups" is accepted in 3.0 (2.1-only field)
* Severity: **Low** · Versions: 3.0 · Spec: versiondiff — Query request has Object Groups only in 2.1.
* Evidence: `BJ/extensions/ClientBatchItem.java:96-133`. The core tag span for 0x420166 is `since(V2_1)` with no removal (`crates/kmipkit-protocol/src/version_gate.rs:158`), so it is not rejected under 3.0. Under 2.0 it is rejected.

### F-20 — Set Endpoint Role carries a non-standard Vendor Identification
* Severity: **Low** · Versions: all · Spec: §6.1.54/§6.2.5 (2.1) — the request and response contain only Endpoint Role.
* Evidence: `BJ/extensions/ClientBatchItem.java:1862-1870`; `ClientBatchItemResult.SetEndpointRoleResponse` (`:795-811`); `ServerRequestHandler.java:45-49`; core `crates/kmipkit-protocol/src/set_endpoint_role.rs:140-176`.
* Explanation: if a Vendor Identification (0x42009D) is supplied it is encoded into the payload, which goes beyond the spec table. Omitting it is conformant.

### F-21 — The README quick example does not compile against the current API
* Severity: **Medium** (documentation) · Versions: n/a.
* Evidence: `bindings/java/README.md:10-32` uses APIs that do not exist:
  * `ClientConfiguration.defaults()`; only `create(ClientExtensionRegistry)` exists (`BJ/extensions/ClientConfiguration.java:25`).
  * `TransportConfiguration.rawTls(...)`; `rawTls` is a `Builder` instance method (`TransportConfiguration.java:150,209`).
  * `.clientIdentityPemFiles`/`.trustCaPemFile`; the API has `clientIdentityFiles` and `trustCertificateFiles`.
  * `Client.createSymmetricKey()` and `Client.activate(...)`; these live on `client.KmipClient.request()`.
  * `KeyUsage.ENCRYPT | KeyUsage.DECRYPT` on an `enum` (`BJ/protocol/KeyUsage.java:6`).
  * `execute()` without `CodecLimits`.
* Explanation: the only usage documentation for the binding is wrong. The README also says nothing about version selection or the 3.0 limitations.

### Informational
* **I-1:** Java 3.0 operation codes are correct (`KmipValues.java:3950-3962`), and the client sends 0x3C..0x42 correctly (`crates/kmipkit-client/src/execute.rs:273-290`). The Rust `enums.rs` `OperationCode` defect (`KemEncrypt=0x3C`/`KemDecrypt=0x3D`, missing PKCS#11 and 0x3E..0x40) is **not** used by Java.
* **I-2:** I spot-checked the 3.0 constants against 3.0 §11 and they match: Object Type 0x0B..0x10, Credential Type Password 7 / Certificate 8, Query Function Credential Information 0x0F, KEM Algorithm 1..3, Cryptographic Algorithm ML-KEM-512 0x39 … SecP256r1MLKEM768 0x5D, Data Encapsulate 8 / Decapsulate 9, Deactivation Reason Code 1..4, and every 3.0 tag 0x420190..0x4201CB (60 tags).
* **I-3:** The 3.0 message changes are enforced by the core for Java callers. Batch Count is omitted when major ≥ 3 (`execute.rs:8929-8938`). Batch Order Option and Unique Batch Item ID are rejected in 3.0 (`crates/kmipkit-protocol/src/message/validation.rs:468-476`, `execute.rs:8382`, `version_gate.rs:186-188`). The 3.0 response header without Batch Count is accepted (`validation.rs:552-571`), and `RequestHeaderView/ResponseHeaderView.wireBatchCount()` reports 0 when it is absent (`BJ/message/RequestHeaderView.java:54`).
* **I-4:** The 3.0 draft operations are reachable at two levels: typed (`*FromAttributes`/`*FromFields`) and raw TTLV (`createGroup(TtlvStructure)` …, `ClientBatchItem.java:431-471`, documented as an "opt-in draft route"). Both are version-gated by the core.

---

## 3. Rust-core parity summary (fluent.rs `RequestBuilder`, execute.rs `ClientBatchItem`)

| Rust capability | Java | Ref |
|---|---|---|
| `RequestBuilder::{discover_versions, query, check, obtain_lease, modify_attribute, adjust_attribute, derive_key, get_constraints, get_usage_allocation, rng_retrieve, rng_seed, destroy}` | missing in fluent (typed-only) | F-16 |
| `DiscoverVersionsBuilder::protocol_versions` / `DiscoverVersionsRequest::with_versions` | missing (also in FFI) | F-01 |
| `CreateKeyPairBuilder::seed` | missing (also in FFI) | F-02 |
| `LocateRequest::with_object_class_mask` | missing (also in FFI) | F-03 |
| `ClientBatch::with_protocol_version` / `force_kmip_version`, `RequestOptions::protocol_version` | missing | F-15 |
| `ClientBatchItemResponse::{cancel_response, poll_response, process_response, query_async_requests_response}` | only via `Client.execute*` → `AsyncOperationOutcome` | F-13 |
| `ClientBatchItem::{discover_versions, ping, query, query_with_limits, set_endpoint_role, cancel, poll, process, query_async_requests, register, create_group…decapsulate (typed + _draft), with_unique_batch_item_id, with_extension}` | present | — |
| Ephemeral on request batch item | absent in both | F-06 |

Java has no operations that Rust lacks.
