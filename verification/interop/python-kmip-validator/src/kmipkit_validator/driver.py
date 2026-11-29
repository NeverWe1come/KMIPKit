from __future__ import annotations

from contextlib import nullcontext

import hashlib
import re
import uuid
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Protocol
from .isolation import AttemptContext
from .contract import DEFAULT_CATALOG, load_catalog
from .models import TestCase


@dataclass(frozen=True)
class ExecutionOutcome:
    success: bool
    result_reason: str = ""


class KmipDriver(Protocol):
    def execute_case(self, test_case: TestCase, attempt: AttemptContext) -> ExecutionOutcome:
        ...


class LocalRecipeUnavailable(Exception):
    """A documented API-model gap for one local catalog recipe."""


_TTLV_TYPE_NAMES = (
    "Structure",
    "Integer",
    "Long Integer",
    "Big Integer",
    "Enumeration",
    "Boolean",
    "Text String",
    "Byte String",
    "Date Time",
    "Interval",
    "Date Time Extended",
)
_TTLV_TYPE_KINDS = {
    "Structure": "structure",
    "Integer": "integer",
    "Long Integer": "long_integer",
    "Big Integer": "big_integer",
    "Enumeration": "enumeration",
    "Boolean": "boolean",
    "Text String": "text",
    "Byte String": "bytes",
    "Date Time": "date_time",
    "Interval": "interval",
    "Date Time Extended": "date_time_extended",
}
_FIELD_TYPE_FALLBACKS = {
    "Any Object (Section 2)": {"Structure"},
    "All Objects": {"Boolean"},
    "Adjustment Value": {"Integer"},
    "Certificate Request Unique Identifier": {"Text String", "Enumeration", "Integer"},
    "Interop Identifier": {"Text String"},
    "Private Key Unique Identifier": {"Text String", "Enumeration", "Integer"},
    "Public Key Unique Identifier": {"Text String", "Enumeration", "Integer"},
    "Common Protection Storage Masks": {"Structure"},
    "Private Protection Storage Masks": {"Structure"},
    "Public Protection Storage Masks": {"Structure"},
    "Request Count": {"Integer"},
    "Replaced Unique Identifier": {"Text String", "Enumeration", "Integer"},
    "Time Stamp": {"Date Time"},
    "Ephemeral": {"Boolean"},
    "Request Payload": {"Structure"},
    "Response Payload": {"Structure"},
    "Server Hashed Password": {"Structure"},
    "Vendor-Specific": {"Structure"},
    "Credential Value": set(_TTLV_TYPE_NAMES),
    "Attribute Value": set(_TTLV_TYPE_NAMES),
    "Any attribute in §4 - Object Attributes": set(_TTLV_TYPE_NAMES),
}


@lru_cache(maxsize=1)
def _catalog_model_data() -> tuple[
    dict[str, dict[str, Any]], dict[str, set[str]], dict[str, dict[str, Any]]
]:
    """Load only checked-in normative test metadata, never KMIPKit source code."""
    import json

    root = Path(__file__).resolve().parents[5]
    shared = json.loads(
        (root / "verification/interop/shared/catalog/kmipkit-2x-matrix-catalog.json").read_text(encoding="utf-8")
    )
    source = json.loads((root / "verification/conformance/catalog/kmip-2.1.json").read_text(encoding="utf-8"))
    target_by_id = {target["target_id"]: target for target in shared["normative_targets"]}
    element_types_by_name: dict[str, set[str]] = {}

    def types_in(text: str) -> set[str]:
        normalized = text.replace("-", " ")
        found: set[str] = set()
        for name in sorted(_TTLV_TYPE_NAMES, key=len, reverse=True):
            pattern = re.escape(name).replace(r"\ ", r"[\s-]+")
            if re.search(rf"(?<![A-Za-z]){pattern}(?![A-Za-z])", normalized, re.IGNORECASE):
                found.add(name)
        return found

    for element in source.get("elements", []):
        types: set[str] = set()
        for field in ("source_encoding", "value_type"):
            if isinstance(element.get(field), str):
                types.update(types_in(element[field]))
        for alternative in element.get("value_type_alternatives", []):
            if isinstance(alternative, str):
                types.update(types_in(alternative))
        kind = element.get("kind")
        if kind in {"attribute_structure", "object_structure", "operation_structure", "credential"}:
            types.add("Structure")
        if kind == "enumeration":
            types.add("Enumeration")
        elif kind == "bitmask":
            types.add("Integer")
        if types:
            element_types_by_name.setdefault(element.get("name", ""), set()).update(types)

    return target_by_id, element_types_by_name, {
        element["element_id"]: element for element in source.get("elements", [])
    }


class PythonKmipDriver:
    """Execute explicit typed recipes through the independently installed package."""

    _DRAFT_CREATE = {"Create Group", "Create User", "Create Credential"}
    _DRAFT_KEM = {"Encapsulate", "Decapsulate"}
    _DRAFT = _DRAFT_CREATE | _DRAFT_KEM | {"Deactivate", "Obliterate"}

    _HIGH_LEVEL_OPERATIONS = {
        "Add Attribute", "Adjust Attribute", "Check", "Delete Attribute", "Get Attributes",
        "Discover Versions", "Get Attribute List", "Modify Attribute", "Set Attribute",
        "Query", "Query Asynchronous Requests", "Cancel", "Poll",
    }
    _FLUENT_OPERATIONS = _DRAFT | {
        "Create", "Create Key Pair", "Create Split Key", "Register", "Re-certify", "Certify",
        "Discover Versions", "Query", "Ping", "Check", "Export", "Import",
        "RNG Retrieve", "RNG Seed", "Derive Key", "Validate", "Join Split Key",
        "Obtain Lease", "Get Usage Allocation", "Modify Attribute",
        "Get", "Get Attributes", "Get Attribute List", "Locate",
        "Activate", "Archive", "Recover", "Destroy", "Revoke", "Re-key", "Re-key Key Pair",
        "Add Attribute", "Set Attribute", "Delete Attribute",
        "Encrypt", "Decrypt", "Hash", "MAC", "MAC Verify", "Sign", "Signature Verify",
        "Cancel", "Poll",
    }
    _OPERATIONS = _DRAFT | {
        "Set Endpoint Role",
        "Discover Versions", "Ping", "Query", "Login", "Logout", "Delegated Login",
        "Log", "Interop", "Create", "Create Key Pair", "Create Split Key", "Register",
        "Import", "Certify", "Re-certify", "Re-Provision", "Validate", "PKCS#11",
        "Activate", "Archive", "Destroy", "Recover", "Revoke", "Get",
        "Export", "Get Attributes", "Get Attribute List", "Locate", "Check", "Obtain Lease",
        "Get Usage Allocation", "Get Constraints", "Set Constraints", "Set Defaults", "Re-key",
        "Re-key Key Pair", "Add Attribute", "Set Attribute", "Modify Attribute",
        "Delete Attribute", "Adjust Attribute", "Derive Key", "Join Split Key", "Hash", "RNG Retrieve", "RNG Seed", "Encrypt",
        "Decrypt", "MAC", "MAC Verify", "Sign", "Signature Verify",
        "Poll", "Process", "Cancel", "Query Asynchronous Requests",
    }
    _CREATES_OBJECTS = _DRAFT_CREATE | {
        "Create", "Create Key Pair", "Create Split Key", "Register", "Import", "Certify",
        "Re-certify", "Re-Provision", "Re-key", "Re-key Key Pair", "Derive Key", "Join Split Key",
    }
    _NO_OBJECT = _DRAFT_CREATE | _DRAFT_KEM | {
        "Set Endpoint Role",
        "Discover Versions", "Ping", "Query", "Login", "Logout", "Delegated Login", "Log",
        "Interop", "Create", "Create Key Pair", "Create Split Key", "Register", "Import", "Re-certify",
        "Certify", "Re-Provision", "Validate", "PKCS#11", "Get Constraints", "Set Constraints",
        "Set Defaults", "Hash", "RNG Retrieve", "RNG Seed",
    }
    _MASK_TAGS = {
        "Cryptographic Usage Mask": 0x0042_002C,
        "Storage Status Mask": 0x0042_008E,
        "Protection Storage Mask": 0x0042_015E,
    }
    _ENUM_TAGS = {
        "Opaque Data Type": 0x0042_0059,
        "PKCS#11 Function": 0x0042_015A,
        "PKCS#11 Return Code": 0x0042_015D,
        "Tag": 0x0042_0138,
    }

    def __init__(self, connection: dict[str, Any]) -> None:
        from kmipkit import client, extensions

        self._connection = connection
        self._api_level = connection["api_level"]
        self._client_module = client
        self._extensions = extensions
        limits = extensions.default_extension_registry_limits()
        registry = extensions.create_client_extension_registry([], limits)
        configuration = extensions.create_client_configuration(registry)
        version_parts = tuple(int(part) for part in connection["protocol_version"].split("."))
        configuration = configuration.with_protocol_version(client.ProtocolVersion(*version_parts))
        encodings = {
            "TTLV": extensions.WireEncoding.TTLV,
            "JSON": extensions.WireEncoding.JSON,
            "XML": extensions.WireEncoding.XML,
        }
        configuration = configuration.with_wire_encoding(encodings[connection["encoding"]])

        endpoint_values = connection["endpoints"][connection["transport"]]
        tls = connection["tls"]
        name = tls.get("server_name_override")
        endpoint = (
            client.Endpoint.raw_tls(endpoint_values["host"], endpoint_values["port"], tls_server_name=name)
            if connection["transport"] == "raw_tls"
            else client.Endpoint.https(endpoint_values["url"], tls_server_name=name)
        )
        pem = client.CredentialEncoding.PEM
        transport = client.TransportConfig(
            endpoint=endpoint,
            client_certificates=(client.TransportInput.file(tls["client_cert_path"], pem),),
            client_private_key=client.TransportInput.file(tls["client_key_path"], pem),
            trust=client.TrustSource.certificate_authorities(
                [client.TransportInput.file(tls["ca_cert_path"], pem)]
            ),
            connect_timeout=client.TimeoutLimit.bounded(tls.get("connect_timeout_seconds", 10)),
            read_timeout=client.TimeoutLimit.bounded(tls.get("read_timeout_seconds", 30)),
        )
        self._client = client.Client.create(configuration, transport)

    def _execute_query(self, functions: list[int], limits: Any) -> Any:
        authentication = self._authentication()
        if authentication is None:
            return self._client.query(functions, limits)
        with authentication:
            return self._client.query(functions, limits, authentication=authentication)

    def _authentication(self) -> Any | None:
        from kmipkit import credentials
        import os

        configured = self._connection.get("authentication", {}).get("username_password")
        if configured is None:
            return None
        username = os.environ.get(configured["username_env"])
        password = os.environ.get(configured["password_env"])
        if not username or not password:
            raise ValueError("configured authentication credentials are unavailable")

        username_password = None
        credential_value = None
        credential = None
        try:
            username_password = credentials.UsernameAndPasswordCredential.from_ttlv(
                self._structure(
                    [
                        self._item(0x0042_0099, "text", username),
                        self._item(0x0042_00A1, "text", password),
                    ]
                )
            )
            credential_value = credentials.CredentialValue.from_ttlv(
                1,
                username_password.into_ttlv(),
            )
            credential_value_ttlv = credential_value.into_ttlv()
            try:
                envelope = self._structure(
                    [
                        self._item(0x0042_0024, "enumeration", 1),
                        self._item(0x0042_0025, "structure", credential_value_ttlv),
                    ]
                )
            finally:
                credential_value_ttlv.close()
            credential = credentials.Credential.from_ttlv(envelope)
            return credentials.Authentication.create([credential])
        finally:
            for handle in (credential, credential_value, username_password):
                if handle is not None:
                    handle.close()

    @classmethod
    def supports(cls, case: dict[str, Any], api_level: str) -> bool:
        if case["execution"]["mode"] != "server_exchange":
            return False
        workflow = case.get("requires", {}).get("workflow_type")
        operation = ("Cancel" if workflow == "async_cancel" else "Poll"
                     if workflow in {"async_poll", "async_unknown_poll"} else case["operation"])
        if workflow == "multipart_streaming":
            return case["case_id"] == "test-multipart-hash-sha256" and api_level in {"typed-protocol", "fluent"}
        if workflow == "server_to_client":
            return False
        if workflow == "batch_id_placeholder":
            return case.get("case_id") in {
                "test-batch-create-activate-destroy",
                "test-batch-create-activate-destroy-normative",
            } and api_level in {"typed-protocol", "fluent"}
        if case.get("case_id") in {
            "test-batch-order-required-placeholder-resolution",
            "test-batch-order-omitted-defaults-true",
        }:
            return api_level in {"typed-protocol", "fluent"}
        if api_level == "fluent":
            return (
                (workflow not in {"async_poll", "async_cancel"} or operation in {"Cancel", "Poll"})
                and operation in cls._FLUENT_OPERATIONS
                and (operation != "Create" or case.get("requires", {}).get("object_type")
                     in (None, "Symmetric Key", "Private Key", "Public Key", "Split Key"))
            )
        if api_level == "typed-protocol":
            return operation in cls._OPERATIONS
        if api_level == "high-level" and operation == "Discover Versions":
            return case["case_id"] == "test-op-discover-versions"
        if api_level == "high-level" and operation == "Query":
            return (case["case_id"] in {"test-op-query", "test-query-attestation-nonce",
                                        "test-query-username-password-credential"}
                    or "query_function" in case.get("requires", {}))
        return (
            api_level == "high-level"
            and (workflow not in {"async_poll", "async_cancel"} or operation in {"Cancel", "Poll"})
            and operation in cls._HIGH_LEVEL_OPERATIONS
        )

    @classmethod
    def route_limitation(cls, case: dict[str, Any], api_level: str) -> str:
        workflow = case.get("requires", {}).get("workflow_type")
        operation = ("Cancel" if workflow == "async_cancel" else "Poll"
                     if workflow in {"async_poll", "async_unknown_poll"} else case["operation"])
        if api_level == "fluent":
            return "the installed Python Fluent API has no equivalent recipe for this catalog case"
        if api_level == "high-level":
            if operation in cls._HIGH_LEVEL_OPERATIONS:
                return "the high-level request model is available only for the selected attribute or asynchronous operation"
            return "the pinned Python package exposes no high-level request model for this operation; select typed-protocol"
        if api_level == "generic-ttlv":
            return "no generic TTLV recipe for this case or connection"
        if workflow == "server_to_client":
            return "the pinned Python package provides a KMIP client and no server-initiated Request Message handler"
        if workflow == "multipart_streaming":
            return "the pinned Python package has no public multipart Init, Update and Final client workflow"
        if workflow == "batch_id_placeholder" or case.get("case_id") in {
            "test-batch-order-required-placeholder-resolution",
            "test-batch-order-omitted-defaults-true",
        }:
            return "the selected Python API route has no executable ID Placeholder batch recipe for this catalog case"
        if case.get("operation") not in cls._OPERATIONS:
            return f"the pinned Python package has no typed client constructor for {case.get('operation', 'this operation')}"
        return "no executable Python request recipe is registered for this catalog case"

    def _attribute_references(self, case: dict[str, Any]) -> list[Any]:
        reference = self._extensions.AttributeReference
        requires = case.get("requires", {})
        name = requires.get("attribute")
        if not name:
            return [reference.tag(0x0042_0053)]
        if name == "Certificate Attributes":
            return [reference.tag(0x0042_00B6), reference.tag(0x0042_00B7)]
        if name == "Vendor Attribute":
            return [reference.name(requires.get("attribute_vendor_identification", "KMIPKit.Interop"),
                                   requires.get("attribute_reference_name", "probe"))]
        tag = self._attribute_tag(name)
        if tag is None:
            raise LocalRecipeUnavailable("standard Attribute Reference tag is unavailable")
        return [reference.tag(tag)]

    def _build_draft_item(
        self, operation: str, identifier: Any | None, name: str,
        *, fluent: bool, ciphertext: bytes | None = None,
    ) -> Any:
        from kmipkit import attribute_operations
        from kmipkit.credentials import CredentialType, SecretText
        from kmipkit.fluent import CreateCredentialObject, Request

        extension = self._extensions
        request = Request(self._client)
        if operation in self._DRAFT_CREATE:
            with (
                self._structure([self._item(0x0042_00FC, "text", name)]) as fields,
                attribute_operations.AttributeSet.try_new(fields) as attrs,
            ):
                if operation == "Create Group":
                    return (request.create_group(attrs).build() if fluent
                            else extension.client_batch_item_create_group_from_attributes(attrs))
                if operation == "Create User":
                    return (request.create_user(attrs).build() if fluent
                            else extension.client_batch_item_create_user_from_attributes(attrs))
                password = str(uuid.uuid4())
                if fluent:
                    with SecretText.from_text(password) as secret, CreateCredentialObject.password(password=secret) as credential:
                        return request.create_credential(attrs, credential).build()
                with self._structure_item(0x0042_01A1, [self._item(0x0042_00A1, "text", password)]) as credential:
                    return extension.client_batch_item_create_credential_from_fields(
                        CredentialType(7), 0x0D, attrs, credential
                    )
        if identifier is None:
            raise LocalRecipeUnavailable("draft operation requires an owned fixture identifier")
        if operation == "Deactivate":
            return (request.deactivate(identifier).build() if fluent
                    else extension.client_batch_item_deactivate_from_fields(identifier))
        if operation == "Obliterate":
            return (request.obliterate(identifier).build() if fluent
                    else extension.client_batch_item_obliterate_from_identifier(identifier))
        if operation == "Encapsulate":
            return (request.encapsulate(identifier).build() if fluent
                    else extension.client_batch_item_encapsulate_from_fields(identifier))
        if ciphertext is None:
            raise LocalRecipeUnavailable("Decapsulate requires ciphertext from the owned fixture")
        return (request.decapsulate(identifier, ciphertext).build() if fluent
                else extension.client_batch_item_decapsulate_from_fields(identifier, ciphertext))

    def _build_key_pair(self, case: dict[str, Any], *, fluent: bool) -> Any:
        from kmipkit.fluent import Request

        requires = case.get("requires", {})
        is_ec = requires.get("algorithm") == "ECDSA"
        algorithm = 6 if is_ec else 4
        length = int(requires.get("key_length", 256 if is_ec else 2048))
        if fluent:
            with Request(self._client).create_key_pair() as builder:
                return builder.algorithm(algorithm).length(length).build()
        with self._structure([
            self._item(0x0042_0028, "enumeration", algorithm),
            self._item(0x0042_002A, "integer", length),
        ]) as common:
            return self._extensions.client_batch_item_create_key_pair(common_attributes=common)

    def _rotate_locate_attributes(self, case: dict[str, Any]) -> Any:
        from kmipkit import ttlv

        wire = bytes.fromhex(case["requires"]["rotate_attribute_ttlv"])
        tag = int.from_bytes(wire[:3], "big")
        if tag not in {0x42016A, 0x42016B, 0x42016C, 0x42016D, 0x42016E, 0x42016F, 0x420172}:
            raise LocalRecipeUnavailable("Rotate fixture has an unexpected tag")
        with ttlv.ttlv_decode(wire) as attribute:
            return self._structure([attribute])

    def _build_fluent_item(
        self, case: dict[str, Any], identifier: Any, *, name: str,
        data: bytes = b"A" * 16, auxiliary: bytes | None = None,
        related_identifiers: list[Any] | None = None,
    ) -> Any:
        from kmipkit import attribute_operations
        from kmipkit.fluent import Request

        request = Request(self._client)
        operation = case["operation"]
        if operation in self._DRAFT:
            return self._build_draft_item(operation, identifier, name, fluent=True, ciphertext=auxiliary)
        if operation == "Ping":
            return request.ping().build()
        if operation == "Discover Versions":
            ver = tuple(int(p) for p in self._connection["protocol_version"].split("."))
            with request.discover_versions() as builder:
                return builder.protocol_version(ver).build()
        if operation == "Query":
            from kmipkit import protocol_values
            with request.query() as builder:
                return builder.functions([protocol_values.QueryFunction.QUERY_OPERATIONS, protocol_values.QueryFunction.QUERY_OBJECTS]).build()
        if operation == "Poll":
            return request.poll(b"KMIPKit-async-correlation").build()
        if operation == "Cancel":
            return request.cancel(b"KMIPKit-async-correlation").build()
        if operation == "RNG Retrieve":
            with request.rng_retrieve(32) as builder:
                return builder.build()
        if operation == "RNG Seed":
            with request.rng_seed(bytes(32)) as builder:
                return builder.build()
        if operation == "Check":
            with request.check(identifier) as builder:
                return builder.cryptographic_usage_mask(4).build()
        if operation == "Export":
            with request.export(identifier) as builder:
                return builder.build()
        if operation == "Obtain Lease":
            with request.obtain_lease(identifier) as builder:
                return builder.build()
        if operation == "Get Usage Allocation":
            with request.get_usage_allocation(identifier, 1) as builder:
                return builder.build()
        if operation == "Certify":
            with request.certify() as builder:
                return builder.certificate_request_type(1).certificate_request_value(self._certificate_request()).build()
        if operation == "Derive Key":
            with (
                self._fixture_attributes(name, usage_mask=4) as attrs,
                self._structure([
                    self._item(0x0042_0084, "bytes", b"KMIPKit-PBKDF2-Salt"),
                    self._item(0x0042_003C, "integer", 1000),
                ]) as params,
                request.derive_key() as builder,
            ):
                return builder.object_type(2).unique_identifier(identifier).derivation_method(1).derivation_parameters(params).attributes(attrs).build()
        if operation == "Validate":
            from pathlib import Path
            certificate_bytes = (
                Path(__file__).resolve().parents[5]
                / "verification/interop/rust-kmip-validator/tests/fixtures/certificate.der"
            ).read_bytes()
            with (
                self._structure([
                    self._item(0x0042_001D, "enumeration", 1),
                    self._item(0x0042_001E, "bytes", certificate_bytes),
                ]) as cert,
                request.validate() as builder,
            ):
                return builder.certificate(cert).build()
        if operation == "Import":
            key_material = self._item(0x0042_0043, "bytes", bytes([0x41] * 32))
            key_value = self._structure_item(0x0042_0045, [key_material])
            key_block = self._structure_item(0x0042_0040, [
                self._item(0x0042_0042, "enumeration", 1),
                key_value,
                self._item(0x0042_0028, "enumeration", 3),
                self._item(0x0042_002A, "integer", 256),
            ])
            sym_key = self._structure_item(0x0042_008F, [key_block])
            with self._fixture_attributes(name) as attrs, self._structure([sym_key]) as any_obj, request.import_object() as builder:
                return builder.unique_identifier(name).object_type(2).attributes(attrs).object(any_obj).replace_existing(False).build()
        if operation == "Modify Attribute":
            tag, kind = 0x0042_00FD, "text"
            current_value = "old test value" if case["case_id"] == "test-neg-modify-attribute-current-mismatch" else "KMIPKit interop test"
            with self._legacy_attribute_item(current_value, tag=tag, kind=kind) as cur, self._legacy_attribute_item("new test value", tag=tag, kind=kind) as upd, request.modify_attribute(identifier) as builder:
                return builder.current_attribute(cur).new_attribute(upd).build()
        if operation == "Create Key Pair" or (
            operation == "Create" and case.get("requires", {}).get("object_type") in {"Private Key", "Public Key"}
        ):
            return self._build_key_pair(case, fluent=True)
        if operation == "Create Split Key" or (
            operation == "Create" and case.get("requires", {}).get("object_type") == "Split Key"
        ):
            with (self._fixture_attributes(name) as source,
                  attribute_operations.AttributeSet.try_new(source) as attributes,
                  request.create_split_key(2, 2, 2, 1) as builder):
                return builder.attributes(attributes).build()
        if operation == "Register":
            return self._register_item(case, name, fluent_request=request)
        if operation == "Re-certify":
            with request.recertify(identifier) as builder:
                return builder.certificate_request_type(1).certificate_request_value(self._certificate_request()).build()
        if operation == "Get Attributes":
            return request.get_attributes(identifier, self._attribute_references(case)).build()
        if operation == "Get Attribute List":
            return request.get_attribute_list(identifier).build()
        crypto_builders = {
            "Encrypt": request.encrypt, "Decrypt": request.decrypt, "Hash": request.hash,
            "MAC": request.mac, "MAC Verify": request.mac_verify,
            "Sign": request.sign, "Signature Verify": request.signature_verify,
        }
        if operation in crypto_builders:
            with (
                crypto_builders[operation]() as builder,
                self._cryptographic_parameters(case, operation) as parameters,
            ):
                builder.cryptographic_parameters_structure(parameters).data(data)
                if operation != "Hash" and identifier is not None:
                    builder.unique_identifier(identifier)
                if operation in {"Encrypt", "Decrypt"}:
                    gcm = case.get("requires", {}).get("block_cipher_mode") == "GCM"
                    builder.iv_counter_nonce(bytes(12 if gcm else 16))
                    if gcm:
                        builder.authenticated_encryption_additional_data(b"kmipkit authenticated data")
                        if operation == "Decrypt":
                            builder.authenticated_encryption_tag(auxiliary)
                if operation == "MAC Verify":
                    builder.mac_data(auxiliary or bytes(32))
                if operation == "Signature Verify":
                    builder.signature_data(auxiliary or bytes(256))
                return builder.build()
        if operation in {"Create", "Locate"}:
            rotate = operation == "Locate" and "rotate_attribute_ttlv" in case.get("requires", {})
            fixture = self._rotate_locate_attributes(case) if rotate else self._fixture_attributes(name)
            with fixture as source, attribute_operations.AttributeSet.try_new(source) as attrs:
                if operation == "Create":
                    with request.create() as builder:
                        if case.get("requires", {}).get("protection_storage_masks"):
                            with self._protection_storage_masks() as masks:
                                return builder.object_type(2).attributes(attrs).protection_storage_masks(
                                    masks
                                ).build()
                        return builder.object_type(2).attributes(attrs).build()
                with request.locate(attrs) as builder:
                    if rotate:
                        builder.offset_items(0)
                    return builder.maximum_items(1).build()
        if operation in {"Add Attribute", "Set Attribute", "Delete Attribute"}:
            if identifier is None or identifier.kind != self._extensions.UniqueIdentifierKind.TEXT_STRING:
                raise LocalRecipeUnavailable("Python Fluent attribute builder requires a text identifier")
            if operation == "Delete Attribute":
                with request.delete_attribute() as builder, self._legacy_attribute_item("KMIPKit interop test") as current:
                    return builder.unique_identifier(identifier.text).current_attribute_item(current).attribute_reference(
                        self._extensions.AttributeReference.tag(0x0042_00FD)
                    ).build()
            build = request.add_attribute if operation == "Add Attribute" else request.set_attribute
            with build() as builder, self._item(0x0042_00FD, "text", "KMIPKit interop test") as attribute:
                return builder.unique_identifier(identifier.text).attribute_item(attribute).build()
        if operation == "Get":
            return request.get(identifier).build()
        if operation == "Destroy":
            return request.destroy(identifier).build()
        if operation == "Revoke":
            return request.revoke(identifier, 1).build()
        if operation == "Join Split Key":
            split_identifiers = related_identifiers or [identifier, identifier]
            if len(split_identifiers) < 2:
                raise LocalRecipeUnavailable("Create Split Key did not return two part identifiers")
            references = [self._extensions.SplitKeyReference(value, 2) for value in split_identifiers[:2]]
            attrs = self._fixture_attributes(name)
            try:
                with request.join_split_key() as builder:
                    return builder.object_type(2).references(references).attributes(attrs).build()
            finally:
                attrs.close()
                for reference in references:
                    reference.close()
        builders = {
            "Activate": request.activate, "Archive": request.archive, "Recover": request.recover,
            "Re-key": request.rekey, "Re-key Key Pair": request.rekey_key_pair,
        }
        build = builders.get(operation)
        if build is None:
            raise LocalRecipeUnavailable("no equivalent Python Fluent request recipe")
        with build(identifier) as builder:
            return builder.build()

    def _build_high_level_item(self, case: dict[str, Any], identifier: Any | None, *, name: str) -> Any:
        from kmipkit import attribute_operations, extensions, ttlv

        operation = case["operation"]
        if operation in {"Add Attribute", "Set Attribute"}:
            attribute = self._item(0x0042_00FD, "text", "KMIPKit interop test")
            request_type = attribute_operations.AddAttributeRequest if operation == "Add Attribute" else attribute_operations.SetAttributeRequest
            try:
                with request_type.create(identifier, attribute) as request:
                    return request.to_batch_item()
            finally:
                attribute.close()
        if operation == "Modify Attribute":
            tag = 0x0042_00FD
            kind = "text"
            current_value = (
                "old test value"
                if case["case_id"] == "test-neg-modify-attribute-current-mismatch"
                else "KMIPKit interop test"
            )
            current = self._legacy_attribute_item(current_value, tag=tag, kind=kind)
            updated = self._legacy_attribute_item("new test value", tag=tag, kind=kind)
            try:
                with attribute_operations.ModifyAttributeRequest.create(identifier, current, updated) as request:
                    return request.to_batch_item()
            finally:
                current.close()
                updated.close()
        if operation == "Delete Attribute":
            current = self._legacy_attribute_item("KMIPKit interop test")
            try:
                with attribute_operations.DeleteAttributeRequest.create(
                    identifier,
                    current,
                    extensions.AttributeReference.tag(0x0042_00FD),
                ) as request:
                    return request.to_batch_item()
            finally:
                current.close()
        if operation == "Adjust Attribute":
            value = ttlv.ttlv_value_integer(1)
            try:
                with attribute_operations.AdjustAttributeRequest.create(
                    identifier,
                    extensions.AttributeReference.tag(0x0042_0001),
                    1,
                    value,
                ) as request:
                    return request.to_batch_item()
            finally:
                value.close()
        if operation == "Get Attributes":
            references = self._attribute_references(case)
            with attribute_operations.GetAttributesRequest.create(identifier, references) as request:
                return request.to_batch_item()
        if operation == "Get Attribute List":
            with attribute_operations.GetAttributeListRequest.create(identifier) as request:
                return request.to_batch_item()
        del name
        raise LocalRecipeUnavailable("the Python high-level request model does not cover this operation")

    @classmethod
    def requires_mutation(cls, case: dict[str, Any]) -> bool:
        """Include recipe setup and cleanup effects in the connection safety gate."""
        if case["execution"]["mutation"] == "mutating":
            return True
        recipe = case.get("isolation_recipe", {})
        return any(
            "create" in step.lower() or "destroy" in step.lower() or "register" in step.lower()
            for step in (*recipe.get("setup_steps", []), *recipe.get("teardown_steps", []))
        )

    @staticmethod
    def local_recipe_limitation(case: dict[str, Any]) -> str | None:
        """Return the concrete installed-API gap for offline local recipes."""
        if case["execution"]["mode"] != "local_model":
            return None
        if case["category"] == "version_boundaries":
            return (
                "API gap: the public client has no offline request validator or serialized-request accessor "
                "to prove a KMIP 2.1 operation is rejected before transport under KMIP 2.0"
            )
        scenario = case.get("requires", {}).get("protocol_scenario", {})
        scenario_id = scenario.get("scenario_id")
        limitations: dict[str, str] = {}
        return limitations.get(scenario_id)

    @staticmethod
    def execute_local_case(test_case: dict[str, Any]) -> None:
        """Execute catalog-driven checks using only the installed package API."""
        from kmipkit import protocol_values, ttlv

        limitation = PythonKmipDriver.local_recipe_limitation(test_case)
        if limitation is not None:
            raise LocalRecipeUnavailable(limitation)
        requirements = test_case["requires"]
        scenario = requirements.get("protocol_scenario")
        if scenario is not None:
            PythonKmipDriver._execute_local_batch_case(test_case, scenario)
            return

        enum_type_name = requirements.get("enum_type")
        mask_type_name = requirements.get("bitmask_type")
        if enum_type_name:
            class_name = "".join(
                part[0].upper() + part[1:].lower()
                for part in re.findall(r"[A-Za-z0-9]+", enum_type_name)
            )
            value_type = getattr(protocol_values, class_name, None)
            if value_type is None or not callable(getattr(value_type, "name", None)):
                PythonKmipDriver._round_trip_catalog_enum(enum_type_name)
                return
            known = next(
                (
                    value
                    for name, value in vars(value_type).items()
                    if not name.startswith("_")
                    and type(value) is int
                    and value_type.name(value) is not None
                ),
                None,
            )
            if known is None:
                PythonKmipDriver._round_trip_catalog_enum(enum_type_name)
                return
            if value_type.name(0x7FFF_FFFE) is not None:
                raise ValueError("unknown enum value was treated as assigned")
            PythonKmipDriver._round_trip_ttlv(0x0042_005C, known, enumeration=True)
            PythonKmipDriver._round_trip_ttlv(0x0042_005C, 0x7FFF_FFFE, enumeration=True)
            return

        if mask_type_name:
            class_name = "".join(
                part[0].upper() + part[1:].lower()
                for part in re.findall(r"[A-Za-z0-9]+", mask_type_name)
            )
            value_type = getattr(protocol_values, class_name, None)
            if value_type is None:
                raise ValueError("catalog bitmask has no public Python value mapping")
            assigned = [
                value
                for name, value in vars(value_type).items()
                if not name.startswith("_") and name != "KNOWN_MASK" and type(value) is int
            ]
            if not assigned:
                raise ValueError("catalog bitmask has no assigned bits")
            known = assigned[0] | (assigned[1] if len(assigned) > 1 else 0)
            unknown = known | 0x4000_0000
            tag = PythonKmipDriver._MASK_TAGS.get(mask_type_name)
            if tag is None:
                raise LocalRecipeUnavailable("Python bitmask tag mapping is unavailable")
            PythonKmipDriver._round_trip_ttlv(tag, known, enumeration=False)
            PythonKmipDriver._round_trip_ttlv(tag, unknown, enumeration=False)
            return

        target_kind = requirements.get("target_kind")
        target_id = requirements.get("normative_target_id")
        target_by_id, element_types_by_name, _ = _catalog_model_data()
        target = target_by_id.get(target_id, {})

        if target_kind in {"enumeration_value", "referenced_enum_value"}:
            PythonKmipDriver._execute_catalog_enumeration(test_case, target)
            return
        if target_kind == "bitmask_value":
            PythonKmipDriver._execute_catalog_bitmask(test_case, target, target_by_id)
            return
        if target_kind in {"tag", "tag_range"}:
            PythonKmipDriver._execute_catalog_tag(test_case)
            return
        if target_kind == "data_type":
            PythonKmipDriver._execute_data_type_case(target["name"])
            PythonKmipDriver._exercise_generic_type(target["name"])
            return
        if target_kind is None:
            raise ValueError("local catalog case has no target kind or supported legacy recipe")

        type_names = PythonKmipDriver._catalog_value_types(
            test_case, target, element_types_by_name
        )
        if not type_names:
            raise ValueError(f"catalog target {target_id} has no TTLV construction type")
        for type_name in sorted(type_names):
            PythonKmipDriver._exercise_generic_type(type_name)

    @staticmethod
    def _execute_local_batch_case(test_case: dict[str, Any], scenario: dict[str, Any]) -> None:
        from kmipkit import client, errors, extensions, ttlv

        scenario_id = scenario["scenario_id"]
        if scenario_id == "test-batch-count-zero-rejected":
            batch = client.Batch.create()
            try:
                try:
                    msg = batch.build_request_message((2, 1))
                except errors.KmipKitError:
                    return
                msg.close()
                raise ValueError("empty batch was not rejected by build_request_message")
            finally:
                batch.close()

        if scenario_id == "test-batch-single-item-options-omitted":
            batch = client.Batch.create()
            item = extensions.client_batch_item_discover_versions([(2, 1)])
            try:
                batch.add_item(item)
                msg = batch.build_request_message((2, 1))
                try:
                    hdr = msg.header()
                    try:
                        struct = hdr.to_ttlv()
                        try:
                            view = ttlv.ttlv_structure_view(struct)
                            try:
                                tags = {
                                    ttlv.ttlv_item_view_tag(
                                        ttlv.ttlv_structure_view_item_at(view, idx)
                                    )
                                    for idx in range(ttlv.ttlv_structure_view_item_count(view))
                                }
                                if 0x0042_0010 in tags or 0x0042_000E in tags:
                                    raise ValueError("default batch options were not omitted from header")
                            finally:
                                view.close()
                        finally:
                            struct.close()
                    finally:
                        hdr.close()
                finally:
                    msg.close()
            finally:
                batch.close()
                item.close()
            return

        if scenario_id in (
            "test-batch-placeholder-forward-reference-rejected",
            "test-batch-placeholder-without-producer-rejected",
        ):
            batch = client.Batch.create()
            placeholder = extensions.UniqueIdentifier.id_placeholder()
            items = [extensions.client_batch_item_activate(placeholder)]
            if scenario_id == "test-batch-placeholder-forward-reference-rejected":
                attrs = ttlv.ttlv_structure_create()
                try:
                    items.append(extensions.client_batch_item_create(2, attrs))
                finally:
                    attrs.close()
            try:
                for idx, it in enumerate(items):
                    tagged = extensions.with_unique_batch_item_id(it, idx.to_bytes(4, "big"))
                    it.close()
                    items[idx] = tagged
                    batch.add_item(tagged)
                batch.set_ordered(True)
                try:
                    msg = batch.build_request_message((2, 1))
                except errors.KmipKitError:
                    return
                msg.close()
                raise ValueError(f"{scenario_id} was not rejected offline")
            finally:
                batch.close()
                for it in items:
                    it.close()

        if scenario_id != "test-batch-count-mismatch-rejected":
            raise ValueError(f"unsupported local batch scenario {scenario_id}")

        identifier = extensions.UniqueIdentifier.text_string("local-batch-count-fixture")
        driver = object.__new__(PythonKmipDriver)
        driver._extensions = extensions
        driver._connection = {"protocol_version": "2.1"}
        batch = client.Batch.create()
        items = []
        try:
            for operation in scenario["operations"]:
                case = {"operation": operation, "requires": {}}
                item = driver._build_item(case, identifier, name="local-batch-count-fixture")
                items.append(item)
                batch.add_item(item)
            if batch.item_count != len(scenario["operations"]):
                raise ValueError("batch item count does not match the constructed items")
            if hasattr(batch, "set_batch_count"):
                raise ValueError("public Batch unexpectedly exposes an independently mutable count")
        finally:
            batch.close()
            for item in items:
                item.close()

    @staticmethod
    def _wire_integer(value: str) -> int:
        return int(value.removeprefix("0x").removeprefix("0X"), 16)

    @staticmethod
    def _wire_representatives(value: str) -> list[int]:
        range_match = re.fullmatch(r"\s*((?:0x)?[0-9a-fA-F]+)\s*[-–—]\s*((?:0x)?[0-9a-fA-F]+)\s*", value)
        if range_match:
            return [PythonKmipDriver._wire_integer(part) for part in range_match.groups()]
        if "X" in value.upper():
            return [int(value.upper().replace("X", "0"), 16)]
        return [PythonKmipDriver._wire_integer(value)]

    @staticmethod
    def _execute_catalog_enumeration(test_case: dict[str, Any], target: dict[str, Any]) -> None:
        from kmipkit import protocol_values

        requires = test_case["requires"]
        values = PythonKmipDriver._wire_representatives(requires["wire_value"])
        if target.get("kind") == "referenced_enum_value":
            for raw in values:
                PythonKmipDriver._round_trip_ttlv(0x0042_005C, raw, enumeration=True)
            return
        enum_name = target.get("parent_name") or requires.get("parent_name")
        if enum_name is None and target.get("kind") == "enumeration_value":
            _, _, element_by_id = _catalog_model_data()
            element = element_by_id.get(target["target_id"])
            if element is not None:
                parent_ids = element.get("parent_element_ids", [])
                parent = next(
                    (
                        element_by_id[parent_id]
                        for parent_id in parent_ids
                        if parent_id in element_by_id
                        and element_by_id[parent_id].get("kind") == "enumeration"
                    ),
                    None,
                )
                enum_name = None if parent is None else parent.get("name")
        value_type = getattr(protocol_values, PythonKmipDriver._class_name(enum_name or ""), None)
        name_function = getattr(value_type, "name", None)
        for raw in values:
            if callable(name_function):
                mapped = name_function(raw)
                if requires.get("allocation") == "assigned" and mapped is None:
                    raise ValueError("an assigned catalog enumeration value is absent from the public mapping")
                if requires.get("allocation") in {"reserved", "unused"} and mapped is not None:
                    raise ValueError("a reserved catalog enumeration value is exposed as assigned")
            PythonKmipDriver._round_trip_ttlv(0x0042_005C, raw, enumeration=True)

    @staticmethod
    def _class_name(name: str) -> str:
        return "".join(
            part[0].upper() + part[1:].lower()
            for part in re.findall(r"[A-Za-z0-9]+", name)
        )

    @staticmethod
    def _execute_catalog_bitmask(
        test_case: dict[str, Any], target: dict[str, Any], target_by_id: dict[str, dict[str, Any]]
    ) -> None:
        requires = test_case["requires"]
        wire_value = requires["wire_value"]
        if "X" in wire_value.upper():
            parent_ids = set(target.get("parent_element_ids", []))
            assigned = 0
            for candidate in target_by_id.values():
                if (
                    candidate.get("kind") == "bitmask_value"
                    and parent_ids.intersection(candidate.get("parent_element_ids", []))
                    and candidate.get("allocation") == "assigned"
                    and "X" not in candidate.get("wire_value", "").upper()
                ):
                    assigned |= PythonKmipDriver._wire_integer(candidate["wire_value"])
            wildcard_mask = int(wire_value.upper().replace("X", "F"), 16)
            available = wildcard_mask & ~assigned & 0xFFFF_FFFF
            if not available:
                raise ValueError("catalog bitmask extension range has no unassigned representative")
            raw = available & -available
        else:
            raw = PythonKmipDriver._wire_integer(wire_value)
        parent_ids = target.get("parent_element_ids", [])
        parent_id = parent_ids[0] if parent_ids else ""
        mask_name = parent_id.removeprefix("KMIPKIT-ELEM-BITMASK-")
        tag = {
            "CRYPTOGRAPHIC-USAGE-MASK": 0x0042_002C,
            "STORAGE-STATUS-MASK": 0x0042_008E,
            "PROTECTION-STORAGE-MASK": 0x0042_015E,
        }.get(mask_name)
        if tag is None:
            raise ValueError("catalog bitmask target has no public TTLV tag mapping")
        PythonKmipDriver._round_trip_ttlv(tag, raw, enumeration=False)

    @staticmethod
    def _execute_catalog_tag(test_case: dict[str, Any], *, check_allocation: bool = True) -> None:
        from kmipkit import ttlv

        wire_value = test_case["requires"]["wire_value"]
        if test_case["requires"]["target_kind"] == "tag_range":
            match = re.fullmatch(r"\s*([0-9a-fA-FxX]+)\s*[-–—]\s*([0-9a-fA-FxX]+)\s*", wire_value)
            if match is None:
                raise ValueError("catalog tag range cannot be parsed")
            raw_values = [
                int(match.group(1).upper().replace("X", "0"), 16),
                int(match.group(2).upper().replace("X", "F"), 16),
            ]
        else:
            raw_values = PythonKmipDriver._wire_representatives(wire_value)
        for raw in raw_values:
            with ttlv.raw_tag_from_raw(raw) as raw_tag:
                if ttlv.raw_tag_value(raw_tag) != raw:
                    raise ValueError("raw TTLV tag did not preserve its value")
                if not check_allocation:
                    continue
                if test_case["requires"].get("allocation") in {"assigned", "extension"}:
                    with ttlv.raw_tag_try_checked(raw_tag) as tag:
                        if ttlv.tag_value(tag) != raw:
                            raise ValueError("checked TTLV tag did not preserve its allocated value")
                else:
                    try:
                        invalid_tag = ttlv.raw_tag_try_checked(raw_tag)
                    except ttlv.errors.InvalidExtensionSchemaError:
                        continue
                    invalid_tag.close()
                    raise ValueError("reserved or unused TTLV tag was accepted as checked")

    @staticmethod
    def _catalog_value_types(
        test_case: dict[str, Any],
        target: dict[str, Any],
        element_types_by_name: dict[str, set[str]],
    ) -> set[str]:
        requires = test_case["requires"]
        values: set[str] = set()
        fields = ("source_encoding", "value_type")
        for source in (requires, target):
            for field in fields:
                if isinstance(source.get(field), str):
                    values.update(PythonKmipDriver._types_in(source[field]))
            for alternative in source.get("value_type_alternatives", []):
                if isinstance(alternative, str):
                    values.update(PythonKmipDriver._types_in(alternative))
        name = target.get("name") or requires.get("field_name") or ""
        values.update(element_types_by_name.get(name, set()))
        values.update(_FIELD_TYPE_FALLBACKS.get(name, set()))
        if target.get("kind") in {
            "attribute_structure", "object_structure", "operation_structure", "credential"
        }:
            values.add("Structure")
        if target.get("kind") == "operation_payload_value_variant" and isinstance(
            target.get("value_type"), str
        ):
            values.update(PythonKmipDriver._types_in(target["value_type"]))
        return values

    @staticmethod
    def _types_in(text: str) -> set[str]:
        normalized = text.replace("-", " ")
        found: set[str] = set()
        for name in sorted(_TTLV_TYPE_NAMES, key=len, reverse=True):
            pattern = re.escape(name).replace(r"\ ", r"[\s-]+")
            if re.search(rf"(?<![A-Za-z]){pattern}(?![A-Za-z])", normalized, re.IGNORECASE):
                found.add(name)
        return found

    @staticmethod
    def _execute_data_type_case(type_name: str, *, bounded: bool = True) -> None:
        import json

        from kmipkit import ttlv

        root = Path(__file__).resolve().parents[5]
        vectors = json.loads(
            (root / "verification/interop/shared/vectors/ttlv-boundaries.json").read_text(encoding="utf-8")
        )
        vector = next((item for item in vectors["vectors"] if item["data_type"] == type_name), None)
        if vector is None:
            raise ValueError("catalog data type has no checked-in TTLV boundary vectors")
        expected_type = type_name.replace(" ", "")
        for sample in vector["samples"]:
            wire = bytes.fromhex(sample["hex"])
            with ttlv.codec_limits_defaults() as limits:
                def decode():
                    return ttlv.ttlv_decode_with_limits(wire, limits) if bounded else ttlv.ttlv_decode(wire)

                if not sample["valid"]:
                    try:
                        invalid_item = decode()
                    except ttlv.errors.TtlvDecodeError:
                        continue
                    invalid_item.close()
                    raise ValueError("malformed TTLV boundary vector was accepted")
                with decode() as item:
                    with ttlv.ttlv_item_view_from_item(item) as view:
                        actual_type = ttlv.ttlv_item_view_type(view).name
                        if actual_type != expected_type:
                            raise ValueError("TTLV boundary vector decoded to a different data type")
                        if type_name == "Structure":
                            with ttlv.ttlv_item_view_value(view) as value:
                                with ttlv.ttlv_value_view_structure(value) as structure:
                                    child_count = ttlv.ttlv_structure_view_item_count(structure)
                                    if sample["branch"] in {"ordered_children", "reversed_children"}:
                                        if child_count != 2:
                                            raise ValueError("structure boundary vector lost a child")
                                        observed_tags = []
                                        for index in range(child_count):
                                            with ttlv.ttlv_structure_view_item_at(structure, index) as child:
                                                with ttlv.ttlv_item_view_tag(child) as tag:
                                                    observed_tags.append(ttlv.tag_value(tag))
                                        expected_tags = (
                                            [0x00420001, 0x00420002]
                                            if sample["branch"] == "ordered_children"
                                            else [0x00420002, 0x00420001]
                                        )
                                        if observed_tags != expected_tags:
                                            raise ValueError("structure child order changed during decoding")

    @staticmethod
    @lru_cache(maxsize=None)
    def _exercise_generic_type(type_name: str) -> None:
        values = {
            "Structure": [None],
            "Integer": [-0x8000_0000, -1, 0, 0x7FFF_FFFF],
            "Long Integer": [-(1 << 63), -1, 0, (1 << 63) - 1],
            "Big Integer": [bytes.fromhex("0000000000000001"), bytes.fromhex("ffffffffffffffff")],
            "Enumeration": [0, 1, 0x7FFF_FFFF, 0x8000_0000],
            "Boolean": [False, True],
            "Text String": ["", "KMIP-λ"],
            "Byte String": [b"", b"\x00\x01\x02\x03\x04\x05\x06\x07\x08"],
            "Date Time": [-1, 0, 1],
            "Interval": [0, 1, 0x7FFF_FFFF],
            "Date Time Extended": [-1, 0, 1],
        }
        if type_name not in values:
            raise ValueError(f"unsupported TTLV data type {type_name}")
        for value in values[type_name]:
            PythonKmipDriver._round_trip_generic_value(type_name, value)

    @staticmethod
    def _round_trip_generic_value(type_name: str, value: Any) -> None:
        from kmipkit import ttlv

        kind = _TTLV_TYPE_KINDS[type_name]
        if type_name == "Structure":
            children = [
                PythonKmipDriver._item(0x0042_0001, "integer", 7),
                PythonKmipDriver._item(0x0042_0002, "enumeration", 3),
            ]
            structure = PythonKmipDriver._structure(children)
            try:
                item = PythonKmipDriver._item(0x0042_00FF, kind, structure)
            finally:
                structure.close()
                for child in children:
                    child.close()
        else:
            item = PythonKmipDriver._item(0x0042_00FF, kind, value)
        try:
            with ttlv.ttlv_item_view_from_item(item) as item_view:
                if ttlv.ttlv_item_view_type(item_view).name != type_name.replace(" ", ""):
                    raise ValueError("generic TTLV constructor produced the wrong item type")
                with ttlv.ttlv_item_view_value(item_view) as value_view:
                    if type_name == "Structure":
                        with ttlv.ttlv_value_view_structure(value_view) as structure_view:
                            if ttlv.ttlv_structure_view_item_count(structure_view) != 2:
                                raise ValueError("generic TTLV structure lost a child")
                            observed = []
                            for index in range(2):
                                with ttlv.ttlv_structure_view_item_at(structure_view, index) as child:
                                    observed.append(ttlv.ttlv_item_view_type(child).name)
                            if observed != ["Integer", "Enumeration"]:
                                raise ValueError("generic TTLV structure changed child order or type")
                    elif type_name == "Big Integer":
                        if ttlv.ttlv_value_view_type(value_view).name != "BigInteger":
                            raise ValueError("generic Big Integer constructor changed type")
                    else:
                        getter = {
                            "Integer": ttlv.ttlv_value_view_integer,
                            "Long Integer": ttlv.ttlv_value_view_long_integer,
                            "Enumeration": ttlv.ttlv_value_view_enumeration,
                            "Boolean": ttlv.ttlv_value_view_boolean,
                            "Text String": ttlv.ttlv_value_view_bytes,
                            "Byte String": ttlv.ttlv_value_view_bytes,
                            "Date Time": ttlv.ttlv_value_view_date_time,
                            "Interval": ttlv.ttlv_value_view_interval,
                            "Date Time Extended": ttlv.ttlv_value_view_date_time_extended,
                        }[type_name]
                        expected = value.encode("utf-8") if isinstance(value, str) else value
                        if getter(value_view) != expected:
                            raise ValueError("generic TTLV construction did not preserve its value")
        finally:
            item.close()

    @staticmethod
    def _round_trip_catalog_enum(name: str) -> None:
        tag = PythonKmipDriver._ENUM_TAGS.get(name)
        assigned = PythonKmipDriver._catalog_enum_values(name)
        if tag is None:
            raise LocalRecipeUnavailable("enum TTLV tag is absent from the source catalog")
        known = assigned[0] if assigned else 0
        unknown = 0x7FFF_FFFF
        while unknown in assigned:
            unknown -= 1
        PythonKmipDriver._round_trip_ttlv(tag, known, enumeration=True)
        PythonKmipDriver._round_trip_ttlv(tag, unknown, enumeration=True)

    @staticmethod
    @lru_cache(maxsize=None)
    def _catalog_enum_values(name: str) -> list[int]:
        import json

        root = Path(__file__).resolve().parents[5]
        catalog = json.loads((root / "verification/conformance/catalog/kmip-2.1.json").read_text(encoding="utf-8"))
        enumeration = next(
            (
                element
                for element in catalog["elements"]
                if element.get("kind") == "enumeration" and element.get("name") == name
            ),
            None,
        )
        if enumeration is None:
            return []
        values = []
        for element in catalog["elements"]:
            if (
                element.get("kind") != "enumeration_value"
                or enumeration["element_id"] not in element.get("parent_element_ids", [])
                or element.get("allocation") != "assigned"
            ):
                continue
            wire_value = element.get("wire_value")
            if isinstance(wire_value, int):
                values.append(wire_value)
            elif isinstance(wire_value, str) and re.fullmatch(r"(?:0x)?[0-9A-Fa-f]{1,8}", wire_value):
                values.append(int(wire_value.removeprefix("0x"), 16))
        return values

    @staticmethod
    def _round_trip_ttlv(tag_value: int, raw_value: int, *, enumeration: bool) -> None:
        from kmipkit import ttlv

        with ttlv.codec_limits_defaults() as limits:
            with ttlv.raw_tag_from_raw(tag_value) as raw_tag:
                with ttlv.raw_tag_try_checked(raw_tag) as tag:
                    signed_value = (
                        raw_value if raw_value < 0x8000_0000 else raw_value - 0x1_0000_0000
                    )
                    value = (
                        ttlv.ttlv_value_enumeration(raw_value)
                        if enumeration
                        else ttlv.ttlv_value_integer(signed_value)
                    )
                    with value:
                        with ttlv.ttlv_item_create(tag, value, limits) as item:
                            with ttlv.ttlv_item_view_from_item(item) as item_view:
                                with ttlv.ttlv_item_view_value(item_view) as value_view:
                                    observed = (
                                        ttlv.ttlv_value_view_enumeration(value_view)
                                        if enumeration
                                        else ttlv.ttlv_value_view_integer(value_view) & 0xFFFF_FFFF
                                    )
                                    if observed != raw_value:
                                        raise ValueError("TTLV model did not preserve the raw enum or mask value")

    @staticmethod
    def _item(tag_value: int, kind: str, value: Any) -> Any:
        from kmipkit import ttlv

        with ttlv.codec_limits_defaults() as limits:
            with ttlv.raw_tag_from_raw(tag_value) as raw_tag:
                with ttlv.raw_tag_try_checked(raw_tag) as tag:
                    if kind == "integer":
                        encoded = ttlv.ttlv_value_integer(value)
                    elif kind == "enumeration":
                        encoded = ttlv.ttlv_value_enumeration(value)
                    elif kind == "text":
                        encoded = ttlv.ttlv_value_text_string(value.encode("utf-8"), limits)
                    elif kind == "bytes":
                        encoded = ttlv.ttlv_value_byte_string(value, limits)
                    elif kind == "structure":
                        encoded = ttlv.ttlv_value_structure(value, limits)
                    elif kind == "long_integer":
                        encoded = ttlv.ttlv_value_long_integer(value)
                    elif kind == "big_integer":
                        encoded = ttlv.ttlv_value_big_integer(value, limits)
                    elif kind == "boolean":
                        encoded = ttlv.ttlv_value_boolean(value)
                    elif kind == "date_time":
                        encoded = ttlv.ttlv_value_date_time(value)
                    elif kind == "interval":
                        encoded = ttlv.ttlv_value_interval(value)
                    elif kind == "date_time_extended":
                        encoded = ttlv.ttlv_value_date_time_extended(value)
                    else:
                        raise ValueError("unsupported TTLV value type")
                    with encoded:
                        return ttlv.ttlv_item_create(tag, encoded, limits)

    @classmethod
    def _structure(cls, children: list[Any]) -> Any:
        from kmipkit import ttlv

        with ttlv.codec_limits_defaults() as limits:
            structure = ttlv.ttlv_structure_create()
            for child in children:
                updated = ttlv.ttlv_structure_with_item(structure, child, limits)
                structure.close()
                structure = updated
            return structure

    @classmethod
    def _structure_item(cls, tag_value: int, children: list[Any]) -> Any:
        return cls._item(tag_value, "structure", cls._structure(children))

    @classmethod
    def _protection_storage_masks(cls) -> Any:
        """Build the KMIP table fixture's Hardware/Software On Premises masks."""
        with cls._item(0x0042_015E, "integer", 258) as software_on_premises, \
             cls._item(0x0042_015E, "integer", 257) as hardware_on_premises:
            return cls._structure([software_on_premises, hardware_on_premises])

    @classmethod
    def _legacy_attribute_item(
        cls, value: Any, *, tag: int = 0x0042_00FD, kind: str = "text"
    ) -> Any:
        """Build a direct standard Attribute Item for Current/New Attribute."""
        return cls._item(tag, kind, value)

    @classmethod
    def _attribute(cls, name: str, tag_value: int, kind: str, value: Any) -> Any:
        name_item = cls._item(0x0042_000A, "text", name)
        del tag_value
        value_item = cls._item(0x0042_000B, kind, value)
        return cls._structure_item(0x0042_0008, [name_item, value_item])

    def _fixture_attributes(self, name: str, algorithm: int = 3, bits: int = 256, **options: Any) -> Any:
        return self._attributes(name, algorithm, bits, protocol_version=self._connection["protocol_version"], **options)

    @classmethod
    def _attributes(
        cls, name: str, algorithm: int = 3, bits: int = 256, *, include_comment: bool = False,
        protocol_version: str = "2.1", usage_mask: int | None = None,
    ) -> Any:
        # The pinned AttributeSet accepts Structure for Name. Use a disposable Description for 3.0.
        name_value = cls._item(0x0042_00FC, "text", name) if protocol_version == "3.0" else cls._structure_item(
            0x0042_0053,
            [cls._item(0x0042_0055, "text", name), cls._item(0x0042_0054, "enumeration", 1)],
        )
        attributes = [
            cls._item(0x0042_0028, "enumeration", algorithm),
            cls._item(0x0042_002A, "integer", bits),
            cls._item(
                0x0042_002C,
                "integer",
                usage_mask if usage_mask is not None else (
                    0x03 if algorithm in (4, 6) else 0x180 if algorithm == 9 else 0x0C
                ),
            ),
            name_value,
        ]
        if include_comment:
            attributes.append(cls._item(0x0042_00FD, "text", "KMIPKit interop test"))
        return cls._structure(attributes)

    @staticmethod
    def _cryptographic_parameters(case: dict[str, Any], operation: str) -> Any:
        """Build Table 59 parameters through the installed typed public API."""
        from kmipkit.cryptographic_parameters import CryptographicParameters

        algorithm = case.get("requires", {}).get("algorithm", "AES")
        builder = CryptographicParameters.builder()
        if operation in {"Encrypt", "Decrypt"} and case.get("requires", {}).get("block_cipher_mode") == "GCM":
            builder.cryptographic_algorithm(3).block_cipher_mode(9).padding_method(1).iv_length(96).tag_length(16)
        elif operation in {"Encrypt", "Decrypt"}:
            # The catalog's AES-CBC recipes use CBC with PKCS5 padding.
            builder.cryptographic_algorithm(3).block_cipher_mode(1).padding_method(3)
        elif operation in {"MAC", "MAC Verify"}:
            builder.hashing_algorithm(6)
        elif operation in {"Sign", "Signature Verify"}:
            alg_code = {"RSA": 4, "ECDSA": 6}.get(algorithm, 4)
            if alg_code == 4:
                builder.padding_method(8).hashing_algorithm(6)
            else:
                builder.cryptographic_algorithm(alg_code).hashing_algorithm(6).digital_signature_algorithm(14)
        elif operation == "Hash":
            builder.hashing_algorithm(6)
        return builder.build().into_ttlv()

    @staticmethod
    def _attribute_tag(name: str) -> int | None:
        import json
        from pathlib import Path

        root = Path(__file__).resolve().parents[5]
        catalog = json.loads((root / "verification/conformance/catalog/kmip-2.1.json").read_text(encoding="utf-8"))
        for element in catalog["elements"]:
            if element.get("kind") != "attribute" or element.get("name") != name:
                continue
            for parent in element.get("parent_element_ids", []):
                match = re.fullmatch(r"KMIPKIT-ELEM-TAG-([0-9A-Fa-f]{6})", parent)
                if match:
                    return int(match.group(1), 16)
        return None

    @staticmethod
    def _certificate_request() -> bytes:
        root = Path(__file__).resolve().parents[5]
        return (root / "verification/interop/rust-kmip-validator/tests/fixtures/certificate-request.der").read_bytes()

    def _register_fixture(self, case: dict[str, Any], name: str) -> tuple[int, Any, Any]:
        from kmipkit import ttlv

        requires = case.get("requires", {})
        if "register_object_ttlv" in requires:
            with (ttlv.ttlv_decode(bytes.fromhex(requires["register_attributes_ttlv"])) as attr_item,
                  ttlv.ttlv_item_view_from_item(attr_item) as attr_view,
                  ttlv.ttlv_item_view_value(attr_view) as attr_value,
                  ttlv.ttlv_value_view_structure(attr_value) as attrs):
                from .generic import _fields

                attributes = self._structure([field.copy() for field in _fields(attrs)])
            with attributes, ttlv.ttlv_decode(bytes.fromhex(requires["register_object_ttlv"])) as object_item:
                return int(requires["register_object_type"]), ttlv.ttlv_structure_copy(attributes), object_item.copy()

        default_type = "Symmetric Key" if case.get("case_id") == "test-op-register" else "Opaque Object"
        object_type = case.get("requires", {}).get("object_type", default_type)
        fixture_root = Path(__file__).resolve().parents[5] / "verification/interop/rust-kmip-validator/tests/fixtures"
        if object_type == "Symmetric Key":
            key_material = self._item(0x0042_0043, "bytes", bytes([0x41] * 32))
            key_value = self._structure_item(0x0042_0045, [key_material])
            key_block = self._structure_item(
                0x0042_0040,
                [
                    self._item(0x0042_0042, "enumeration", 1),
                    key_value,
                    self._item(0x0042_0028, "enumeration", 3),
                    self._item(0x0042_002A, "integer", 256),
                ],
            )
            object_item = self._structure_item(0x0042_008F, [key_block])
            attrs = self._fixture_attributes(name)
            raw_object_type = 2
        elif object_type == "Certificate":
            cert = (fixture_root / "certificate.der").read_bytes()
            attrs = self._structure(
                [
                    self._item(0x0042_002C, "integer", 0x20),
                    self._item(0x0042_0028, "enumeration", 6),
                    self._item(0x0042_002A, "integer", 256),
                    self._item(0x0042_00AD, "integer", len(cert) * 8),
                ]
            )
            object_item = self._structure_item(
                0x0042_0013,
                [self._item(0x0042_001D, "enumeration", 1), self._item(0x0042_001E, "bytes", cert)],
            )
            raw_object_type = 1
        elif object_type == "Certificate Request":
            cert = self._certificate_request()
            attrs = self._fixture_attributes(name, 6, 256)
            object_item = self._structure_item(
                0x0042_0018,
                [self._item(0x0042_0019, "enumeration", 1), self._item(0x0042_0140, "bytes", cert)],
            )
            raw_object_type = 10
        elif object_type == "Opaque Object":
            attrs = ttlv.ttlv_structure_create()
            object_item = self._structure_item(
                0x0042_005B,
                [self._item(0x0042_0059, "enumeration", 0x8000_0001), self._item(0x0042_005A, "bytes", b"KMIPKit dedicated opaque fixture")],
            )
            raw_object_type = 8
        elif object_type in {"PGP Key", "Secret Data"}:
            key_material = self._item(0x0042_0043, "bytes", bytes(range(32)))
            key_value = self._structure_item(0x0042_0045, [key_material])
            key_block_fields = [
                self._item(0x0042_0042, "enumeration", 1),
                key_value,
            ]
            if object_type == "PGP Key":
                key_block_fields.extend(
                    [
                        self._item(0x0042_0028, "enumeration", 3),
                        self._item(0x0042_002A, "integer", 256),
                    ]
                )
            key_block = self._structure_item(
                0x0042_0040,
                key_block_fields,
            )
            if object_type == "PGP Key":
                object_item = self._structure_item(
                    0x0042_00BD,
                    [self._item(0x0042_00BE, "integer", 4), key_block],
                )
                attrs = self._fixture_attributes(name)
                raw_object_type = 9
            else:
                attrs = self._structure([self._item(0x0042_002C, "integer", 0x0C)])
                object_item = self._structure_item(
                    0x0042_0085,
                    [self._item(0x0042_0086, "enumeration", 1), key_block],
                )
                raw_object_type = 7
        else:
            raise LocalRecipeUnavailable("Python Register fixture is unavailable for this object type")
        return raw_object_type, attrs, object_item

    def _register_item(self, case: dict[str, Any], name: str, *, fluent_request: Any = None) -> Any:
        from kmipkit import attribute_operations

        object_type, attributes, object_item = self._register_fixture(case, name)
        with attributes, object_item:
            if fluent_request is not None:
                with (attribute_operations.AttributeSet.try_new(attributes) as values,
                      fluent_request.register(object_item, object_type) as builder):
                    if object_type == 8:
                        builder.opaque_object_context(self._extensions.OpaqueObjectContext.GENERIC)
                    return builder.attributes(values).build()
            request = self._extensions.RegisterRequest.create(object_type, attributes, object_item)
            if object_type == 8:
                request = request.with_opaque_object_context(
                    self._extensions.OpaqueObjectContext.GENERIC
                )
            with request:
                return self._extensions.client_batch_item_register(request)

    def _build_item(
        self,
        case: dict[str, Any],
        identifier: Any | None,
        *,
        name: str,
        data: bytes = b"A" * 16,
        auxiliary: bytes | None = None,
        related_identifiers: list[Any] | None = None,
    ) -> Any:
        from kmipkit import extensions, protocol_values, ttlv

        operation = case["operation"]
        extension = self._extensions
        if operation in self._DRAFT:
            return self._build_draft_item(operation, identifier, name, fluent=False, ciphertext=auxiliary)
        if operation == "Set Endpoint Role":
            return extension.client_batch_item_set_endpoint_role(1)
        if operation == "Register":
            return self._register_item(case, name)
        params = (
            self._cryptographic_parameters(case, operation)
            if operation in {"Encrypt", "Decrypt", "MAC", "MAC Verify", "Sign", "Signature Verify", "Hash"}
            else self._structure([])
        )
        attrs = self._fixture_attributes(name, usage_mask=4 if operation == "Derive Key" else None)
        try:
            if operation == "Discover Versions":
                ver = tuple(int(p) for p in self._connection["protocol_version"].split("."))
                return extension.client_batch_item_discover_versions([ver])
            if operation == "Ping":
                return extension.client_batch_item_ping()
            if operation == "Query":
                return extension.client_batch_item_query(
                    [protocol_values.QueryFunction.QUERY_OPERATIONS, protocol_values.QueryFunction.QUERY_OBJECTS]
                )
            if operation == "Poll":
                with extension.PollRequest.create(b"KMIPKit-async-correlation") as request:
                    return extension.client_batch_item_poll_from_request(request)
            if operation == "Cancel":
                with extension.CancelRequest.create(b"KMIPKit-async-correlation") as request:
                    return extension.client_batch_item_cancel_from_request(request)
            if operation == "Get Constraints":
                return extension.client_batch_item_get_constraints()
            if operation == "Login":
                return extension.client_batch_item_login(request_count=1)
            if operation == "Delegated Login":
                rights = ttlv.ttlv_structure_create()
                try:
                    return extension.client_batch_item_delegated_login(rights, request_count=1)
                finally:
                    rights.close()
            if operation == "Log":
                return extension.client_batch_item_log("KMIPKit dedicated interoperability probe")
            if operation == "Interop":
                return extension.client_batch_item_interop(1, name)
            object_type = case.get("requires", {}).get("object_type")
            if operation == "Create" and object_type in {"Private Key", "Public Key"}:
                return self._build_key_pair(case, fluent=False)
            if operation == "Create" and object_type == "Split Key":
                return extension.client_batch_item_create_split_key(2, 2, 2, 1, attrs)
            if operation == "Create":
                masks = (
                    self._protection_storage_masks()
                    if case.get("requires", {}).get("protection_storage_masks")
                    else None
                )
                try:
                    return extension.client_batch_item_create(2, attrs, masks)
                finally:
                    if masks is not None:
                        masks.close()
            if operation == "Create Key Pair":
                return self._build_key_pair(case, fluent=False)
            if operation == "Create Split Key":
                return extension.client_batch_item_create_split_key(2, 2, 2, 1, attrs)
            if operation == "Import":
                key_material = self._item(0x0042_0043, "bytes", bytes([0x41] * 32))
                key_value = self._structure_item(0x0042_0045, [key_material])
                key_block = self._structure_item(
                    0x0042_0040,
                    [
                        self._item(0x0042_0042, "enumeration", 1),
                        key_value,
                        self._item(0x0042_0028, "enumeration", 3),
                        self._item(0x0042_002A, "integer", 256),
                    ],
                )
                sym_key = self._structure_item(0x0042_008F, [key_block])
                any_object = self._structure([sym_key])
                try:
                    return extension.client_batch_item_import(
                        extensions.UniqueIdentifier.text_string(name),
                        2,
                        attrs,
                        any_object,
                        replace_existing=False,
                    )
                finally:
                    any_object.close()
            if operation == "Get Attributes":
                references = self._attribute_references(case)
                return extension.client_batch_item_get_attributes(
                    identifier, references
                )
            if operation == "Get Attribute List":
                return extension.client_batch_item_get_attribute_list(identifier)
            if operation == "Locate":
                if "rotate_attribute_ttlv" in case.get("requires", {}):
                    with self._rotate_locate_attributes(case) as rotate:
                        return extension.client_batch_item_locate(rotate, maximum_items=1, offset_items=0)
                return extension.client_batch_item_locate(attrs, maximum_items=1)
            if operation == "Get":
                return extension.client_batch_item_get(identifier)
            if operation == "Activate":
                return extension.client_batch_item_activate(identifier)
            if operation == "Archive":
                return extension.client_batch_item_archive(identifier)
            if operation == "Destroy":
                return extension.client_batch_item_destroy(identifier)
            if operation == "Recover":
                return extension.client_batch_item_recover(identifier)
            if operation == "Revoke":
                reason = extension.RevocationReason.create(1, None)
                try:
                    request = extension.RevokeRequest.create(identifier, reason, None)
                    return extension.client_batch_item_revoke(request)
                finally:
                    reason.close()
            if operation == "Export":
                return extension.client_batch_item_export(identifier)
            if operation == "Check":
                return extension.client_batch_item_check(identifier, cryptographic_usage_mask=4)
            if operation == "Obtain Lease":
                return extension.client_batch_item_obtain_lease(identifier)
            if operation == "Get Usage Allocation":
                return extension.client_batch_item_get_usage_allocation(identifier, 1)
            if operation == "Set Constraints":
                constraints = ttlv.ttlv_structure_create()
                try:
                    return extension.client_batch_item_set_constraints(constraints)
                finally:
                    constraints.close()
            if operation == "Set Defaults":
                return extension.client_batch_item_set_defaults()
            if operation == "Re-key":
                return extension.client_batch_item_rekey(identifier)
            if operation == "Re-key Key Pair":
                return extension.client_batch_item_rekey_key_pair(identifier)
            if operation == "Derive Key":
                derivation_parameters = self._structure(
                    [
                        self._item(0x0042_0084, "bytes", b"KMIPKit-PBKDF2-Salt"),
                        self._item(0x0042_003C, "integer", 1000),
                    ]
                )
                try:
                    return extension.client_batch_item_derive_key(
                        2,
                        [identifier],
                        1,
                        derivation_parameters,
                        attrs,
                    )
                finally:
                    derivation_parameters.close()
            if operation in {"Add Attribute", "Set Attribute", "Modify Attribute"}:
                comment = self._item(0x0042_00FD, "text", "KMIPKit interop test")
                if operation == "Add Attribute":
                    try:
                        return extension.client_batch_item_add_attribute(identifier, comment)
                    finally:
                        comment.close()
                if operation == "Set Attribute":
                    try:
                        return extension.client_batch_item_set_attribute(identifier, comment)
                    finally:
                        comment.close()
                comment.close()
                tag = 0x0042_00FD
                kind = "text"
                current_value = (
                    "old test value"
                    if case["case_id"] == "test-neg-modify-attribute-current-mismatch"
                    else "KMIPKit interop test"
                )
                current = self._legacy_attribute_item(current_value, tag=tag, kind=kind)
                updated = self._legacy_attribute_item("new test value", tag=tag, kind=kind)
                try:
                    return extension.client_batch_item_modify_attribute(identifier, current, updated)
                finally:
                    current.close()
                    updated.close()
            if operation == "Delete Attribute":
                current = self._legacy_attribute_item("KMIPKit interop test")
                try:
                    return extension.client_batch_item_delete_attribute(
                        identifier,
                        current,
                        extensions.AttributeReference.tag(0x0042_00FD),
                    )
                finally:
                    current.close()
            if operation == "Adjust Attribute":
                return extension.client_batch_item_adjust_attribute(
                    identifier,
                    extensions.AttributeReference.tag(0x0042_0001),
                    1,
                    ttlv.ttlv_value_integer(1),
                )
            if operation in {"Encrypt", "Decrypt", "MAC", "MAC Verify", "Sign", "Signature Verify"}:
                with ttlv.codec_limits_defaults() as limits:
                    payload = ttlv.ttlv_value_byte_string(data, limits)
                    if operation in {"Encrypt", "Decrypt"}:
                        gcm = case.get("requires", {}).get("block_cipher_mode") == "GCM"
                        iv = bytes(12 if gcm else 16)
                        aad = b"kmipkit authenticated data" if gcm else None
                        if operation == "Encrypt":
                            return extension.client_batch_item_encrypt(
                                identifier, params, payload, iv, authenticated_encryption_additional_data=aad,
                            )
                        return extension.client_batch_item_decrypt(
                            identifier, params, payload, iv, auxiliary if gcm else None,
                            authenticated_encryption_additional_data=aad,
                        )
                    if operation == "MAC":
                        return extension.client_batch_item_mac(identifier, params, payload)
                    if operation == "MAC Verify":
                        return extension.client_batch_item_mac_verify(identifier, params, payload, auxiliary or bytes(32))
                    if operation == "Sign":
                        return extension.client_batch_item_sign(identifier, params, payload)
                    return extension.client_batch_item_signature_verify(identifier, params, payload, signature_data=auxiliary or bytes(256))
            if operation == "Hash":
                with ttlv.codec_limits_defaults() as limits:
                    payload = ttlv.ttlv_value_byte_string(data, limits)
                    return extension.client_batch_item_hash(params, payload)
            if operation == "RNG Retrieve":
                return extension.client_batch_item_rng_retrieve(32)
            if operation == "RNG Seed":
                return extension.client_batch_item_rng_seed(bytes(32))
            if operation == "Certify":
                return extension.client_batch_item_certify(
                    certificate_request_type=1,
                    certificate_request_value=self._certificate_request(),
                )
            if operation == "Re-certify":
                return extension.client_batch_item_recertify(
                    identifier,
                    certificate_request_type=1,
                    certificate_request_value=(Path(__file__).resolve().parents[5] / "verification/interop/rust-kmip-validator/tests/fixtures/certificate-request.der").read_bytes(),
                )
            if operation == "Re-Provision":
                csr = (Path(__file__).resolve().parents[5] / "verification/interop/rust-kmip-validator/tests/fixtures/certificate-request.der").read_bytes()
                request = self._structure(
                    [self._item(0x0042_0019, "enumeration", 1), self._item(0x0042_0140, "bytes", csr)]
                )
                return extension.client_batch_item_reprovision(certificate_request=request)
            if operation == "Validate":
                certificate_bytes = (
                    Path(__file__).resolve().parents[5]
                    / "verification/interop/rust-kmip-validator/tests/fixtures/certificate.der"
                ).read_bytes()
                certificate = self._structure(
                    [
                        self._item(0x0042_001D, "enumeration", 1),
                        self._item(0x0042_001E, "bytes", certificate_bytes),
                    ]
                )
                try:
                    return extension.client_batch_item_validate([certificate], [])
                finally:
                    certificate.close()
            if operation == "PKCS#11":
                function = self._structure([self._item(0x0042_015A, "enumeration", 1)])
                try:
                    return extension.client_batch_item_pkcs11(function)
                finally:
                    function.close()
            if operation == "Join Split Key":
                split_identifiers = related_identifiers or [identifier, identifier]
                if len(split_identifiers) < 2:
                    raise LocalRecipeUnavailable("Create Split Key did not return two part identifiers")
                references = [extension.SplitKeyReference(value, 2) for value in split_identifiers[:2]]
                try:
                    return extension.client_batch_item_join_split_key(
                        2,
                        references,
                        attributes=attrs,
                    )
                finally:
                    for reference in references:
                        reference.close()
            raise LocalRecipeUnavailable("operation requires a recipe not available in the Python public API")
        finally:
            attrs.close()
            params.close()

    def _exchange(
        self, item: Any, *, asynchronous_indicator: int | None = None, verify_query: bool = False,
        verify_hash: bool = False, verify_locate: bool = False,
        query_field: int | None = None, discover_version: Any | None = None,
        high_level_exchange: Callable[[Any], Any] | None = None, expect_nonce: bool = False,
        key_block: tuple[Any, Any | None, int] | None = None,
        register_readback: tuple[Any, dict[str, Any]] | None = None,
        attribute_readback: tuple[Any, int, str, Any] | None = None,
        check_identifier: Any | None = None,
        add_attribute_identifier: Any | None = None,
        set_attribute_identifier: Any | None = None,
        modify_attribute_identifier: Any | None = None,
        delete_attribute_identifier: Any | None = None,
        export_identifier: Any | None = None,
    ) -> dict[str, Any]:
        from kmipkit import protocol_values, ttlv

        batch = None
        authentication = None
        limits = ttlv.codec_limits_defaults()
        try:
            if high_level_exchange is not None:
                response = high_level_exchange(limits)
            else:
                batch = self._client_module.Batch.create()
                if asynchronous_indicator is not None:
                    batch.set_asynchronous_indicator(asynchronous_indicator)
                batch.add_item(item)
                authentication = self._authentication()
                if authentication is not None:
                    batch.set_authentication(authentication)
                    authentication = None
                response = self._client.execute(batch, limits)
            try:
                if (verify_hash or verify_query or query_field is not None or discover_version is not None
                        ) and response.item_count() != 1:
                    raise ValueError("Response batch count did not match the request")
                observed = response.item_at(0)
                status_code = int(observed.result_status)
                reason_code = observed.result_reason
                success = status_code == protocol_values.ResultStatus.SUCCESS
                pending = status_code == 2
                unsupported = (
                    status_code == protocol_values.ResultStatus.OPERATION_FAILED
                    and reason_code in (
                        protocol_values.ResultReason.OPERATION_NOT_SUPPORTED,
                        protocol_values.ResultReason.FEATURE_NOT_SUPPORTED,
                    )
                )
                policy_restricted = (
                    status_code == protocol_values.ResultStatus.OPERATION_FAILED
                    and reason_code == protocol_values.ResultReason.PERMISSION_DENIED
                )
                pending_correlation = observed.pending_correlation_value
                result = {
                    "status": (
                        "passed" if success
                        else "pending" if pending
                        else "server_unsupported" if unsupported
                        else "policy_restricted" if policy_restricted
                        else "failed"
                    ),
                    "library_correctness": "passed",
                    "server_compatibility": (
                        "supported" if success
                        else "unsupported" if unsupported
                        else "policy_restricted" if policy_restricted
                        else "unknown"
                    ),
                    "parity": "not_compared",
                    "result_status_code": status_code,
                    "result_reason_code": None if reason_code is None else int(reason_code),
                    "_identifiers": [value for value in (
                        observed.unique_identifier,
                        observed.private_key_unique_identifier,
                        observed.public_key_unique_identifier,
                        *(observed.split_key_unique_identifiers or ()),
                        *(identifier for identifier in (
                            getattr(getattr(observed, "rekey_key_pair_response", None),
                                    "private_key_unique_identifier", None),
                            getattr(getattr(observed, "rekey_key_pair_response", None),
                                    "public_key_unique_identifier", None),
                        ) if identifier is not None),
                        *(payload.unique_identifier for payload in (
                            getattr(observed, "activate_response", None),
                            getattr(observed, "certify_response", None),
                            getattr(observed, "destroy_response", None),
                            getattr(observed, "archive_response", None),
                            getattr(observed, "recover_response", None),
                            getattr(observed, "revoke_response", None),
                            getattr(observed, "register_response", None),
                            getattr(observed, "derive_key_response", None),
                            getattr(observed, "import_response", None),
                            getattr(observed, "join_split_key_response", None),
                            getattr(observed, "rekey_response", None),
                            getattr(observed, "reprovision_response", None),
                            getattr(observed, "create_group_response", None),
                            getattr(observed, "create_user_response", None),
                            getattr(observed, "create_credential_response", None),
                            getattr(observed, "encapsulate_response", None),
                            getattr(observed, "decapsulate_response", None),
                        ) if payload is not None),
                    ) if value is not None],
                    "_bytes": None if verify_hash else self._response_bytes(observed),
                    "_auth_tag": (observed.encrypt_response.authenticated_encryption_tag
                                  if observed.encrypt_response is not None else None),
                    "_ticket_ttlv": (
                        observed.login_response.ticket_ttlv
                        if observed.login_response is not None
                        else None
                    ),
                    "_pending_correlation": None if pending_correlation is None else bytearray(pending_correlation),
                }
                if verify_hash:
                    if observed.operation != protocol_values.Operation.HASH:
                        raise ValueError("Hash response operation did not match the request")
                    payload = observed.hash_response
                    if success and payload is None:
                        raise ValueError("Hash response payload is unavailable")
                    result["_hash_correlation"] = None
                    if payload is not None:
                        with payload.response_ttlv:
                            result["_bytes"] = payload.data
                            result["_hash_correlation"] = payload.correlation_value
                if verify_query or query_field is not None:
                    if observed.operation != protocol_values.Operation.QUERY:
                        raise ValueError("Query response operation does not match the request")
                    if success:
                        query = observed.typed_query_response()
                        if query is None:
                            result.update(status="failed", server_compatibility="unknown",
                                          diagnostic="Query response payload is unavailable")
                        else:
                            with query:
                                # Exercise both decoded code lists without reporting any server data.
                                operations, _ = query.operations, query.object_types
                                if (query_field is None and not expect_nonce
                                        and (not operations or not all(operations))):
                                    result.update(
                                        status="failed", server_compatibility="unknown",
                                        diagnostic="Query did not advertise any operations",
                                    )
                                if query_field is not None:
                                    from .generic import _has_query_structure

                                    with query.raw_view() as fields:
                                        if not _has_query_structure(fields, query_field):
                                            result.update(
                                                status="failed", server_compatibility="unknown",
                                                diagnostic="Query did not return the requested nonempty structure",
                                            )
                if register_readback is not None and success:
                    from .generic import matches_registered_attribute

                    identifier, requires = register_readback
                    payload = observed.get_attributes_response
                    verified = False
                    if payload is not None:
                        try:
                            if payload.attributes is not None and payload.unique_identifier == identifier.text:
                                with ttlv.ttlv_structure_view(payload.attributes) as view:
                                    verified = matches_registered_attribute(view, requires)
                        finally:
                            payload.close()
                    if not verified:
                        result.update(status="failed", server_compatibility="unknown",
                                      diagnostic="Get Attributes did not return the registered vendor value")
                if attribute_readback is not None and success:
                    from .generic import _has_key_attribute

                    identifier, tag, kind, expected = attribute_readback
                    payload = observed.get_attributes_response
                    verified = False
                    if payload is not None:
                        try:
                            if payload.unique_identifier == identifier.text and payload.attributes is not None:
                                with ttlv.ttlv_structure_view(payload.attributes) as view:
                                    verified = _has_key_attribute(view, tag, kind, expected)
                        finally:
                            payload.close()
                    if not verified:
                        result.update(status="failed", server_compatibility="unknown",
                                      diagnostic="Get Attributes did not return the requested attribute value")
                if check_identifier is not None and success:
                    payload = observed.check_response
                    verified = False
                    if payload is not None:
                        try:
                            returned = payload.unique_identifier
                            verified = returned is not None and returned.text == check_identifier.text
                        finally:
                            payload.close()
                    if not verified:
                        result.update(status="failed", server_compatibility="unknown",
                                      diagnostic="Check did not return the requested Unique Identifier")
                if add_attribute_identifier is not None and success:
                    payload = observed.add_attribute_response
                    verified = (payload is not None
                                and payload.unique_identifier == add_attribute_identifier.text)
                    if not verified:
                        result.update(status="failed", server_compatibility="unknown",
                                      diagnostic="Add Attribute did not return the requested Unique Identifier")
                if set_attribute_identifier is not None and success:
                    payload = observed.set_attribute_response
                    verified = (payload is not None
                                and payload.unique_identifier == set_attribute_identifier.text)
                    if not verified:
                        result.update(status="failed", server_compatibility="unknown",
                                      diagnostic="Set Attribute did not return the requested Unique Identifier")
                if modify_attribute_identifier is not None and success:
                    payload = observed.modify_attribute_response
                    verified = (payload is not None
                                and payload.unique_identifier == modify_attribute_identifier.text)
                    if not verified:
                        result.update(status="failed", server_compatibility="unknown",
                                      diagnostic="Modify Attribute did not return the requested Unique Identifier")
                if delete_attribute_identifier is not None and success:
                    payload = observed.delete_attribute_response
                    verified = (payload is not None
                                and payload.unique_identifier == delete_attribute_identifier.text)
                    if not verified:
                        result.update(status="failed", server_compatibility="unknown",
                                      diagnostic="Delete Attribute did not return the requested Unique Identifier")
                if expect_nonce and success:
                    from .generic import nonce_in_header

                    with observed.response_header_ttlv() as header, ttlv.ttlv_structure_view(header) as view:
                        if not nonce_in_header(view):
                            result.update(status="failed", server_compatibility="unknown",
                                          diagnostic="Query did not return a usable Nonce")
                if discover_version is not None:
                    if observed.operation != protocol_values.Operation.DISCOVER_VERSIONS:
                        raise ValueError("Discover Versions response operation does not match the request")
                    if success and observed.supported_versions != (discover_version,):
                        result.update(status="failed", server_compatibility="unknown",
                                      diagnostic="Discover Versions did not return exactly the offered version")
                if high_level_exchange is not None:
                    result["actual_api_level"] = "high-level"
                if key_block is not None and success:
                    from .generic import key_block_matches

                    identifier, wrapping_key, format_code = key_block
                    object_type = 2 if format_code == 7 else 3 if format_code in {11, 21} else 4
                    get = observed.get_response()
                    with ttlv.ttlv_structure_view(get.object) if get and get.object else nullcontext() as object_view:
                        verified = (get is not None and get.object_type_raw == object_type and get.unique_identifier == identifier
                                    and object_view is not None
                                    and key_block_matches(object_view, None if wrapping_key is None else wrapping_key.text, format_code))
                    if not verified:
                        result.update(status="failed", library_correctness="failed", server_compatibility="unknown",
                                      diagnostic="Get did not return the expected Key Block")
                locate_response = observed.locate_response()
                if success and verify_locate and (locate_response is None or (
                    len(locate_response.unique_identifiers) > 1 or (
                        locate_response.located_items is not None
                        and locate_response.located_items < len(locate_response.unique_identifiers)
                    )
                )):
                    raise ValueError("Locate returned an invalid bounded result")
                if locate_response is not None:
                    result["_identifiers"].extend(locate_response.unique_identifiers)
                if export_identifier is not None and success:
                    from .generic import key_block_matches

                    export = getattr(observed, "export_response", None)
                    if export is None:
                        diagnostic = "Export response omitted its typed payload"
                    elif export.unique_identifier != export_identifier:
                        diagnostic = "Export response returned a different Unique Identifier"
                    elif export.object_type_raw != 2:
                        diagnostic = "Export response did not identify a Symmetric Key"
                    elif export.any_object is None:
                        diagnostic = "Export response omitted its Any Object"
                    elif not key_block_matches(export.any_object, None, 1):
                        diagnostic = "Export response Any Object did not match its Raw AES Key Block"
                    else:
                        diagnostic = None
                    if diagnostic is not None:
                        result.update(
                            status="failed", library_correctness="failed",
                            server_compatibility="unknown",
                            diagnostic=diagnostic,
                        )
                return result
            finally:
                response.close()
        finally:
            if authentication is not None:
                authentication.close()
            if batch is not None:
                batch.close()
            limits.close()

    def query_operations_and_objects(self) -> dict[str, Any]:
        from kmipkit.protocol_values import QueryFunction

        with self._extensions.client_batch_item_query([
            QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_OBJECTS,
        ]) as query:
            return self._exchange(query, verify_query=True)

    @staticmethod
    def _response_bytes(observed: Any) -> bytes | None:
        ciphertext = getattr(observed, "encapsulate_data", None)
        if isinstance(ciphertext, bytes):
            return ciphertext
        for name, member in (
            ("encrypt_response", "data"),
            ("decrypt_response", "data"),
            ("mac_response", "mac_data"),
            ("sign_response", "signature_data"),
            ("hash_response", "data"),
        ):
            result = getattr(observed, name, None)
            if result is not None:
                value = getattr(result, member, None)
                return value if isinstance(value, bytes) else None
        return None

    def _async_exchange(self, operation: str, correlation: bytes | bytearray | None = None) -> dict[str, Any]:
        from kmipkit import protocol_values, ttlv

        limits = ttlv.codec_limits_defaults()
        outcome = None
        try:
            if operation == "Query Asynchronous Requests":
                outcome = self._client.execute_query_async_requests(
                    limits,
                    correlation_values=None if correlation is None else [correlation],
                )
            elif operation == "Poll":
                outcome = self._client.execute_poll(correlation or b"", limits)
            elif operation == "Process":
                outcome = self._client.execute_process(
                    correlation or b"", limits, asynchronous_indicator=1
                )
            elif operation == "Cancel":
                outcome = self._client.execute_cancel(correlation or b"", limits)
            else:
                raise ValueError("unsupported asynchronous operation")
            metadata = outcome.metadata_v1
            status_code = int(metadata.result_status)
            reason_code = metadata.result_reason
            unsupported = (
                status_code == protocol_values.ResultStatus.OPERATION_FAILED
                and reason_code in (
                    protocol_values.ResultReason.OPERATION_NOT_SUPPORTED,
                    protocol_values.ResultReason.FEATURE_NOT_SUPPORTED,
                )
            )
            next_correlation = bytearray()
            has_correlation = outcome.with_asynchronous_correlation_value(
                lambda value: next_correlation.extend(value)
            )
            response = (
                outcome.poll_response()
                if operation == "Poll"
                else outcome.process_response()
                if operation == "Process"
                else outcome.query_async_requests_response()
                if operation == "Query Asynchronous Requests"
                else outcome.cancel_response()
            )
            is_pending = bool(getattr(response, "is_pending", False))
            if not has_correlation:
                next_correlation = None
            return {
                "status": "passed" if status_code in (protocol_values.ResultStatus.SUCCESS, 2) else "server_unsupported" if unsupported else "failed",
                "library_correctness": "passed",
                "server_compatibility": "supported" if status_code in (protocol_values.ResultStatus.SUCCESS, 2) else "unsupported" if unsupported else "unknown",
                "parity": "not_compared",
                "result_status_code": status_code,
                "result_reason_code": None if reason_code is None else int(reason_code),
                "_pending": is_pending,
                "_cancellation_result": (
                    None if response is None else getattr(response, "cancellation_result", None)
                ),
                "_correlation": next_correlation,
            }
        finally:
            if outcome is not None:
                outcome.close()
            limits.close()

    def _start_async_create(self, name: str) -> dict[str, Any]:
        attributes = self._fixture_attributes(name, 3, 128)
        try:
            item = self._extensions.client_batch_item_create(2, attributes)
        finally:
            attributes.close()
        return self._exchange(item, asynchronous_indicator=1)

    def _cleanup_async_fixture(self, name: str, identifiers: list[Any]) -> bool:
        if not identifiers:
            catalog, _ = load_catalog(DEFAULT_CATALOG)
            locate_case = next(case for case in catalog["test_cases"] if case["case_id"] == "test-op-locate")
            with self._build_item(locate_case, None, name=name) as item:
                locate = self._exchange(item, verify_locate=True)
            if locate["status"] != "passed":
                return False
            identifiers.extend(locate.get("_identifiers", []))
        clean = True
        for identifier in reversed(identifiers):
            try:
                result = self._exchange(self._extensions.client_batch_item_destroy(identifier))
                clean = clean and result["status"] == "passed"
            except Exception:
                clean = False
        return clean

    def _run_version_boundary(self, test_case: dict[str, Any]) -> dict[str, Any]:
        from kmipkit import errors, ttlv

        operation = test_case["operation"]
        rejected_before_transport = False
        try:
            if operation in {"Process", "Query Asynchronous Requests"}:
                with ttlv.codec_limits_defaults() as limits:
                    response = (
                        self._client.execute_process(b"kmipkit-version-boundary", limits)
                        if operation == "Process"
                        else self._client.execute_query_async_requests(limits)
                    )
                    response.close()
            else:
                identifier = self._extensions.UniqueIdentifier.text_string("kmipkit-version-boundary")
                build = self._build_fluent_item if self._api_level == "fluent" else self._build_item
                with build(test_case, identifier, name="kmipkit-version-boundary") as item:
                    self._exchange(item)
        except errors.ClientExecutionError as error:
            rejected_before_transport = error.delivery is errors.DeliveryState.NOT_SENT
        status = "passed" if rejected_before_transport else "failed"
        diagnostic = ("KMIPKit rejected the Rotate tag before transport."
                      if "rotate_attribute_ttlv" in test_case.get("requires", {})
                      else "KMIPKit rejected the version boundary before transport.")
        return {
            "status": status,
            "library_correctness": status,
            "server_compatibility": "unknown",
            "parity": "not_compared",
            "diagnostic": diagnostic if rejected_before_transport
            else "The request was not rejected before transport.",
        }

    def _run_async_case(self, test_case: dict[str, Any], name: str, *, exchange=None) -> dict[str, Any]:
        exchange = self._async_exchange if exchange is None else exchange
        operation = test_case["operation"]
        if exchange == self._async_exchange and self._api_level == "fluent":
            from kmipkit.fluent import Request

            def fluent_exchange(target, correlation=None):
                request = Request(self._client)
                builder = request.cancel(correlation) if target == "Cancel" else request.poll(correlation)
                with builder, builder.build():
                    pass
                return self._async_exchange(target, correlation)

            exchange = fluent_exchange
        if test_case.get("requires", {}).get("expected_status") == "NotSent":
            return self._run_version_boundary(test_case)
        if test_case.get("requires", {}).get("workflow_type") == "async_unknown_poll":
            result = exchange("Poll", b"unknown-unissued-value")
            if result.get("result_status_code") == 1 and result.get("result_reason_code") == 43:
                result.update(status="passed", library_correctness="passed",
                              server_compatibility="supported", parity="not_compared")
            else:
                result.update(status="failed", library_correctness="failed",
                              diagnostic="Poll did not preserve Invalid Asynchronous Correlation Value")
            result.pop("_pending", None)
            result.pop("_correlation", None)
            return result
        if operation == "Query Asynchronous Requests":
            result = exchange(operation)
            result.pop("_pending", None)
            result.pop("_correlation", None)
            return result
        setup = self._start_async_create(name)
        identifiers = list(setup.get("_identifiers", []))
        failure = "The prerequisite asynchronous Create request failed."
        if setup.get("result_status_code") == 1 and not identifiers:
            return self._blocked_prerequisite(failure)
        final: dict[str, Any]
        correlation = setup.get("_pending_correlation")
        try:
            if setup["status"] in {"server_unsupported", "failed"}:
                final = self._blocked_prerequisite(failure)
            elif setup["status"] != "pending" or not correlation:
                final = {
                    "status": "not_run",
                    "library_correctness": "passed",
                    "server_compatibility": "unknown",
                    "parity": "not_compared",
                    "diagnostic": "server completed the asynchronous Create inline; no correlation value was available",
                }
            elif operation == "Poll" or test_case.get("requires", {}).get("workflow_type") in {"async_poll", "async_cancel"}:
                current = correlation
                final = {
                    "status": "not_run",
                    "library_correctness": "passed",
                    "server_compatibility": "supported",
                    "parity": "not_compared",
                    "diagnostic": "server remained Pending after the bounded Poll sequence",
                }
                target = "Cancel" if test_case.get("requires", {}).get("workflow_type") == "async_cancel" else "Poll"
                for _ in range(1 if target == "Cancel" else 16):
                    final = exchange(target, current)
                    if target == "Cancel":
                        expected = test_case["requires"]["protocol_scenario"]["expected"]["cancel_response_value"]
                        expected_value = {"Canceled": 1, "Unable to Cancel": 2, "Completed": 3,
                                          "Failed": 4, "Unavailable": 5}[expected]
                        if final.pop("_cancellation_result", None) != expected_value:
                            final.update(status="failed", library_correctness="failed",
                                         diagnostic="Cancel did not preserve the selected Cancellation Result")
                        final.pop("_pending", None)
                        final.pop("_correlation", None)
                        break
                    if final["status"] != "passed" or not final["_pending"]:
                        final.pop("_pending", None)
                        final.pop("_correlation", None)
                        break
                    next_value = final.get("_correlation")
                    if not next_value:
                        final.update(
                            status="failed",
                            library_correctness="failed",
                            server_compatibility="unknown",
                            diagnostic="Pending Poll response omitted its correlation value",
                        )
                        break
                    if isinstance(current, bytearray):
                        current[:] = bytes(len(current))
                    current = next_value
                else:
                    final = {
                        "status": "not_run",
                        "library_correctness": "passed",
                        "server_compatibility": "supported",
                        "parity": "not_compared",
                        "diagnostic": "server remained Pending after the bounded Poll sequence",
                    }
                if isinstance(current, bytearray):
                    current[:] = bytes(len(current))
            else:
                final = exchange(operation, correlation)
                final.pop("_pending", None)
                final.pop("_correlation", None)
        finally:
            if isinstance(correlation, bytearray):
                correlation[:] = bytes(len(correlation))
            cleanup_succeeded = self._cleanup_async_fixture(name, identifiers)
        if not cleanup_succeeded:
            final.update(
                status="failed",
                library_correctness="not_checked",
                server_compatibility="unknown",
                diagnostic="asynchronous fixture cleanup failed",
            )
        if (test_case.get("requires", {}).get("workflow_type") == "async_poll"
                and test_case["requires"]["protocol_scenario"]["expected"].get("final_status") == "OperationFailed"
                and final.get("result_status_code") == 1 and final.get("result_reason_code") == 256):
            final.update(status="passed", library_correctness="passed",
                         server_compatibility="supported", parity="not_compared")
        return final

    @staticmethod
    def _blocked_prerequisite(diagnostic: str) -> dict[str, Any]:
        return {
            "status": "not_run", "library_correctness": "not_checked",
            "server_compatibility": "unknown", "parity": "not_compared",
            "diagnostic": diagnostic,
        }

    def _run_single_hash(self, test_case: dict[str, Any]) -> dict[str, Any]:
        data = b"abc"
        build = self._build_fluent_item if self._api_level == "fluent" else self._build_item
        with build(test_case, None, name=self._fixture_name(test_case), data=data) as item:
            outcome = self._exchange(item, verify_hash=True)
        if outcome["status"] == "passed" and (
            outcome["_bytes"] != hashlib.sha256(data).digest() or outcome["_hash_correlation"] is not None
        ):
            outcome.update(status="failed", library_correctness="failed", server_compatibility="unknown",
                           diagnostic="Single-part Hash did not return the expected SHA-256 digest")
        return outcome

    def _run_multipart_hash(self, test_case: dict[str, Any]) -> dict[str, Any]:
        from kmipkit import ttlv
        from kmipkit.fluent import Request

        chunks = (b"KMIP ", b"Hash", b"!")
        correlation = None
        for index, data in enumerate(chunks):
            init = True if index == 0 else None
            end = True if index == len(chunks) - 1 else None
            with self._cryptographic_parameters(test_case, "Hash") as parameters:
                if self._connection["api_level"] == "fluent":
                    with Request(self._client).hash() as builder:
                        builder.cryptographic_parameters_structure(parameters).data(data)
                        if correlation is not None:
                            builder.correlation_value(correlation)
                        if init is not None:
                            builder.init_indicator(init)
                        if end is not None:
                            builder.final_indicator(end)
                        item = builder.build()
                else:
                    with ttlv.codec_limits_defaults() as limits, ttlv.ttlv_value_byte_string(data, limits) as payload:
                        item = self._extensions.client_batch_item_hash(
                            parameters, payload, correlation_value=correlation,
                            init_indicator=init, final_indicator=end,
                        )
            with item:
                outcome = self._exchange(item, verify_hash=True)
            returned = outcome.pop("_hash_correlation")
            if outcome["status"] != "passed":
                return outcome
            expected_digest = hashlib.sha256(b"".join(chunks)).digest() if end else None
            correlation_matches = init or returned is None or returned == correlation
            valid_correlation = bool(returned) if init else correlation_matches
            if not valid_correlation or not correlation_matches or outcome["_bytes"] != expected_digest:
                return {**outcome, "status": "failed", "library_correctness": "failed",
                        "server_compatibility": "unknown", "diagnostic": "Multipart Hash response fields did not match the stage"}
            if init:
                correlation = returned
        return outcome

    @staticmethod
    def _fixture_name(test_case: dict[str, Any]) -> str:
        return f"kmipkit-python-{test_case['case_id']}-{uuid.uuid4()}"

    def _execute_asymmetric_key(self, format_code: int) -> dict[str, Any]:
        from .generic import pair_key_attributes

        common, private, public = pair_key_attributes(self, format_code)
        with (self._structure(common) as common_attributes,
              self._structure(private) as private_attributes,
              self._structure(public) as public_attributes):
            with self._extensions.client_batch_item_create_key_pair(
                common_attributes=common_attributes, private_key_attributes=private_attributes,
                public_key_attributes=public_attributes,
            ) as request:
                created = self._exchange(request)
        owned = created.get("_identifiers", ())
        outcome = self._blocked_prerequisite("Create Key Pair did not return both owned identifiers")
        try:
            if created["status"] == "passed" and len(owned) == 2 and owned[0] != owned[1]:
                identifier = owned[int(format_code in {11, 21})]
                if self._api_level == "fluent":
                    with self._client.request().get_request() as builder:
                        request = builder.unique_identifier(identifier).key_format_type(format_code).build()
                else:
                    request = self._extensions.client_batch_item_get(identifier, key_format_type=format_code)
                with request:
                    result = self._exchange(request, key_block=(identifier, None, format_code))
                outcome = {key: value for key, value in result.items() if not key.startswith("_")}
        finally:
            for identifier in reversed(owned):
                with self._extensions.client_batch_item_destroy(identifier) as destroy:
                    cleanup = self._exchange(destroy)
                if cleanup["status"] != "passed":
                    outcome.update(status="failed", library_correctness="not_checked", server_compatibility="unknown",
                                   diagnostic="Cleanup Destroy failed for an asymmetric key fixture")
        return outcome

    def _execute_id_placeholder_batch(self, case: dict[str, Any], name: str) -> dict[str, Any]:
        """Execute the catalog's ordered object-creation batch scenarios."""
        from kmipkit import client, extensions
        from kmipkit.fluent import Request

        placeholder = extensions.UniqueIdentifier.id_placeholder()
        case_id = case["case_id"]
        if case_id in {"test-batch-create-activate-destroy", "test-batch-create-activate-destroy-normative"}:
            operations = ["Create", "Activate", "Get Attribute List", "Revoke", "Destroy"]
        elif case_id == "test-batch-order-required-placeholder-resolution":
            operations = ["Create", "Activate"]
        elif case_id == "test-batch-order-omitted-defaults-true":
            operations = ["Create", "Activate"]
        else:
            raise LocalRecipeUnavailable("Python has no recipe for this ID Placeholder batch scenario")
        ordered = case_id != "test-batch-order-omitted-defaults-true"
        attributes = self._fixture_attributes(name)
        requests = []
        response = None
        batch = None
        fluent_batch = None
        try:
            if self._api_level == "fluent":
                request = Request(self._client)
                with attributes as source:
                    from kmipkit import attribute_operations
                    with attribute_operations.AttributeSet.try_new(source) as attribute_set:
                        with request.create() as builder:
                            requests.append(builder.object_type(2).attributes(attribute_set).build())
                for operation in operations[1:]:
                    if operation == "Activate":
                        requests.append(request.activate(placeholder).build())
                    elif operation == "Get Attribute List":
                        requests.append(request.get_attribute_list().build())
                    elif operation == "Revoke":
                        requests.append(request.revoke(placeholder, 1).build())
                    elif operation == "Destroy":
                        requests.append(request.destroy(placeholder).build())
                fluent_batch = self._client.batch()
                if ordered:
                    fluent_batch.ordered()
                for index, item in enumerate(requests):
                    requests[index] = extensions.with_unique_batch_item_id(
                        item, index.to_bytes(4, "big")
                    )
                    fluent_batch.add(requests[index])
                response = fluent_batch.execute()
            else:
                requests.append(extensions.client_batch_item_create(2, attributes))
                attributes = None
                for operation in operations[1:]:
                    if operation == "Activate":
                        requests.append(extensions.client_batch_item_activate(placeholder))
                    elif operation == "Get Attribute List":
                        requests.append(extensions.client_batch_item_get_attribute_list())
                    elif operation in {"Revoke", "Destroy"}:
                        requests.append(self._build_item({"operation": operation, "requires": {}},
                                                         placeholder, name=name))
                batch = client.Batch.create()
                if ordered:
                    batch.set_ordered(True)
                for index, item in enumerate(requests):
                    requests[index] = extensions.with_unique_batch_item_id(
                        item, index.to_bytes(4, "big")
                    )
                    batch.add_item(requests[index])
                response = self._client.execute(batch, self._client.codec_limits)
                batch = None

            expected = len(operations)
            if response.item_count() != expected:
                raise ValueError(f"ID Placeholder batch returned {response.item_count()} items, expected {expected}")
            failures = [int(response.item_at(index).result_status) for index in range(expected)]
            if any(status != 0 for status in failures):
                created = response.item_at(0).unique_identifier
                if failures[0] == 0 and created is not None:
                    build = self._build_fluent_item if self._api_level == "fluent" else self._build_item
                    if failures[1] == 0:
                        try:
                            with build({"operation": "Revoke", "requires": {}},
                                       created, name=name) as revoke:
                                self._exchange(revoke)
                        except Exception:
                            pass
                    try:
                        with build({"operation": "Destroy", "requires": {}},
                                   created, name=name) as destroy:
                            self._exchange(destroy)
                    except Exception:
                        pass
                return {
                    "status": "failed", "library_correctness": "passed",
                    "server_compatibility": "unknown", "parity": "not_compared",
                    "result_status_code": next(status for status in failures if status != 0),
                    "diagnostic": f"ID Placeholder batch item statuses were {failures}",
                }
            if operations[-1] != "Destroy":
                created = response.item_at(0).unique_identifier
                if created is None:
                    return {
                        "status": "failed", "library_correctness": "passed",
                        "server_compatibility": "unknown", "parity": "not_compared",
                        "diagnostic": "Create succeeded but did not return an identifier for cleanup",
                    }
                build = self._build_fluent_item if self._api_level == "fluent" else self._build_item
                with build({"operation": "Destroy", "requires": {}}, created, name=name) as destroy:
                    cleanup = self._exchange(destroy)
                if cleanup["status"] != "passed":
                    return {
                        "status": "failed", "library_correctness": "passed",
                        "server_compatibility": "unknown", "parity": "not_compared",
                        "diagnostic": "The ordered placeholder scenario passed but fixture cleanup failed",
                    }
            return {
                "status": "passed", "library_correctness": "passed",
                "server_compatibility": "supported", "parity": "not_compared",
                "result_status_code": 0,
                "diagnostic": f"All {expected} catalog batch operations succeeded through the ID Placeholder.",
            }
        finally:
            if response is not None:
                response.close()
            if batch is not None:
                batch.close()
            if fluent_batch is not None:
                fluent_batch.close()
            if attributes is not None:
                attributes.close()
            for item in requests:
                try:
                    item.close()
                except Exception:
                    pass

    def _execute_key_block(self, wrapped: bool) -> dict[str, Any]:
        from .generic import key_block_attributes, wrapping_specification_fields

        owned = []
        active = None

        def create(for_wrapping):
            with self._structure(key_block_attributes(self, for_wrapping)) as attributes:
                result = self._exchange(self._extensions.client_batch_item_create(2, attributes))
            identifiers = result.get("_identifiers", [])
            owned.extend(identifiers)
            if result["status"] == "passed" and len(identifiers) == 1:
                return identifiers[0]
            return None

        outcome = self._blocked_prerequisite("Create did not return an owned AES fixture")
        try:
            identifier = create(False)
            if identifier is None:
                return outcome
            wrapping = create(True) if wrapped else None
            if wrapped:
                if wrapping is None:
                    return outcome
                activated = self._exchange(self._extensions.client_batch_item_activate(wrapping))
                if activated["status"] != "passed" or wrapping not in activated.get("_identifiers", ()):
                    outcome = self._blocked_prerequisite("Activate did not confirm the wrapping key")
                    return outcome
                active = wrapping
            spec = self._structure(wrapping_specification_fields(self, wrapping.text)) if wrapped else None
            with spec or nullcontext():
                if self._api_level == "fluent":
                    with self._client.request().get_request() as builder:
                        builder.unique_identifier(identifier)
                        if spec is None:
                            builder.key_format_type(7)
                        else:
                            builder.key_wrapping_specification(spec)
                        request = builder.build()
                else:
                    request = self._extensions.client_batch_item_get(
                        identifier, key_format_type=None if wrapped else 7, key_wrapping_specification=spec,
                    )
                with request:
                    result = self._exchange(request, key_block=(identifier, wrapping, 7))
                    outcome = {key: value for key, value in result.items() if not key.startswith("_")}
            return outcome
        finally:
            if active is not None:
                revoke_case = {"operation": "Revoke", "requires": {}}
                with self._build_item(revoke_case, active, name="kmipkit-key-block") as revoke:
                    self._exchange(revoke)
            for identifier in reversed(owned):
                with self._extensions.client_batch_item_destroy(identifier) as destroy:
                    cleanup = self._exchange(destroy)
                if cleanup["status"] != "passed":
                    outcome.update(status="failed", library_correctness="not_checked", server_compatibility="unknown",
                                   diagnostic="Cleanup Destroy failed for a Key Block fixture")

    def execute_case(self, test_case: dict[str, Any]) -> dict[str, Any]:
        case_id = test_case["case_id"]
        operation = test_case["operation"]
        if case_id in {
            "test-batch-create-activate-destroy",
            "test-batch-create-activate-destroy-normative",
            "test-batch-order-required-placeholder-resolution",
            "test-batch-order-omitted-defaults-true",
        }:
            return self._execute_id_placeholder_batch(test_case, self._fixture_name(test_case))
        if operation == "Hash":
            return (self._run_multipart_hash(test_case) if case_id == "test-multipart-hash-sha256"
                    else self._run_single_hash(test_case))
        unique_name = self._fixture_name(test_case)
        key_block_shape = test_case.get("requires", {}).get("key_block_shape")
        key_material_format = test_case.get("requires", {}).get("key_material_format")
        if operation == "Get" and key_material_format in {"10", "11", "20", "21"}:
            return self._execute_asymmetric_key(int(key_material_format))
        if operation == "Get" and key_block_shape in {"wrapped", "transparent"}:
            return self._execute_key_block(key_block_shape == "wrapped")
        if test_case.get("requires", {}).get("expected_status") == "NotSent":
            return self._run_version_boundary(test_case)
        if (self._api_level == "high-level" and operation == "Discover Versions"
                and self._connection.get("authentication", {}).get("username_password")):
            return {
                "status": "not_run", "library_correctness": "not_checked",
                "server_compatibility": "unknown", "parity": "not_compared",
                "diagnostic": "The high-level Discover Versions method cannot set a KMIP batch credential",
            }
        if case_id == "test-op-discover-versions":
            offered = self._extensions.ProtocolVersion(*(int(v) for v in self._connection["protocol_version"].split(".")))
            if self._api_level == "high-level":
                outcome = self._exchange(
                    None, discover_version=offered,
                    high_level_exchange=lambda limits: self._client.discover_versions(
                        limits, protocol_versions=[offered]),
                )
            elif self._api_level == "fluent":
                with self._client.request().discover_versions() as builder, builder.protocol_version(offered).build() as item:
                    outcome = self._exchange(item, discover_version=offered)
            else:
                with self._extensions.client_batch_item_discover_versions([offered]) as item:
                    outcome = self._exchange(item, discover_version=offered)
            return {key: value for key, value in outcome.items() if not key.startswith("_")}
        if operation == "Query":
            parameters = test_case.get("requires", {})
            query_field = int(parameters["query_result_tag"]) if "query_result_tag" in parameters else None
            expect_nonce = case_id == "test-query-attestation-nonce"
            if "query_function" in parameters:
                functions = [int(parameters["query_function"])]
            elif expect_nonce:
                functions = [7]
            elif case_id == "test-query-username-password-credential":
                functions = [1]
            else:
                functions = [1, 2]
            if self._api_level == "high-level":
                outcome = self._exchange(
                    None, verify_query=True, query_field=query_field, expect_nonce=expect_nonce,
                    high_level_exchange=lambda limits: self._execute_query(functions, limits),
                )
            elif self._api_level == "fluent":
                with self._client.request().query() as builder, builder.functions(functions).build() as item:
                    outcome = self._exchange(item, verify_query=True, query_field=query_field, expect_nonce=expect_nonce)
            else:
                with self._extensions.client_batch_item_query(functions) as item:
                    outcome = self._exchange(item, verify_query=True, query_field=query_field, expect_nonce=expect_nonce)
            return {key: value for key, value in outcome.items() if not key.startswith("_")}
        if operation == "Locate" and "rotate_attribute_ttlv" in test_case.get("requires", {}):
            build = self._build_fluent_item if self._api_level == "fluent" else self._build_item
            with build(test_case, None, name=unique_name) as item:
                outcome = self._exchange(item, verify_locate=True)
            return {key: value for key, value in outcome.items() if not key.startswith("_")}
        if operation in {"Poll", "Process", "Cancel", "Query Asynchronous Requests"} or test_case.get("requires", {}).get("workflow_type") in {"async_poll", "async_cancel", "async_unknown_poll"}:
            return self._run_async_case(test_case, unique_name)
        identifiers: list[Any] = []
        target_identifier = None
        setup_required = operation not in self._NO_OBJECT
        algorithm_name = test_case.get("requires", {}).get("algorithm", "AES")
        if operation == "Re-key Key Pair":
            algorithm_name = "RSA"
        elif operation in {"Sign", "Signature Verify"}:
            algorithm_name = "RSA"
        elif operation in {"MAC", "MAC Verify"}:
            algorithm_name = "HMAC_SHA256"
        algorithm = {"AES": 3, "RSA": 4, "ECDSA": 6, "HMAC_SHA256": 9}.get(algorithm_name, 3)
        bits = int(test_case.get("requires", {}).get("key_length", 256))
        if operation == "Re-key Key Pair":
            bits = 2048
        gcm = test_case.get("requires", {}).get("block_cipher_mode") == "GCM"
        outcome: dict[str, Any] | None = None
        activated_ids: list[Any] = []
        try:
            if operation == "Re-certify":
                # Re-certify needs an existing certificate identifier.  The normal
                # object fixture is a symmetric key, so register a real certificate
                # fixture for this operation instead of sending a malformed request.
                certificate_case = dict(test_case)
                certificate_case["requires"] = dict(test_case.get("requires", {}))
                certificate_case["requires"]["object_type"] = "Certificate"
                if self._api_level == "fluent":
                    from kmipkit.fluent import Request

                    register_item = self._register_item(
                        certificate_case, unique_name, fluent_request=Request(self._client),
                    )
                else:
                    register_item = self._register_item(certificate_case, unique_name)
                setup = self._exchange(register_item)
                if setup["status"] != "passed":
                    return self._blocked_prerequisite("server did not register the certificate fixture")
                registered_ids = setup.get("_identifiers", [])
                if len(registered_ids) != 1:
                    return {
                        "status": "failed", "library_correctness": "failed",
                        "server_compatibility": "unknown", "parity": "not_compared",
                        "diagnostic": "successful certificate Register omitted Unique Identifier",
                    }
                target_identifier = registered_ids[0]
                identifiers.extend(registered_ids)
            elif (operation == "Get Attributes"
                    and test_case.get("requires", {}).get("attribute") == "Certificate Attributes"):
                certificate_case = dict(test_case)
                certificate_case["requires"] = dict(test_case.get("requires", {}))
                certificate_case["requires"]["object_type"] = "Certificate"
                if self._api_level == "fluent":
                    from kmipkit.fluent import Request

                    register_item = self._register_item(
                        certificate_case, unique_name, fluent_request=Request(self._client),
                    )
                else:
                    register_item = self._register_item(certificate_case, unique_name)
                setup = self._exchange(register_item)
                if setup["status"] != "passed":
                    return self._blocked_prerequisite("server did not register the certificate fixture")
                registered_ids = setup.get("_identifiers", [])
                if len(registered_ids) != 1:
                    return {
                        "status": "failed", "library_correctness": "failed",
                        "server_compatibility": "unknown", "parity": "not_compared",
                        "diagnostic": "successful certificate Register omitted Unique Identifier",
                    }
                target_identifier = registered_ids[0]
                identifiers.extend(registered_ids)
                setup_required = False
            if setup_required:
                attributes = self._fixture_attributes(
                    unique_name,
                    algorithm,
                    bits,
                    include_comment=operation in {"Set Attribute", "Modify Attribute", "Delete Attribute"},
                    usage_mask=512 if operation == "Derive Key" else None,
                )
                try:
                    if operation == "Join Split Key":
                        setup_item = self._extensions.client_batch_item_create_split_key(2, 2, 2, 1, attributes)
                    elif algorithm in {4, 6}:
                        setup_item = self._extensions.client_batch_item_create_key_pair(common_attributes=attributes)
                    else:
                        setup_item = self._extensions.client_batch_item_create(2, attributes)
                    setup = self._exchange(setup_item)
                finally:
                    attributes.close()
                created_ids = setup.get("_identifiers", [])
                if setup["status"] != "passed":
                    return self._blocked_prerequisite("server did not create the owned object fixture")
                if not created_ids:
                    return {
                        "status": "failed", "library_correctness": "failed",
                        "server_compatibility": "unknown", "parity": "not_compared",
                        "diagnostic": "successful Create omitted Unique Identifier",
                    }
                identifiers.extend(created_ids)
                target_identifier = created_ids[0]
                if operation == "Recover":
                    archived = self._exchange(self._extensions.client_batch_item_archive(target_identifier))
                    if archived["status"] != "passed":
                        outcome = self._blocked_prerequisite("server rejected Archive during Recover setup")
                        return outcome
                    if target_identifier not in archived.get("_identifiers", ()):
                        outcome = {"status": "failed", "library_correctness": "failed",
                                   "server_compatibility": "unknown", "parity": "not_compared",
                                   "diagnostic": "Archive setup returned a different identifier"}
                        return outcome
                if operation in {"Encrypt", "Decrypt", "MAC", "MAC Verify", "Sign", "Signature Verify"} and case_id != "test-neg-encrypt-preactive-key":
                    for key_identifier in created_ids:
                        activated = self._exchange(self._extensions.client_batch_item_activate(key_identifier))
                        if activated.get("result_status_code") in (None, 0):
                            activated_ids.append(key_identifier)
                        if activated["status"] != "passed":
                            outcome = self._blocked_prerequisite("server did not activate the owned key fixture")
                            return outcome
                if operation == "Derive Key":
                    for key_identifier in created_ids:
                        activated = self._exchange(self._extensions.client_batch_item_activate(key_identifier))
                        if activated.get("result_status_code") in (None, 0):
                            activated_ids.append(key_identifier)
                        if activated["status"] != "passed":
                            return self._blocked_prerequisite("server did not activate the Derive Key source fixture")
                        if key_identifier not in activated.get("_identifiers", ()):
                            return {
                                "status": "failed", "library_correctness": "failed",
                                "server_compatibility": "unknown", "parity": "not_compared",
                                "diagnostic": "Activate setup returned a different Derive Key source identifier",
                            }
                if operation == "Signature Verify" and len(created_ids) > 1:
                    target_identifier = created_ids[1]
            if operation == "Revoke":
                activated = self._exchange(self._extensions.client_batch_item_activate(target_identifier))
                if activated.get("result_status_code") in (None, 0):
                    activated_ids.append(target_identifier)
                if activated["status"] != "passed":
                    outcome = self._blocked_prerequisite("server rejected activation of the owned fixture")
                    return outcome
                if target_identifier not in activated.get("_identifiers", ()):
                    outcome = {"status": "failed", "library_correctness": "failed",
                               "server_compatibility": "unknown", "parity": "not_compared",
                               "diagnostic": "Activate setup returned a different identifier"}
                    return outcome
            if operation in {"Deactivate", "Obliterate"}:
                activated = self._exchange(self._extensions.client_batch_item_activate(target_identifier))
                if activated.get("result_status_code") in (None, 0):
                    activated_ids.append(target_identifier)
                if activated["status"] != "passed":
                    outcome = self._blocked_prerequisite("server rejected activation of the owned fixture")
                    return outcome
                if operation == "Obliterate":
                    with self._build_item(test_case | {"operation": "Revoke"}, target_identifier, name=unique_name) as revoke:
                        revoked = self._exchange(revoke)
                    if revoked["status"] != "passed":
                        outcome = self._blocked_prerequisite("server rejected revocation of the owned fixture")
                        return outcome
                    with self._extensions.client_batch_item_destroy(target_identifier) as destroy:
                        destroyed = self._exchange(destroy)
                    if destroyed["status"] != "passed":
                        outcome = self._blocked_prerequisite("server rejected destruction of the owned fixture")
                        return outcome
            if operation in self._DRAFT_KEM:
                with (
                    self._fixture_attributes(unique_name, 0x3A, 768) as attributes,
                    self._extensions.client_batch_item_create_key_pair(common_attributes=attributes) as create,
                ):
                    pair = self._exchange(create)
                if pair["status"] != "passed":
                    return self._blocked_prerequisite("server did not create the ML-KEM fixture key pair")
                identifiers.extend(pair.get("_identifiers", []))
                if len(identifiers) != 2:
                    raise LocalRecipeUnavailable("server did not return two owned ML-KEM identifiers")
                private, public = identifiers
                for identifier in (private, public):
                    with self._extensions.client_batch_item_activate(identifier) as activate:
                        active = self._exchange(activate)
                    if active["status"] != "passed":
                        outcome = self._blocked_prerequisite("server rejected activation of an owned ML-KEM key")
                        return outcome
                ciphertext = None
                if operation == "Decapsulate":
                    with self._build_draft_item("Encapsulate", public, unique_name, fluent=False) as encapsulate:
                        output = self._exchange(encapsulate)
                    if output["status"] == "passed":
                        self._own_kem_fixture(identifiers, output)
                    ciphertext = output.get("_bytes")
                    if output["status"] != "passed":
                        outcome = self._blocked_prerequisite("server did not complete the Encapsulate setup")
                        return outcome
                    if not ciphertext:
                        raise LocalRecipeUnavailable("successful Encapsulate setup returned no ciphertext")
                with self._build_draft_item(
                    operation, public if operation == "Encapsulate" else private, unique_name,
                    fluent=self._api_level == "fluent", ciphertext=ciphertext,
                ) as request:
                    outcome = self._exchange(request)
                if outcome["status"] == "passed":
                    self._own_kem_fixture(identifiers, outcome)
                return outcome
            built_high_level = False
            high_level_exchange = None
            if operation == "Logout":
                login = self._exchange(self._extensions.client_batch_item_login(request_count=2))
                if login["status"] != "passed":
                    return login
                ticket = login.get("_ticket_ttlv")
                if ticket is None:
                    raise LocalRecipeUnavailable("Python Login response has no public Ticket recipe")
                try:
                    result = self._exchange(self._extensions.client_batch_item_logout(ticket))
                finally:
                    ticket.close()
                outcome = result
                return result
            elif operation == "Join Split Key":
                if len(identifiers) < 2:
                    raise LocalRecipeUnavailable("server did not return two identifiers for Create Split Key")
                references = [self._extensions.SplitKeyReference(value, 2) for value in identifiers[:2]]
                try:
                    target = self._extensions.client_batch_item_join_split_key(2, references)
                finally:
                    for reference in references:
                        reference.close()
            elif operation == "Decrypt":
                source = test_case | {"operation": "Encrypt"}
                with self._build_item(source, target_identifier, name=unique_name) as request:
                    encrypted = self._exchange(request)
                data = encrypted.get("_bytes")
                tag = encrypted.get("_auth_tag") if gcm else None
                if encrypted["status"] != "passed" or data is None:
                    if gcm:
                        outcome = self._blocked_prerequisite("server did not complete the Encrypt setup")
                        return outcome
                    return encrypted
                if gcm:
                    if len(data) != 16 or not tag or len(tag) != 16:
                        outcome = self._blocked_prerequisite("Encrypt setup omitted the AES-GCM data or tag")
                        return outcome
                    if test_case["requires"].get("expected_status") == "OperationFailed":
                        tag = bytes([tag[0] ^ 1]) + tag[1:]
                if self._api_level == "fluent":
                    target = self._build_fluent_item(
                        test_case, target_identifier, name=unique_name, data=data, auxiliary=tag,
                    )
                else:
                    target = self._build_item(
                        test_case, target_identifier, name=unique_name, data=data, auxiliary=tag,
                        related_identifiers=identifiers,
                    )
            elif operation in {"MAC Verify", "Signature Verify"}:
                source_case = test_case | {"operation": "MAC" if operation == "MAC Verify" else "Sign"}
                sign_identifier = identifiers[0] if operation == "Signature Verify" and identifiers else target_identifier
                signature = self._exchange(self._build_item(source_case, sign_identifier, name=unique_name))
                if signature["status"] != "passed" or signature.get("_bytes") is None:
                    return signature
                if self._api_level == "fluent":
                    target = self._build_fluent_item(
                        test_case, target_identifier, name=unique_name, auxiliary=signature["_bytes"]
                    )
                else:
                    target = self._build_item(
                        test_case, target_identifier, name=unique_name, auxiliary=signature["_bytes"],
                        related_identifiers=identifiers,
                    )
            else:
                if operation == "Check" and self._api_level == "high-level":
                    target = None
                    high_level_exchange = lambda limits: self._client.check_by_id(
                        target_identifier, limits, cryptographic_usage_mask=4,
                    )
                    built_high_level = True
                elif self._api_level == "fluent":
                    target = self._build_fluent_item(
                        test_case, target_identifier, name=unique_name, related_identifiers=identifiers
                    )
                elif self._api_level == "high-level":
                    target = self._build_high_level_item(test_case, target_identifier, name=unique_name)
                    built_high_level = True
                else:
                    target = self._build_item(test_case, target_identifier, name=unique_name, related_identifiers=identifiers)
            attribute_readback = None
            if operation == "Get Attributes" and case_id in {
                "test-op-get-attributes", "test-attr-cryptographic-length",
            }:
                from .generic import KEY_ATTRIBUTES

                tag, kind, expected = KEY_ATTRIBUTES[case_id]
                attribute_readback = (target_identifier, tag, kind, expected)
            result = self._exchange(
                target, attribute_readback=attribute_readback,
                high_level_exchange=high_level_exchange,
                verify_locate=(operation == "Locate"),
                check_identifier=target_identifier if operation == "Check" else None,
                add_attribute_identifier=(target_identifier if operation == "Add Attribute" else None),
                set_attribute_identifier=(target_identifier if operation == "Set Attribute" else None),
                modify_attribute_identifier=(target_identifier if operation == "Modify Attribute" else None),
                delete_attribute_identifier=(target_identifier if operation == "Delete Attribute" else None),
                export_identifier=(target_identifier if operation == "Export" else None),
            )
            if operation == "Archive" and result.get("result_status_code") in (None, 0):
                restored = self._exchange(self._extensions.client_batch_item_recover(target_identifier))
                if (restored["status"] != "passed"
                        or target_identifier not in restored.get("_identifiers", ())):
                    result.update(status="failed", library_correctness="failed",
                                  server_compatibility="unknown", parity="not_compared",
                                  diagnostic="Archive fixture could not be recovered with its original identifier")
            if operation == "Activate" and result.get("result_status_code") in (None, 0) and target_identifier is not None:
                activated_ids.append(target_identifier)
            if operation == "Revoke" and result["status"] == "passed" and target_identifier in activated_ids:
                activated_ids.remove(target_identifier)
            if built_high_level:
                result["actual_api_level"] = "high-level"
            if (operation in {"Activate", "Archive", "Recover", "Revoke", "Destroy"}
                    and result["status"] == "passed"
                    and target_identifier not in result.get("_identifiers", ())):
                result.update(status="failed", library_correctness="failed", server_compatibility="unknown",
                              diagnostic="KMIP lifecycle response returned a different identifier")
            if operation in self._CREATES_OBJECTS and result["status"] == "passed":
                for identifier in result.get("_identifiers", []):
                    if identifier not in identifiers:
                        identifiers.append(identifier)
            if operation == "Decrypt" and result["status"] == "passed" and (
                result.get("_bytes") != b"A" * 16
                or gcm and test_case["requires"].get("expected_status") == "OperationFailed"
            ):
                result.update(status="failed", library_correctness="failed", server_compatibility="unknown")
            if operation == "Encrypt" and gcm and result["status"] == "passed":
                if len(result.get("_bytes") or b"") != 16 or len(result.get("_auth_tag") or b"") != 16:
                    result.update(status="failed", library_correctness="failed", server_compatibility="unknown",
                                  diagnostic="Encrypt omitted the AES-GCM ciphertext or authentication tag")
            outcome = result
            if operation == "Register" and "register_attribute_value" in test_case.get("requires", {}) and result["status"] == "passed":
                owned = result.get("_identifiers", [])
                if len(owned) != 1:
                    result.update(status="failed", diagnostic="Register omitted the fixture identifier")
                else:
                    read_case = test_case | {"operation": "Get Attributes"}
                    build = self._build_fluent_item if self._api_level == "fluent" else self._build_item
                    with build(read_case, owned[0], name=unique_name) as readback:
                        outcome = self._exchange(readback, register_readback=(owned[0], test_case["requires"]))
            if operation in {"Destroy", "Obliterate"} and result["status"] == "passed" and target_identifier in identifiers:
                identifiers.remove(target_identifier)
        finally:
            for active_id in reversed(activated_ids):
                try:
                    with self._build_item(test_case | {"operation": "Revoke"}, active_id, name=unique_name) as revoke:
                        cleanup = self._exchange(revoke)
                    revoked = (cleanup["status"] == "passed"
                               and active_id in cleanup.get("_identifiers", ()))
                except Exception:
                    revoked = False
                if not revoked and outcome is not None:
                    outcome.update(status="failed", library_correctness="not_checked",
                                   server_compatibility="unknown", diagnostic="test fixture Revoke cleanup failed")
            for identifier in reversed(identifiers):
                try:
                    cleanup = self._exchange(self._extensions.client_batch_item_destroy(identifier))
                    if cleanup["status"] not in {"passed", "server_unsupported"} and outcome is not None:
                        outcome.update(
                            status="failed",
                            library_correctness="not_checked",
                            server_compatibility="unknown",
                            diagnostic="test fixture cleanup failed",
                        )
                except Exception:
                    if outcome is not None:
                        outcome.update(
                            status="failed",
                            library_correctness="not_checked",
                            server_compatibility="unknown",
                            diagnostic="test fixture cleanup failed",
                        )
        return outcome or {
            "status": "failed", "library_correctness": "not_checked",
            "server_compatibility": "unknown", "parity": "not_compared",
        }

    @staticmethod
    def _own_kem_fixture(identifiers: list[Any], result: dict[str, Any]) -> None:
        created = tuple(dict.fromkeys(result.get("_identifiers", ())))
        if len(created) != 1 or created[0] in identifiers:
            raise LocalRecipeUnavailable("successful KEM result requires a new secret fixture identifier")
        identifiers.append(created[0])

    def close(self) -> None:
        self._client.close()


@dataclass(frozen=True)
class NormalizedResponse:
    status: str
    result_reason: str = ""
    object_type: str = ""
    sanitized_payload_hex: str = ""


@dataclass(frozen=True)
class EquivalenceResult:
    is_equivalent: bool
    discrepancies: list[str]


class EquivalenceVerifier:
    @staticmethod
    def verify_equivalence(responses: dict[str, NormalizedResponse]) -> EquivalenceResult:
        discrepancies: list[str] = []
        if not responses or len(responses) <= 1:
            return EquivalenceResult(is_equivalent=True, discrepancies=discrepancies)

        items = list(responses.items())
        base_label, base_resp = items[0]
        for label, resp in items[1:]:
            if resp.status != base_resp.status:
                discrepancies.append(
                    f"[{label}] status '{resp.status}' differs from [{base_label}] '{base_resp.status}'"
                )
            if resp.result_reason != base_resp.result_reason:
                discrepancies.append(
                    f"[{label}] result_reason '{resp.result_reason}' differs from [{base_label}] '{base_resp.result_reason}'"
                )
            if resp.object_type != base_resp.object_type:
                discrepancies.append(
                    f"[{label}] object_type '{resp.object_type}' differs from [{base_label}] '{base_resp.object_type}'"
                )
            if resp.sanitized_payload_hex != base_resp.sanitized_payload_hex:
                discrepancies.append(f"[{label}] payload differs from [{base_label}]")

        return EquivalenceResult(is_equivalent=len(discrepancies) == 0, discrepancies=discrepancies)


class RecipeRunner:
    @staticmethod
    def execute_with_guaranteed_teardown(
        setup_fn: Callable[[], bool] | None,
        target_fn: Callable[[], Any] | None,
        teardown_fn: Callable[[], bool] | None,
    ) -> Any:
        if setup_fn and not setup_fn():
            raise RuntimeError("Setup phase failed")
        try:
            return target_fn() if target_fn else None
        finally:
            if teardown_fn:
                teardown_fn()
