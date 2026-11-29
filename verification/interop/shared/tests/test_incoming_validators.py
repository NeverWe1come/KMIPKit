"""Controlled peers for the independently installed KMIP 2.x direct tag listeners."""

from functools import lru_cache
import hashlib
import importlib.util
from importlib.metadata import PackageNotFoundError, distribution
import json
import os
import select
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from xml.etree.ElementTree import fromstring

from verification.interop.shared.tools.operation_catalog import (
    build_catalog, build_normative_catalog, direction, with_cases,
)
from verification.interop.shared.tools.cosmian_minimum import build_selection
from verification.interop.shared.tools.oasis_ttlv import WireValues, encode
from verification.interop.shared.tools.table_asymmetric_key_exchanges import asymmetric_key_cases
from verification.interop.shared.tools.table_attribute_exchange import attribute_exchange
from verification.interop.shared.tools.table_authenticated_encryption import authenticated_encryption_cases
from verification.interop.shared.tools.table_key_block_exchanges import key_block_cases
from verification.interop.shared.tools.table_query_fields import credential_case, nonce_case, query_cases
from verification.interop.shared.tools.table_rotate_boundaries import rotate_cases
from verification.interop.shared.tools.table_transparent_registration import transparent_registration_cases

ROOT = Path(__file__).resolve().parents[4]
INTEROP = ROOT / "verification/interop"
PKI = ROOT / "bindings/python/tests/fixtures/login-mtls"
JAR_CONSUMER = INTEROP / "java-kmip-validator"
PYTHON_CONSUMER = INTEROP / "python-kmip-validator"
PYTHON_MANIFEST = PYTHON_CONSUMER / "build/artifact-manifest.json"
RUST = Path(os.environ.get(
    "KMIPKIT_VALIDATOR_BIN", INTEROP / "rust-kmip-validator/target/debug/rust-kmip-validator",
)).resolve()
C = INTEROP / "c-kmip-validator/build/kmip_validator_c"
JAVA = JAR_CONSUMER / "build/install/java-kmip-validator/bin/java-kmip-validator"
OPERATIONS = {
    "Discover Versions": 0x1E, "Notify": 0x1B, "Put": 0x1C, "Query": 0x18, "Set Endpoint Role": 0x32,
}
BASELINE_ATTRIBUTE_CASES_WITHOUT_EXISTING_CONTROLLED_ROUTE = {
    "test-attr-protection-period",
    "test-attr-quantum-safe",
    "test-attr-random-number-generator",
    "test-attr-revocation-reason",
    "test-attr-short-unique-identifier",
    "test-attr-unique-identifier",
    "test-attr-usage-limits",
    "test-attr-x.509-certificate-identifier",
    "test-attr-x.509-certificate-issuer",
    "test-attr-x.509-certificate-subject",
}


def wire_item(tag, kind, payload):
    return tag.to_bytes(3, "big") + bytes([kind]) + struct.pack(">I", len(payload)) + payload + bytes(-len(payload) % 8)


def structure(tag, *fields):
    return wire_item(tag, 1, b"".join(fields))


def repack_item(item):
    tag, kind, value = item
    if kind == 1:
        return structure(tag, *(repack_item(child) for child in value))
    return wire_item(tag, kind, value)


def number(tag, kind, value):
    return wire_item(tag, kind, value.to_bytes(4, "big"))


def version(minor):
    return structure(0x420069, number(0x42006A, 2, 2), number(0x42006B, 2, minor))


def offered_payload(name, minor, invalid):
    if name == "Discover Versions":
        return [version(minor), version(1 - minor)]
    if name == "Notify":
        return [wire_item(0x420094, 7, b"fixture-notification")]
    if name == "Put":
        fields = [wire_item(0x420094, 7, b"fixture-object")]
        if not invalid:
            fields += [
                number(0x420070, 5, 1),
                structure(0x42005B, number(0x420059, 5, 1), wire_item(0x42005A, 8, b"fixture")),
            ]
        return fields
    if name == "Query":
        return [number(0x420074, 5, 1), number(0x420074, 5, 3)]
    return [number(0x420151, 5, 1)]


def read_exact(stream, length):
    value = bytearray()
    while len(value) < length:
        chunk = stream.recv(length - len(value))
        if not chunk:
            raise ValueError("Listener closed without returning a complete TTLV frame")
        value.extend(chunk)
    return value


def parse_items(wire):
    items = []
    while wire:
        if len(wire) < 8:
            raise ValueError("Truncated TTLV header")
        size = int.from_bytes(wire[4:8], "big")
        end = 8 + size
        next_item = end + (-size % 8)
        if len(wire) < next_item or any(wire[end:next_item]):
            raise ValueError("Truncated TTLV value or non-zero padding")
        tag, kind = int.from_bytes(wire[:3], "big"), wire[3]
        value = bytes(wire[8:end])
        items.append((tag, kind, parse_items(value) if kind == 1 else value))
        wire = wire[next_item:]
    return items


def only(items, tag, kind):
    matches = [(actual_kind, value) for actual_tag, actual_kind, value in items if actual_tag == tag]
    if len(matches) != 1 or matches[0][0] != kind:
        raise ValueError(f"Expected one TTLV tag 0x{tag:06x} of type {kind}")
    return matches[0][1]


@lru_cache(maxsize=2)
def version_catalog(version):
    return build_catalog(ROOT, version)


@lru_cache(maxsize=2)
def normative_catalog(version):
    catalog, _ = build_normative_catalog(ROOT, version)
    return catalog


def installed_validators():
    try:
        distribution("kmipkit")
        python_package_installed = True
    except PackageNotFoundError:
        python_package_installed = False
    validators = (
        ("rust", RUST.is_file()), ("c", C.is_file()), ("java", JAVA.is_file()),
        ("python", PYTHON_MANIFEST.is_file() and python_package_installed
         and importlib.util.find_spec("kmipkit_validator") is not None),
    )
    required = os.environ.get("KMIPKIT_REQUIRED_INTEROP_VALIDATOR")
    if not required:
        # The common foundation job has no validator binaries installed. Only
        # exercise consumers that this job actually built or installed; the
        # language-specific jobs set REQUIRED to make absence a hard failure.
        return tuple((name, True) for name, available in validators if available)
    if not dict(validators).get(required):
        raise AssertionError(f"Required installed validator is unavailable: {required}")
    return ((required, True),)



def connection_config(minor, port, *, incoming):
    trust = "client-cert.pem" if incoming else "server-cert.pem"
    return {
        "server_id": "controlled-fixture", "protocol_version": f"2.{minor}",
        "server_product": "controlled", "server_version": "1", "server_configuration_fingerprint": "a" * 64,
        "transport": "raw_tls", "encoding": "TTLV", "api_level": "generic-ttlv",
        "endpoints": {"raw_tls": {"host": "127.0.0.1", "port": port}},
        "tls": {"ca_cert_path": str(PKI / trust), "client_cert_path": str(PKI / "client-cert.pem"),
                "client_key_path": str(PKI / "client-key.pem"), "read_timeout_seconds": 5,
                "server_name_override": "localhost"},
        "environment": {"kind": "dedicated_test", "dedicated_test_environment_confirmed": True},
        "execution_policy": {"probe_unsupported": True, "allow_mutations": True},
    }


def read_message(stream):
    frame = read_exact(stream, 8)
    size = int.from_bytes(frame[4:8], "big")
    frame += read_exact(stream, size + (-size % 8))
    return parse_items(frame)


def save_evidence(report, catalog, label):
    destination = os.environ.get("KMIPKIT_TABLE_EVIDENCE_DIR")
    if not destination:
        return
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    report_bytes = report.read_bytes()
    catalog_bytes = catalog.read_bytes()
    digest = hashlib.sha256(catalog_bytes).hexdigest()
    (destination / f"catalog-{digest}.json").write_bytes(catalog_bytes)
    (destination / f"results-{label}.json").write_bytes(report_bytes)


class DirectTagValidatorTests(unittest.TestCase):
    def test_create_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.create_exchange(language, minor, route)

    def test_create_protection_storage_masks_across_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            if not available:
                continue
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        for case_id in (
                            "test-op-create-protection-storage-masks-present",
                            "test-op-create-protection-storage-masks-omitted",
                        ):
                            with self.subTest(protection_storage_masks=case_id.endswith("omitted")):
                                self.create_exchange(language, minor, route, case_id)

    def test_protection_storage_mask_attribute_readback_across_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            if not available:
                continue
            for minor in (0, 1):
                for route in routes[language]:
                    for case_id in (
                        "test-attr-protection-storage-mask",
                        "test-attr-protection-storage-mask-normative",
                    ):
                        with self.subTest(language=language, version=f"2.{minor}", route=route, case=case_id):
                            self.owned_key_exchange(
                                language, minor, case_id, 11,
                                attribute=(0x42015E, 2, 258), route=route, normative=True,
                            )

    def test_symmetric_key_object_row_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route,
                                      managed_object="Symmetric Key"):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.create_exchange(language, minor, route, "test-obj-symmetric-key")

    def test_create_key_pair_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.create_key_pair_exchange(language, minor, route)

    def test_private_and_public_key_rows_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for case_id in ("test-obj-private-key", "test-obj-public-key"):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          managed_object=case_id):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.create_key_pair_exchange(language, minor, route, case_id)

    def test_create_split_key_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.create_split_key_exchange(language, minor, route)

    def test_split_key_object_row_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route,
                                      managed_object="Split Key"):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.create_split_key_exchange(language, minor, route, "test-obj-split-key")

    def test_join_split_key_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.join_split_key_exchange(language, minor, route)

    def join_split_key_exchange(self, language, minor, route):
        case_id = "test-op-join-split-key"
        shares = (b"kmipkit-joined-share-one", b"kmipkit-joined-share-two")
        joined = b"kmipkit-joined-key"
        source = b"kmipkit-join-source"
        expected_cleanup = {joined, *shares}
        destroyed = set()
        source_created = split_created = joined_created = False
        with tempfile.TemporaryDirectory(prefix="kmipkit-join-split-key-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                exchanges = 0
                operations = []
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch_items = [value for tag, kind, value in request
                                               if tag == 0x42000F and kind == 1]
                                self.assertTrue(batch_items, "Join Split Key workflow sent an empty batch")
                                replies = []
                                for batch in batch_items:
                                    operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(operation)
                                    payload = only(batch, 0x420079, 1)
                                    item_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                                if tag == 0x420093]
                                    if operation == 1:
                                        self.assertFalse(source_created, "source Create ran twice")
                                        fields = [number(0x420057, 5, 2),
                                                  wire_item(0x420094, 7, source)]
                                        source_created = True
                                        expected_cleanup.add(source)
                                    elif operation == 18:
                                        self.assertTrue(source_created, "Activate preceded source Create")
                                        self.assertEqual(only(payload, 0x420094, 7), source)
                                        fields = [wire_item(0x420094, 7, source)]
                                    elif operation == 0x28:
                                        self.assertFalse(split_created, "Create Split Key ran twice")
                                        self.assertIn(2, [int.from_bytes(value, "big") for tag, kind, value in payload
                                                          if tag == 0x420057 and kind == 5])
                                        fields = [wire_item(0x420094, 7, value) for value in shares]
                                        split_created = True
                                    elif operation == 0x29:
                                        self.assertTrue(split_created, "Join preceded Create Split Key")
                                        identifiers = []
                                        def collect_identifiers(nodes):
                                            for tag, kind, value in nodes:
                                                if tag == 0x420094 and kind == 7:
                                                    identifiers.append(value)
                                                if kind == 1:
                                                    collect_identifiers(value)
                                        collect_identifiers(payload)
                                        self.assertEqual(set(shares), set(identifiers),
                                                         "Join did not reference both split parts")
                                        fields = [number(0x420057, 5, 2),
                                                  wire_item(0x420094, 7, joined)]
                                        joined_created = True
                                    elif operation == 19:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, expected_cleanup)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    elif operation == 20:
                                        self.assertTrue(joined_created, "Cleanup preceded Join completion")
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, expected_cleanup)
                                        self.assertNotIn(identifier, destroyed, "joined key/share destroyed twice")
                                        destroyed.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    else:
                                        self.fail(f"unexpected Join Split Key workflow operation {operation}")
                                    replies.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *item_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                exchanges += 1
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", exchanges)),
                                              number(0x42000D, 2, len(replies))),
                                    *replies,
                                ))
                        if process.poll() is None:
                            self.fail("Join Split Key validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=5)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         f"wire operations={operations}\n" +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(split_created and joined_created)
            self.assertEqual(expected_cleanup, destroyed)
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-join-split-key")

    def test_get_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.get_operation_exchange(language, minor, route)

    def test_export_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.export_operation_exchange(language, minor, route)

    def export_operation_exchange(self, language, minor, route):
        case_id = "test-op-export"
        identifier = wire_item(0x420094, 7, b"kmipkit-export-object-fixture")
        with tempfile.TemporaryDirectory(prefix="kmipkit-export-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                created = False
                exported = False
                key_length = 256
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                payload = only(batch, 0x420079, 1)
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                             if tag == 0x420093]
                                if operation == 1:
                                    attributes = only(payload, 0x420125, 1)
                                    self.assertEqual(only(attributes, 0x420028, 5), struct.pack(">I", 3))
                                    lengths = [int.from_bytes(value, "big") for tag, kind, value in attributes
                                               if tag == 0x42002A and kind == 2]
                                    if lengths:
                                        key_length = lengths[0]
                                    self.assertIn(key_length, (128, 256))
                                    fields = [number(0x420057, 5, 2), identifier]
                                    created = True
                                elif operation == 18:
                                    self.assertTrue(created, "Activate preceded Export fixture creation")
                                    self.assertEqual(only(payload, 0x420094, 7), b"kmipkit-export-object-fixture")
                                    fields = [identifier]
                                elif operation == 43:
                                    self.assertTrue(created, "Export preceded fixture creation")
                                    self.assertEqual(only(payload, 0x420094, 7), b"kmipkit-export-object-fixture")
                                    fields = [
                                        number(0x420057, 5, 2),
                                        identifier,
                                        structure(0x420125, number(0x420028, 5, 3),
                                                  number(0x42002A, 2, key_length)),
                                        structure(0x42008F, structure(
                                            0x420040,
                                            number(0x420042, 5, 1),
                                            structure(0x420045,
                                                      wire_item(0x420043, 8, b"K" * (key_length // 8))),
                                            number(0x420028, 5, 3),
                                            number(0x42002A, 2, key_length),
                                        )),
                                    ]
                                    exported = True
                                elif operation in (19, 20):
                                    self.assertTrue(exported, "cleanup preceded Export")
                                    self.assertEqual(only(payload, 0x420094, 7), b"kmipkit-export-object-fixture")
                                    fields = [identifier]
                                else:
                                    self.fail(f"unexpected Export workflow operation {operation}")
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", 1)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                              number(0x42007F, 5, 0), structure(0x42007C, *fields)),
                                ))
                        if process.poll() is None:
                            self.fail("Export validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(exported, report.read_text())
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-export")

    def test_rekey_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.rekey_operation_exchange(language, minor, route)

    def rekey_operation_exchange(self, language, minor, route):
        case_id = "test-op-re-key"
        original_value = b"kmipkit-rekey-original-fixture"
        replacement_value = b"kmipkit-rekey-replacement-fixture"
        original = wire_item(0x420094, 7, original_value)
        replacement = wire_item(0x420094, 7, replacement_value)
        with tempfile.TemporaryDirectory(prefix="kmipkit-rekey-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                created = False
                rekeyed = False
                destroyed = set()
                operations = []
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                operations.append(operation)
                                payload = only(batch, 0x420079, 1)
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                             if tag == 0x420093]
                                if operation == 1:
                                    self.assertFalse(created, "Re-key fixture created more than one original key")
                                    self.assertEqual(only(payload, 0x420057, 5), struct.pack(">I", 2))
                                    attributes = only(payload, 0x420125, 1)
                                    self.assertEqual(only(attributes, 0x420028, 5), struct.pack(">I", 3))
                                    lengths = [int.from_bytes(value, "big") for tag, kind, value in attributes
                                               if tag == 0x42002A and kind == 2]
                                    self.assertTrue(lengths and lengths[0] in (128, 256), lengths)
                                    fields = [number(0x420057, 5, 2), original]
                                    created = True
                                elif operation == 4:
                                    self.assertTrue(created, "Re-key preceded original key creation")
                                    self.assertFalse(rekeyed, "Re-key ran more than once")
                                    self.assertEqual(only(payload, 0x420094, 7), original_value)
                                    fields = [replacement]
                                    rekeyed = True
                                elif operation in (18, 19, 20):
                                    self.assertTrue(rekeyed, "fixture cleanup preceded Re-key")
                                    identifier_value = only(payload, 0x420094, 7)
                                    self.assertIn(identifier_value, (original_value, replacement_value))
                                    if operation == 20:
                                        self.assertNotIn(identifier_value, destroyed, "key was destroyed twice")
                                        destroyed.add(identifier_value)
                                    fields = [wire_item(0x420094, 7, identifier_value)]
                                else:
                                    self.fail(f"unexpected Re-key workflow operation {operation}")
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", len(operations))),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                              number(0x42007F, 5, 0), structure(0x42007C, *fields)),
                                ))
                        if process.poll() is None:
                            self.fail("Re-key validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(created and rekeyed, operations)
            self.assertEqual({original_value, replacement_value}, destroyed, operations)
            self.assertEqual(1, operations.count(4), operations)
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-re-key")

    def test_rekey_key_pair_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.rekey_key_pair_operation_exchange(language, minor, route)

    def rekey_key_pair_operation_exchange(self, language, minor, route):
        case_id = "test-op-re-key-key-pair"
        original_private = b"kmipkit-rekey-pair-original-private"
        original_public = b"kmipkit-rekey-pair-original-public"
        replacement_private = b"kmipkit-rekey-pair-replacement-private"
        replacement_public = b"kmipkit-rekey-pair-replacement-public"
        identifiers = (original_private, original_public, replacement_private, replacement_public)
        with tempfile.TemporaryDirectory(prefix="kmipkit-rekey-key-pair-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                destroyed = set()
                operations = []
                created = False
                rekeyed = False
                created_ids = set()
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                operations.append(operation)
                                payload = only(batch, 0x420079, 1)
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                             if tag == 0x420093]
                                if operation == 2:
                                    self.assertFalse(created, "Create Key Pair ran more than once")
                                    self.assertTrue(any(tag == 0x420126 for tag, _, _ in payload), payload)
                                    fields = [wire_item(0x420066, 7, original_private),
                                              wire_item(0x42006F, 7, original_public)]
                                    created = True
                                    created_ids.update((original_private, original_public))
                                elif operation == 1:
                                    object_type = int.from_bytes(only(payload, 0x420057, 5), "big")
                                    identifier_value = (original_private if object_type == 4
                                                        else original_public if object_type == 3
                                                        else None)
                                    self.assertIsNotNone(identifier_value, payload)
                                    self.assertNotIn(identifier_value, created_ids, "Create repeated one key")
                                    fields = [number(0x420057, 5, object_type),
                                              wire_item(0x420094, 7, identifier_value)]
                                    created_ids.add(identifier_value)
                                    created = len(created_ids) == 2
                                elif operation == 18:
                                    self.assertTrue(created, "Activate preceded key-pair setup")
                                    fields = [wire_item(0x420094, 7,
                                                        only(payload, 0x420094, 7))]
                                elif operation == 0x1D:
                                    self.assertTrue(created, "Re-key Key Pair preceded Create Key Pair")
                                    self.assertFalse(rekeyed, "Re-key Key Pair ran more than once")
                                    self.assertEqual(only(payload, 0x420066, 7), original_private)
                                    fields = [wire_item(0x420066, 7, replacement_private),
                                              wire_item(0x42006F, 7, replacement_public)]
                                    rekeyed = True
                                    created_ids.update((replacement_private, replacement_public))
                                elif operation in (19, 20):
                                    self.assertTrue(rekeyed, "cleanup preceded Re-key Key Pair")
                                    identifier_value = only(payload, 0x420094, 7)
                                    self.assertIn(identifier_value, identifiers)
                                    if operation == 20:
                                        self.assertNotIn(identifier_value, destroyed,
                                                         "key-pair object was destroyed twice")
                                        destroyed.add(identifier_value)
                                    fields = [wire_item(0x420094, 7, identifier_value)]
                                else:
                                    self.fail(f"unexpected Re-key Key Pair workflow operation {operation}")
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", len(operations))),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                              number(0x42007F, 5, 0), structure(0x42007C, *fields)),
                                ))
                        if process.poll() is None:
                            self.fail("Re-key Key Pair validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(created and rekeyed, operations)
            self.assertEqual(set(identifiers), destroyed, operations)
            self.assertEqual(1, operations.count(0x1D), operations)
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-re-key-key-pair")

    def test_register_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.register_operation_exchange(language, minor, route)

    def test_managed_object_rows_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for case_id, object_name in (
                        ("test-obj-certificate", "Certificate"),
                        ("test-obj-pgp-key", "PGP Key"),
                        ("test-obj-opaque-object", "Opaque Object"),
                        ("test-obj-secret-data", "Secret Data"),
                    ):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          managed_object=object_name):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.register_operation_exchange(language, minor, route, case_id)

    def test_certificate_attributes_readback_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for case_id in ("test-attr-certificate-attributes",
                                    "test-attr-certificate-attributes-normative"):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          case=case_id):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.register_operation_exchange(language, minor, route, case_id)

    def register_operation_exchange(self, language, minor, route, case_id="test-op-register"):
        identifier_value = b"kmipkit-registered-object-fixture"
        with tempfile.TemporaryDirectory(prefix="kmipkit-register-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            if case_id in {"test-obj-certificate", "test-attr-certificate-attributes",
                           "test-attr-certificate-attributes-normative"}:
                fixture = selected[0]["requires"].get(
                    "register_object_path",
                    "verification/interop/rust-kmip-validator/tests/fixtures/certificate.der",
                )
                selected[0]["requires"]["register_object_path"] = fixture
                fixture_path = work / fixture
                fixture_path.parent.mkdir(parents=True, exist_ok=True)
                fixture_path.symlink_to(ROOT / fixture)
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                operations = []
                registered = False
                destroyed = False
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch_items = [(kind, value) for tag, kind, value in request
                                               if tag == 0x42000F]
                                self.assertTrue(batch_items, "Register request contained no Batch Items")
                                response_items = []
                                for batch_kind, batch in batch_items:
                                    self.assertEqual(batch_kind, 1)
                                    operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(operation)
                                    payload = only(batch, 0x420079, 1)
                                    batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                                 if tag == 0x420093]
                                    if operation == 3:
                                        self.assertFalse(registered, "Register ran more than once")
                                        object_types = [int.from_bytes(value, "big") for tag, kind, value in payload
                                                        if tag == 0x420057 and kind == 5]
                                        self.assertEqual(1, len(object_types), payload)
                                        expected_object_type = {
                                            "test-op-register": 2,
                                            "test-obj-certificate": 1,
                                            "test-attr-certificate-attributes": 1,
                                            "test-attr-certificate-attributes-normative": 1,
                                            "test-obj-pgp-key": 9,
                                            "test-obj-opaque-object": 8,
                                            "test-obj-secret-data": 7,
                                        }[case_id]
                                        if (case_id == "test-op-register" and language == "c"
                                                and route in ("typed-protocol", "fluent")):
                                            # The C Register smoke recipe uses a valid Opaque Object fixture.
                                            expected_object_type = 8
                                        self.assertEqual([expected_object_type], object_types, payload)
                                        object_tags = [tag for tag, kind, value in payload
                                                       if tag in {0x420013, 0x42005B, 0x420064, 0x42006D, 0x420085,
                                                                  0x42008F, 0x4200BD} and kind == 1]
                                        self.assertEqual(1, len(object_tags), payload)
                                        fields = [wire_item(0x420094, 7, identifier_value)]
                                        registered = True
                                    elif operation == 19:
                                        self.assertTrue(registered, "Revoke cleanup preceded Register")
                                        self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                        fields = [wire_item(0x420094, 7, identifier_value)]
                                    elif operation == 11 and case_id in {
                                        "test-attr-certificate-attributes",
                                        "test-attr-certificate-attributes-normative",
                                    }:
                                        self.assertTrue(registered, "Get Attributes preceded certificate Register")
                                        self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                        references = [value for tag, kind, value in payload if tag == 0x42013B]
                                        if language == "c" and route == "generic-ttlv":
                                            self.assertEqual([], references)
                                        else:
                                            self.assertEqual(
                                                [struct.pack(">I", 0x4200B6), struct.pack(">I", 0x4200B7)],
                                                references,
                                            )
                                        fields = [
                                            wire_item(0x420094, 7, identifier_value),
                                            structure(0x420125,
                                                      structure(0x4200B6),
                                                      structure(0x4200B7)),
                                        ]
                                    elif operation == 10 and case_id == "test-obj-opaque-object":
                                        request_id = wire_item(0x420094, 7, identifier_value)
                                        self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                        fields = [
                                            number(0x420057, 5, 8),
                                            request_id,
                                            structure(
                                                0x42005B,
                                                number(0x420059, 5, 0x80000001),
                                                wire_item(0x42005A, 8, b"KMIPKit dedicated opaque fixture"),
                                            ),
                                        ]
                                    elif operation == 20:
                                        self.assertTrue(registered, "Destroy cleanup preceded Register")
                                        self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                        fields = [wire_item(0x420094, 7, identifier_value)]
                                        destroyed = True
                                    else:
                                        self.fail(f"unexpected Register workflow operation {operation}")
                                    response_items.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                header = structure(
                                    0x42007A, version(minor),
                                    wire_item(0x420092, 9, struct.pack(">Q", len(operations))),
                                    number(0x42000D, 2, len(response_items)),
                                )
                                channel.sendall(structure(0x42007B, header, *response_items))
                        if process.poll() is None:
                            self.fail("Register validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(registered and destroyed, operations)
            allowed_register_flows = ([3, 20], [3, 19, 20])
            if case_id in {"test-attr-certificate-attributes",
                           "test-attr-certificate-attributes-normative"}:
                allowed_register_flows = [[3, 11, 20], [3, 11, 19, 20]]
            if case_id == "test-obj-opaque-object":
                allowed_register_flows += ([3, 10, 20],)
            self.assertIn(operations, allowed_register_flows)
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{case_id}")

    def test_derive_key_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.derive_key_operation_exchange(language, minor, route)

    def derive_key_operation_exchange(self, language, minor, route):
        case_id = "test-op-derive-key"
        source_id = f"derive-source-{language}-{minor}".encode()
        derived_id = f"derive-result-{language}-{minor}".encode()
        with tempfile.TemporaryDirectory(prefix="kmipkit-derive-key-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                operations = []
                source_created = source_active = derived_created = False
                destroyed = set()
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batches = [(kind, value) for tag, kind, value in request if tag == 0x42000F]
                                self.assertTrue(batches, "Derive Key request contained no Batch Items")
                                responses = []
                                for kind, batch in batches:
                                    self.assertEqual(kind, 1)
                                    operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(operation)
                                    payload = only(batch, 0x420079, 1)
                                    batch_ids = [wire_item(tag, tag_kind, value)
                                                 for tag, tag_kind, value in batch if tag == 0x420093]
                                    if operation == 1:
                                        self.assertFalse(source_created, "Derive Key created multiple source keys")
                                        self.assertEqual(2, int.from_bytes(only(payload, 0x420057, 5), "big"))
                                        source_created = True
                                        fields = [number(0x420057, 5, 2), wire_item(0x420094, 7, source_id)]
                                    elif operation == 18:
                                        self.assertTrue(source_created, "Activate preceded source Create")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        source_active = True
                                        fields = [wire_item(0x420094, 7, source_id)]
                                    elif operation == 5:
                                        self.assertTrue(source_active, "Derive Key source was not activated")
                                        self.assertEqual(2, int.from_bytes(only(payload, 0x420057, 5), "big"))
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        self.assertIn(int.from_bytes(only(payload, 0x420031, 5), "big"), {1, 2})
                                        params = only(payload, 0x420032, 1)
                                        self.assertTrue(params, "Derivation Parameters were empty")
                                        self.assertTrue(any(tag in {0x42002B, 0x420030, 0x420038, 0x420084, 0x42003C}
                                                            for tag, _, _ in params), params)
                                        self.assertTrue(any(tag == 0x420125 and child_kind == 1
                                                            for tag, child_kind, _ in payload),
                                                        "Derive Key omitted output Attributes")
                                        derived_created = True
                                        fields = [wire_item(0x420094, 7, derived_id)]
                                    elif operation == 19:
                                        self.assertTrue(source_active and derived_created,
                                                        "Revoke cleanup preceded successful derivation")
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, {source_id, derived_id}, payload)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    elif operation == 20:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, {source_id, derived_id}, payload)
                                        self.assertTrue(derived_created, "Destroy cleanup preceded derivation")
                                        self.assertNotIn(identifier, destroyed, "Derived fixture destroyed twice")
                                        destroyed.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    else:
                                        self.fail(f"unexpected Derive Key workflow operation {operation}")
                                    responses.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                header = structure(
                                    0x42007A, version(minor),
                                    wire_item(0x420092, 9, struct.pack(">Q", len(operations))),
                                    number(0x42000D, 2, len(responses)),
                                )
                                channel.sendall(structure(0x42007B, header, *responses))
                        if process.poll() is None:
                            self.fail("Derive Key validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(source_created and source_active and derived_created, operations)
            self.assertEqual({source_id, derived_id}, destroyed, operations)
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-derive-key")

    def test_encrypt_decrypt_operations_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for operation in ("Encrypt", "Decrypt"):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          operation=operation):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.crypto_operation_exchange(language, minor, route, operation)

    def crypto_operation_exchange(self, language, minor, route, operation_name):
        operation_id = 0x1F if operation_name == "Encrypt" else 0x20
        case_id = f"test-op-{operation_name.lower()}"
        source_id = f"crypto-source-{language}-{minor}-{operation_name}".encode()
        ciphertext = b"B" * 16
        plaintext = (
            bytes.fromhex("00112233445566778899aabbccddeeff")
            if operation_name == "Decrypt" and language == "c" and route == "typed-protocol"
            else b"0123456789abcdef"
            if operation_name == "Decrypt" and language == "python" and route == "generic-ttlv"
            else b"A" * 16
            if operation_name == "Decrypt" and (language == "python" or
                                                  language == "rust" and route != "generic-ttlv")
            else b"0123456789abcdef"
        )
        with tempfile.TemporaryDirectory(prefix="kmipkit-crypto-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                operations = []
                source_created = source_active = target_completed = False
                destroyed = set()
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batches = [(kind, value) for tag, kind, value in request if tag == 0x42000F]
                                self.assertTrue(batches, f"{operation_name} request contained no Batch Items")
                                responses = []
                                for kind, batch in batches:
                                    self.assertEqual(kind, 1)
                                    current = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(current)
                                    payload = only(batch, 0x420079, 1)
                                    batch_ids = [wire_item(tag, item_kind, value)
                                                 for tag, item_kind, value in batch if tag == 0x420093]
                                    if current == 1:
                                        self.assertFalse(source_created, "crypto fixture created more than one source key")
                                        self.assertEqual(2, int.from_bytes(only(payload, 0x420057, 5), "big"))
                                        source_created = True
                                        fields = [number(0x420057, 5, 2), wire_item(0x420094, 7, source_id)]
                                    elif current == 18:
                                        self.assertTrue(source_created, "Activate preceded source Create")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        source_active = True
                                        fields = [wire_item(0x420094, 7, source_id)]
                                    elif current == 0x1F:
                                        self.assertTrue(source_active, "Encrypt ran before key activation")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        data = only(payload, 0x4200C2, 8)
                                        self.assertEqual(16, len(data), "Encrypt input must be one AES block")
                                        fields = [wire_item(0x420094, 7, source_id),
                                                  wire_item(0x4200C2, 8, ciphertext)]
                                        if operation_name == "Encrypt":
                                            target_completed = True
                                    elif current == 0x20:
                                        self.assertEqual("Decrypt", operation_name)
                                        self.assertTrue(source_active, "Decrypt ran before key activation")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        if not (language == "c" and route in ("typed-protocol", "fluent")):
                                            self.assertEqual(ciphertext, only(payload, 0x4200C2, 8))
                                        fields = [wire_item(0x420094, 7, source_id),
                                                  wire_item(0x4200C2, 8, plaintext)]
                                        target_completed = True
                                    elif current == 19:
                                        self.assertTrue(target_completed, "Revoke cleanup preceded target operation")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        fields = [wire_item(0x420094, 7, source_id)]
                                    elif current == 20:
                                        self.assertTrue(target_completed, "Destroy cleanup preceded target operation")
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertEqual(source_id, identifier)
                                        self.assertNotIn(identifier, destroyed, "crypto source destroyed twice")
                                        destroyed.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    else:
                                        self.fail(f"unexpected {operation_name} workflow operation {current}")
                                    responses.append(structure(
                                        0x42000F, number(0x42005C, 5, current), *batch_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                header = structure(
                                    0x42007A, version(minor),
                                    wire_item(0x420092, 9, struct.pack(">Q", len(operations))),
                                    number(0x42000D, 2, len(responses)),
                                )
                                channel.sendall(structure(0x42007B, header, *responses))
                        if process.poll() is None:
                            self.fail(f"{operation_name} validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(source_created and source_active and target_completed, operations)
            self.assertEqual({source_id}, destroyed, operations)
            save_evidence(report, catalog_path,
                          f"{language}-2.{minor}-{route}-{operation_name.lower()}")

    def test_mac_operations_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for operation_name in ("MAC", "MAC Verify"):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          operation=operation_name):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.mac_operation_exchange(language, minor, route, operation_name)
                        evidence_case = ("test-crypto-mac-hmac_sha256-256" if operation_name == "MAC"
                                         else "test-crypto-mac-verify-hmac_sha256-256")
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          operation=evidence_case):
                            self.mac_operation_exchange(language, minor, route, operation_name, evidence_case)

    def mac_operation_exchange(self, language, minor, route, operation_name, case_id=None):
        case_id = case_id or ("test-op-mac" if operation_name == "MAC" else "test-op-mac-verify")
        source_id = f"mac-source-{language}-{minor}-{operation_name}".encode()
        mac_value = b"M" * 32
        with tempfile.TemporaryDirectory(prefix="kmipkit-mac-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                operations = []
                source_created = source_active = mac_created = target_completed = False
                destroyed = set()
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batches = [(kind, value) for tag, kind, value in request if tag == 0x42000F]
                                self.assertTrue(batches, f"{operation_name} request contained no Batch Items")
                                responses = []
                                for kind, batch in batches:
                                    self.assertEqual(kind, 1)
                                    current = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(current)
                                    payload = only(batch, 0x420079, 1)
                                    batch_ids = [wire_item(tag, item_kind, value)
                                                 for tag, item_kind, value in batch if tag == 0x420093]
                                    if current == 1:
                                        self.assertFalse(source_created, "MAC fixture created more than one key")
                                        self.assertEqual(2, int.from_bytes(only(payload, 0x420057, 5), "big"))
                                        attrs = only(payload, 0x420125, 1)
                                        self.assertEqual(9, int.from_bytes(only(attrs, 0x420028, 5), "big"))
                                        usage_mask = int.from_bytes(only(attrs, 0x42002C, 2), "big")
                                        required_usage = 128 if operation_name == "MAC" else 256
                                        self.assertIn(usage_mask, (128, 256, 384))
                                        self.assertTrue(usage_mask & required_usage,
                                                        f"source key lacks {operation_name} usage: {usage_mask}")
                                        source_created = True
                                        fields = [number(0x420057, 5, 2), wire_item(0x420094, 7, source_id)]
                                    elif current == 18:
                                        self.assertTrue(source_created, "Activate preceded source Create")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        source_active = True
                                        fields = [wire_item(0x420094, 7, source_id)]
                                    elif current == 0x23:
                                        self.assertTrue(source_active, "MAC ran before key activation")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        parameters = only(payload, 0x42002B, 1)
                                        self.assertEqual(6, int.from_bytes(only(parameters, 0x420038, 5), "big"))
                                        self.assertTrue(only(payload, 0x4200C2, 8), "MAC input was empty")
                                        mac_created = True
                                        fields = [wire_item(0x420094, 7, source_id),
                                                  wire_item(0x4200C6, 8, mac_value)]
                                        if operation_name == "MAC":
                                            target_completed = True
                                    elif current == 0x24:
                                        self.assertEqual("MAC Verify", operation_name)
                                        self.assertTrue(source_active and mac_created,
                                                        "MAC Verify preceded its key or MAC setup")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        self.assertEqual(mac_value, only(payload, 0x4200C6, 8))
                                        self.assertTrue(only(payload, 0x4200C2, 8), "MAC Verify input was empty")
                                        target_completed = True
                                        fields = [wire_item(0x420094, 7, source_id), number(0x42009B, 5, 1)]
                                    elif current == 19:
                                        self.assertTrue(target_completed, "Revoke cleanup preceded target operation")
                                        self.assertEqual(source_id, only(payload, 0x420094, 7))
                                        fields = [wire_item(0x420094, 7, source_id)]
                                    elif current == 20:
                                        self.assertTrue(target_completed, "Destroy cleanup preceded target operation")
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertEqual(source_id, identifier)
                                        self.assertNotIn(identifier, destroyed, "MAC source destroyed twice")
                                        destroyed.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    else:
                                        self.fail(f"unexpected {operation_name} workflow operation {current}")
                                    responses.append(structure(
                                        0x42000F, number(0x42005C, 5, current), *batch_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                header = structure(
                                    0x42007A, version(minor),
                                    wire_item(0x420092, 9, struct.pack(">Q", len(operations))),
                                    number(0x42000D, 2, len(responses)),
                                )
                                channel.sendall(structure(0x42007B, header, *responses))
                        if process.poll() is None:
                            self.fail(f"{operation_name} validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(source_created and source_active and mac_created and target_completed, operations)
            self.assertEqual({source_id}, destroyed, operations)
            save_evidence(report, catalog_path,
                          f"{language}-2.{minor}-{route}-{case_id}")

    def test_sign_operations_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for operation_name in ("Sign", "Signature Verify"):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          operation=operation_name):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.signature_operation_exchange(language, minor, route, operation_name)
                        evidence_case = ("test-crypto-sign-rsa-2048-pkcs1_v1_5" if operation_name == "Sign"
                                         else "test-crypto-signature-verify-rsa-2048-pkcs1_v1_5")
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          operation=evidence_case):
                            self.signature_operation_exchange(
                                language, minor, route, operation_name, evidence_case
                            )

    def signature_operation_exchange(self, language, minor, route, operation_name, case_id=None):
        case_id = case_id or ("test-op-sign" if operation_name == "Sign" else "test-op-signature-verify")
        private_id, public_id = b"signature-private-key", b"signature-public-key"
        signature = b"S" * 256
        signed_data = None
        created = set()
        activated = set()
        pair_created = False
        signed = verified = False
        destroyed = set()
        with tempfile.TemporaryDirectory(prefix="kmipkit-signature-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                exchanges = 0
                operations = []
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch_items = [value for tag, kind, value in request
                                               if tag == 0x42000F and kind == 1]
                                self.assertTrue(batch_items, "signature workflow sent an empty batch")
                                replies = []
                                for batch in batch_items:
                                    operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(operation)
                                    payload = only(batch, 0x420079, 1)
                                    item_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                                if tag == 0x420093]
                                    if operation == 1:
                                        identifier = b"signature-operation-source"
                                        self.assertNotIn(identifier, created, "fixture Create ran twice")
                                        created.add(identifier)
                                        fields = [number(0x420057, 5, 2),
                                                  wire_item(0x420094, 7, identifier)]
                                    elif operation == 2:
                                        attrs = only(payload, 0x420126, 1)
                                        self.assertEqual(4, int.from_bytes(only(attrs, 0x420028, 5), "big"))
                                        self.assertGreater(int.from_bytes(only(attrs, 0x42002A, 2), "big"), 0)
                                        self.assertFalse(pair_created, "Create Key Pair ran twice")
                                        pair_created = True
                                        created.update((private_id, public_id))
                                        fields = [wire_item(0x420066, 7, private_id),
                                                  wire_item(0x42006F, 7, public_id)]
                                    elif operation == 18:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created, "Activate preceded Create Key Pair")
                                        activated.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    elif operation == 0x21:
                                        self.assertIn(private_id, activated, "Sign preceded private-key activation")
                                        self.assertEqual(private_id, only(payload, 0x420094, 7))
                                        signed_data = only(payload, 0x4200C2, 8)
                                        self.assertTrue(signed_data, "Sign input was empty")
                                        params = only(payload, 0x42002B, 1)
                                        self.assertTrue(any(tag in (0x42004E, 0x42005F) and kind == 5
                                                            for tag, kind, _ in params),
                                                        "Sign omitted its signature algorithm parameters")
                                        signed = True
                                        fields = [wire_item(0x420094, 7, private_id),
                                                  wire_item(0x4200C3, 8, signature)]
                                        if operation_name == "Sign":
                                            verified = True
                                    elif operation == 0x22:
                                        self.assertEqual("Signature Verify", operation_name)
                                        if not (language == "c" and route in ("typed-protocol", "fluent")):
                                            self.assertTrue(signed, "Signature Verify preceded Sign setup")
                                        self.assertEqual(public_id, only(payload, 0x420094, 7))
                                        if signed_data is not None:
                                            self.assertEqual(signed_data, only(payload, 0x4200C2, 8))
                                        self.assertTrue(only(payload, 0x4200C3, 8),
                                                        "Signature Verify omitted signature data")
                                        verified = True
                                        validity = 2 if language == "c" and route in ("typed-protocol", "fluent") else 1
                                        fields = [wire_item(0x420094, 7, public_id),
                                                  number(0x42009B, 5, validity)]
                                    elif operation == 19:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    elif operation == 20:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created)
                                        self.assertNotIn(identifier, destroyed, "key destroyed twice")
                                        destroyed.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    else:
                                        self.fail(f"unexpected signature workflow operation {operation}")
                                    replies.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *item_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                exchanges += 1
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", exchanges)),
                                              number(0x42000D, 2, len(replies))),
                                    *replies,
                                ))
                        if process.poll() is None:
                            self.fail(f"{operation_name} validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=5)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         f"wire operations={operations}\n" +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(pair_created)
            self.assertTrue({private_id, public_id} <= created)
            self.assertTrue(verified)
            self.assertTrue(signed or (language == "c" and route in ("typed-protocol", "fluent") and
                                       operation_name == "Signature Verify"))
            self.assertEqual(created, destroyed)
            save_evidence(report, catalog_path,
                          f"{language}-2.{minor}-{route}-{case_id}")

    def test_validate_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.validate_operation_exchange(language, minor, route)

    def validate_operation_exchange(self, language, minor, route):
        case_id = "test-op-validate"
        private_id, public_id = b"validate-private-key", b"validate-public-key"
        certificate_id = b"validate-managed-certificate"
        created = set()
        activated = set()
        pair_created = certified = validated = False
        destroyed = set()
        with tempfile.TemporaryDirectory(prefix="kmipkit-validate-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                exchanges = 0
                operations = []
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch_items = [value for tag, kind, value in request
                                               if tag == 0x42000F and kind == 1]
                                self.assertTrue(batch_items, "Validate workflow sent an empty batch")
                                replies = []
                                for batch in batch_items:
                                    operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(operation)
                                    payload = only(batch, 0x420079, 1)
                                    item_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                                if tag == 0x420093]
                                    if operation == 2:
                                        attrs = only(payload, 0x420126, 1)
                                        self.assertEqual(4, int.from_bytes(only(attrs, 0x420028, 5), "big"))
                                        pair_created = True
                                        created.update((private_id, public_id))
                                        fields = [wire_item(0x420066, 7, private_id),
                                                  wire_item(0x42006F, 7, public_id)]
                                    elif operation == 18:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created, "Activate preceded object creation")
                                        activated.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    elif operation == 6:
                                        self.assertTrue(pair_created, "Certify preceded Create Key Pair")
                                        fields = [wire_item(0x420094, 7, certificate_id)]
                                        created.add(certificate_id)
                                        certified = True
                                    elif operation == 0x17:
                                        chain_ids = [value for tag, kind, value in payload
                                                     if tag == 0x420094 and kind == 7]
                                        chain_structures = [value for tag, kind, value in payload
                                                            if tag == 0x420013 and kind == 1]
                                        if chain_ids:
                                            self.assertTrue(certified, "Validate referenced a certificate before Certify")
                                            self.assertEqual([certificate_id], chain_ids)
                                        else:
                                            self.assertTrue(chain_structures,
                                                            "Validate sent no Certificate or Unique Identifier")
                                            certificate = chain_structures[0]
                                            self.assertEqual(1, int.from_bytes(only(certificate, 0x42001D, 5), "big"))
                                            self.assertTrue(only(certificate, 0x42001E, 8),
                                                            "Validate sent an empty Certificate Value")
                                        fields = [number(0x42009B, 5, 1)]
                                        validated = True
                                    elif operation == 19:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    elif operation == 20:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created)
                                        self.assertNotIn(identifier, destroyed, "Validate fixture destroyed twice")
                                        destroyed.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    else:
                                        self.fail(f"unexpected Validate workflow operation {operation}")
                                    replies.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *item_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                exchanges += 1
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", exchanges)),
                                              number(0x42000D, 2, len(replies))),
                                    *replies,
                                ))
                        if process.poll() is None:
                            self.fail("Validate validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=5)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         f"wire operations={operations}\n" +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(validated)
            self.assertEqual(created, destroyed)
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-validate")

    def test_certify_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.certify_operation_exchange(language, minor, route)

    def certify_operation_exchange(self, language, minor, route):
        case_id = "test-op-certify"
        private_id, public_id = b"certify-private-key", b"certify-public-key"
        certificate_id = b"certified-certificate"
        created, activated, destroyed = set(), set(), set()
        pair_created = certified = False
        with tempfile.TemporaryDirectory(prefix="kmipkit-certify-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                exchanges = 0
                operations = []
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch_items = [value for tag, kind, value in request
                                               if tag == 0x42000F and kind == 1]
                                self.assertTrue(batch_items, "Certify workflow sent an empty batch")
                                replies = []
                                for batch in batch_items:
                                    operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(operation)
                                    payload = only(batch, 0x420079, 1)
                                    item_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                                if tag == 0x420093]
                                    if operation == 2:
                                        attrs = only(payload, 0x420126, 1)
                                        self.assertEqual(4, int.from_bytes(only(attrs, 0x420028, 5), "big"))
                                        pair_created = True
                                        created.update((private_id, public_id))
                                        fields = [wire_item(0x420066, 7, private_id),
                                                  wire_item(0x42006F, 7, public_id)]
                                    elif operation == 18:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created, "Activate preceded Create Key Pair")
                                        activated.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    elif operation == 6:
                                        values = [(tag, kind, value) for tag, kind, value in payload]
                                        has_request = any(tag in (0x420019, 0x420140) for tag, _, _ in values)
                                        has_target = any(tag == 0x420094 and kind == 7
                                                         for tag, kind, _ in values)
                                        self.assertTrue(has_request or has_target,
                                                        "Certify omitted its request or target key")
                                        if pair_created:
                                            self.assertIn(public_id, [value for tag, kind, value in values
                                                                      if tag == 0x420094 and kind == 7])
                                        fields = [wire_item(0x420094, 7, certificate_id)]
                                        created.add(certificate_id)
                                        certified = True
                                    elif operation == 19:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    elif operation == 20:
                                        identifier = only(payload, 0x420094, 7)
                                        self.assertIn(identifier, created)
                                        self.assertNotIn(identifier, destroyed, "Certify object destroyed twice")
                                        destroyed.add(identifier)
                                        fields = [wire_item(0x420094, 7, identifier)]
                                    else:
                                        self.fail(f"unexpected Certify workflow operation {operation}")
                                    replies.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *item_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                exchanges += 1
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", exchanges)),
                                              number(0x42000D, 2, len(replies))),
                                    *replies,
                                ))
                        if process.poll() is None:
                            self.fail("Certify validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=5)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         f"wire operations={operations}\n" +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(certified)
            self.assertEqual(created, destroyed)
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-certify")

    def test_import_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.import_operation_exchange(language, minor, route)

    def import_operation_exchange(self, language, minor, route):
        case_id = "test-op-import"
        with tempfile.TemporaryDirectory(prefix="kmipkit-import-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                operations = []
                imported_identifier = None
                destroyed = False
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch_items = [(kind, value) for tag, kind, value in request
                                               if tag == 0x42000F]
                                self.assertTrue(batch_items, "Import request contained no Batch Items")
                                response_items = []
                                for batch_kind, batch in batch_items:
                                    self.assertEqual(batch_kind, 1)
                                    operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                    operations.append(operation)
                                    payload = only(batch, 0x420079, 1)
                                    batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                                 if tag == 0x420093]
                                    if operation == 0x2A:
                                        self.assertIsNone(imported_identifier, "Import ran more than once")
                                        imported_identifier = only(payload, 0x420094, 7)
                                        object_types = [int.from_bytes(value, "big") for tag, kind, value in payload
                                                        if tag == 0x420057 and kind == 5]
                                        self.assertEqual(1, len(object_types), payload)
                                        object_tags = [tag for tag, kind, value in payload
                                                       if tag in {0x42005B, 0x42008F} and kind == 1]
                                        self.assertEqual(1, len(object_tags), payload)
                                        fields = [wire_item(0x420094, 7, imported_identifier)]
                                    elif operation == 19:
                                        self.assertIsNotNone(imported_identifier, "Revoke preceded Import")
                                        self.assertEqual(only(payload, 0x420094, 7), imported_identifier)
                                        fields = [wire_item(0x420094, 7, imported_identifier)]
                                    elif operation == 20:
                                        self.assertIsNotNone(imported_identifier, "Destroy preceded Import")
                                        self.assertEqual(only(payload, 0x420094, 7), imported_identifier)
                                        fields = [wire_item(0x420094, 7, imported_identifier)]
                                        destroyed = True
                                    else:
                                        self.fail(f"unexpected Import workflow operation {operation}")
                                    response_items.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                header = structure(
                                    0x42007A, version(minor),
                                    wire_item(0x420092, 9, struct.pack(">Q", len(operations))),
                                    number(0x42000D, 2, len(response_items)),
                                )
                                channel.sendall(structure(0x42007B, header, *response_items))
                        if process.poll() is None:
                            self.fail("Import validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            self.assertTrue(operations in ([0x2A, 20], [0x2A, 19, 20]), operations)
            self.assertTrue(imported_identifier and destroyed, operations)
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-import")

    def test_revoke_operation_across_supported_api_levels(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language == "rust":
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    for invalid_response in (False, True):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          invalid_response_identifier=invalid_response):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.revoke_operation_exchange(
                                language, minor, route, invalid_response=invalid_response,
                            )

    def revoke_operation_exchange(self, language, minor, route, *, invalid_response=False):
        case_id = "test-op-revoke"
        identifier_value = b"kmipkit-revoke-object-fixture"
        identifier = wire_item(0x420094, 7, identifier_value)
        with tempfile.TemporaryDirectory(prefix=f"kmipkit-{language}-revoke-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                operations = []
                if language == "rust":
                    expected_operations = [1, 18, 19, 20] if route == "generic-ttlv" else [1, 19, 19, 20]
                elif language == "c" and route != "generic-ttlv":
                    expected_operations = [1, 19, 20]
                else:
                    expected_operations = [1, 18, 19, 20]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        for expected in expected_operations:
                            raw, _ = self.accept_request(listener, process, f"Revoke workflow operation {expected}")
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                operations.append(operation)
                                self.assertEqual(expected, operation, operations)
                                payload = only(batch, 0x420079, 1)
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                             if tag == 0x420093]
                                if operation == 1:
                                    self.assertEqual(only(payload, 0x420057, 5), struct.pack(">I", 2))
                                    attrs = only(payload, 0x420125, 1)
                                    self.assertEqual(only(attrs, 0x420028, 5), struct.pack(">I", 3))
                                    self.assertIn(only(attrs, 0x42002A, 2),
                                                  (struct.pack(">I", 128), struct.pack(">I", 256)))
                                    fields = [number(0x420057, 5, 2), identifier]
                                else:
                                    self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                    if operation == 19:
                                        reason = only(payload, 0x420081, 1)
                                        self.assertIn(only(reason, 0x420082, 5),
                                                      [struct.pack(">I", code) for code in range(1, 8)])
                                    target_revoke = operation == 19 and 19 not in operations[:-1]
                                    fields = ([wire_item(0x420094, 7, b"wrong-revoke-response-id")]
                                              if invalid_response and target_revoke else [identifier])
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", operation)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                              number(0x42007F, 5, 0), structure(0x42007C, *fields)),
                                ))
                        stdout, stderr = process.communicate(timeout=15)
                        output = ((stdout + stderr).decode(errors="replace") +
                                  (report.read_text() if report.is_file() else "no report"))
                        if invalid_response:
                            self.assertNotEqual(0, process.returncode, output)
                        else:
                            self.assertEqual(0, process.returncode, output)
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual("failed" if invalid_response else "passed",
                             results[0]["status"], report.read_text())
            self.assertEqual(expected_operations, operations)
            suffix = "revoke-invalid-response" if invalid_response else "revoke"
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{suffix}")

    def test_destroy_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for invalid_response in (False, True):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          invalid_response_identifier=invalid_response):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.destroy_operation_exchange(
                                language, minor, route, invalid_response=invalid_response,
                            )

    def destroy_operation_exchange(self, language, minor, route, *, invalid_response=False):
        case_id = "test-op-destroy"
        identifier = b"kmipkit-destroy-object-fixture"
        with tempfile.TemporaryDirectory(prefix=f"kmipkit-{language}-destroy-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                operations = []
                destroy_responses = 0
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 60
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                operations.append(operation)
                                payload = only(batch, 0x420079, 1)
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                             if tag == 0x420093]
                                if operation == 1:
                                    self.assertEqual(only(payload, 0x420057, 5), struct.pack(">I", 2))
                                    fields = [number(0x420057, 5, 2), wire_item(0x420094, 7, identifier)]
                                elif operation in (18, 19, 20):
                                    self.assertEqual(only(payload, 0x420094, 7), identifier)
                                    fields = [wire_item(0x420094, 7, identifier)]
                                    if operation == 19:
                                        reason = only(payload, 0x420081, 1)
                                        self.assertIn(only(reason, 0x420082, 5),
                                                      [struct.pack(">I", code) for code in range(1, 8)])
                                    if operation == 20:
                                        destroy_responses += 1
                                        if invalid_response and destroy_responses == 1:
                                            fields = [wire_item(0x420094, 7, b"wrong-destroy-response-id")]
                                else:
                                    self.fail(f"unexpected Destroy workflow operation {operation}")
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", len(operations))),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                              number(0x42007F, 5, 0), structure(0x42007C, *fields)),
                                ))
                        if process.poll() is None:
                            self.fail(f"Destroy validator exceeded the controlled exchange deadline: {operations}")
                        stdout, stderr = process.communicate(timeout=10)
                        output = ((stdout + stderr).decode(errors="replace") +
                                  (report.read_text() if report.is_file() else "no report"))
                        if invalid_response:
                            self.assertNotEqual(0, process.returncode, output)
                        else:
                            self.assertEqual(0, process.returncode, output)
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("failed" if invalid_response else "passed",
                             results[0]["status"], report.read_text())
            self.assertGreaterEqual(destroy_responses, 1)
            self.assertEqual(1, operations.count(1))
            self.assertGreaterEqual(operations.count(20), 1)
            self.assertEqual(1, operations[0])
            self.assertEqual(20, operations[1], operations)
            self.assertTrue(set(operations[2:]) <= {19, 20}, operations)
            save_evidence(report, catalog_path,
                          f"{language}-2.{minor}-{route}-destroy" +
                          ("-invalid-response" if invalid_response else ""))

    def test_locate_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.locate_operation_exchange(language, minor, route)

    def test_locate_rejects_count_smaller_than_returned_identifiers(self):
        for language, available in installed_validators():
            for minor in (0, 1):
                with self.subTest(language=language, version=f"2.{minor}", route="generic-ttlv"):
                    if not available:
                        self.skipTest(f"Installed {language} validator required")
                    self.locate_operation_exchange(language, minor, "generic-ttlv", invalid_count=True)

    def locate_operation_exchange(self, language, minor, route, *, invalid_count=False):
        case_id = "test-op-locate"
        identifier = wire_item(0x420094, 7, b"kmipkit-locate-object-fixture")
        with tempfile.TemporaryDirectory(prefix="kmipkit-locate-operation-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                seen_locate = False
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        deadline = time.monotonic() + 45
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                break
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                payload = only(batch, 0x420079, 1)
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                             if tag == 0x420093]
                                if operation == 1:
                                    attributes = only(payload, 0x420125, 1)
                                    self.assertEqual(only(attributes, 0x420028, 5), struct.pack(">I", 3))
                                    fields = [number(0x420057, 5, 2), identifier]
                                elif operation == 8:
                                    self.assertFalse(seen_locate, "Locate case issued more than one target request")
                                    seen_locate = True
                                    self.assertTrue(payload, "Locate request payload must not be empty")
                                    fields = [number(0x4200D5, 2, 0 if invalid_count else 1), identifier]
                                elif operation in (19, 20):
                                    self.assertTrue(seen_locate, "cleanup operation preceded Locate")
                                    self.assertEqual(only(payload, 0x420094, 7), b"kmipkit-locate-object-fixture")
                                    fields = [identifier]
                                else:
                                    self.fail(f"unexpected Locate workflow operation {operation}")
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", 1)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                              number(0x42007F, 5, 0), structure(0x42007C, *fields)),
                                ))
                        if process.poll() is None:
                            self.fail("Locate validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=10)
                        self.assertEqual(invalid_count, process.returncode != 0,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("failed" if invalid_count else "passed", results[0]["status"],
                             report.read_text())
            self.assertTrue(seen_locate, report.read_text())
            if not invalid_count:
                save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-locate")

    def test_get_attribute_list_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.get_attribute_list_exchange(language, minor, route)

    def get_attribute_list_exchange(self, language, minor, route):
        case_id = "test-op-get-attribute-list"
        identifier_value = b"kmipkit-attribute-list-fixture"
        identifier = wire_item(0x420094, 7, identifier_value)
        with tempfile.TemporaryDirectory(prefix="kmipkit-get-attribute-list-") as dirname:
            work = Path(dirname)
            full_catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in full_catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(full_catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        exchanges = 0
                        seen = []
                        deadline = time.monotonic() + 60
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                self.assertIn(operation, (1, 12, 19, 20),
                                              f"unexpected Get Attribute List operation {operation}")
                                seen.append(operation)
                                item_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                            if tag == 0x420093]
                                payload = only(batch, 0x420079, 1)
                                if operation == 1:
                                    self.assertEqual(only(payload, 0x420057, 5), struct.pack(">I", 2))
                                    fields = [number(0x420057, 5, 2), identifier]
                                elif operation == 12:
                                    self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                    fields = [identifier,
                                              number(0x42013B, 5, 0x420028),
                                              number(0x42013B, 5, 0x42002A),
                                              number(0x42013B, 5, 0x420053),
                                              number(0x42013B, 5, 0x42008D)]
                                else:
                                    self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                    fields = [identifier]
                                exchanges += 1
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", exchanges)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *item_ids,
                                              number(0x42007F, 5, 0), structure(0x42007C, *fields)),
                                ))
                        if process.poll() is None:
                            self.fail("Get Attribute List validator exceeded the controlled exchange deadline")
                        self.assertIn(12, seen, f"Get Attribute List target was not exchanged: {seen!r}")
                        stdout, stderr = process.communicate(timeout=15)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-get-attribute-list")

    def get_operation_exchange(self, language, minor, route):
        case_id = "test-op-get"
        identifier_value = b"kmipkit-get-object-fixture"
        identifier = wire_item(0x420094, 7, identifier_value)
        key_block = structure(
            0x420040,
            number(0x420042, 5, 1),
            structure(0x420045, wire_item(0x420043, 8, bytes(range(32)))),
            number(0x420028, 5, 3),
            number(0x42002A, 2, 256),
        )
        with tempfile.TemporaryDirectory(prefix="kmipkit-get-operation-") as dirname:
            work = Path(dirname)
            full_catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in full_catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(full_catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        exchanges = 0
                        seen_operations = []
                        deadline = time.monotonic() + 60
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                self.assertIn(operation, (1, 10, 19, 20),
                                              f"unexpected Get workflow operation {operation}")
                                seen_operations.append(operation)
                                item_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                            if tag == 0x420093]
                                payload = only(batch, 0x420079, 1)
                                if operation == 1:
                                    self.assertEqual(only(payload, 0x420057, 5), struct.pack(">I", 2))
                                    attributes = only(payload, 0x420125, 1)
                                    self.assertEqual(only(attributes, 0x420028, 5), struct.pack(">I", 3))
                                    self.assertIn(only(attributes, 0x42002A, 2),
                                                  (struct.pack(">I", 128), struct.pack(">I", 256)))
                                    fields = [number(0x420057, 5, 2), identifier]
                                elif operation == 10:
                                    self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                    fields = [number(0x420057, 5, 2), identifier,
                                              structure(0x42008F, key_block)]
                                else:
                                    self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                    fields = [identifier]
                                exchanges += 1
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", exchanges)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *item_ids,
                                              number(0x42007F, 5, 0), structure(0x42007C, *fields)),
                                ))
                        if process.poll() is None:
                            self.fail("Get validator exceeded the controlled exchange deadline")
                        self.assertIn(10, seen_operations, f"Get target was not exchanged: {seen_operations!r}")
                        stdout, stderr = process.communicate(timeout=15)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-get")

    def create_split_key_exchange(self, language, minor, route, case_id="test-op-create-split-key"):
        identifiers = (b"kmipkit-split-share-one", b"kmipkit-split-share-two")
        with tempfile.TemporaryDirectory(prefix="kmipkit-create-split-key-") as dirname:
            work = Path(dirname)
            full_catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in full_catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(full_catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        exchanges = 0
                        deadline = time.monotonic() + 45
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                header = only(request, 0x420077, 1)
                                batch_items = [value for tag, kind, value in request
                                               if tag == 0x42000F and kind == 1]
                                self.assertTrue(batch_items)
                                replies = []
                                for item in batch_items:
                                    operation = int.from_bytes(only(item, 0x42005C, 5), "big")
                                    item_ids = [wire_item(tag, kind, value) for tag, kind, value in item
                                                if tag == 0x420093]
                                    payload = only(item, 0x420079, 1)
                                    if operation == 1:
                                        fields = [number(0x420057, 5, 2),
                                                  wire_item(0x420094, 7, b"kmipkit-split-source")]
                                    elif operation == 0x28:
                                        tags = set()
                                        def collect_tags(nodes):
                                            for tag, kind, value in nodes:
                                                tags.add(tag)
                                                if kind == 1:
                                                    collect_tags(value)
                                        collect_tags(payload)
                                        self.assertTrue({0x420057, 0x42008A, 0x42008B, 0x42008C} <= tags,
                                                        f"Create Split Key fields absent: {tags!r}")
                                        fields = [wire_item(0x420094, 7, value) for value in identifiers]
                                    elif operation == 10:
                                        request_id = next((wire_item(tag, kind, value) for tag, kind, value in payload
                                                           if tag == 0x420094 and kind == 7), None)
                                        self.assertIn(request_id, [wire_item(0x420094, 7, value)
                                                                   for value in identifiers])
                                        part_value = request_id[8:8 + len(identifiers[0])]
                                        part = identifiers.index(part_value) + 1
                                        key_block = structure(
                                            0x420040,
                                            number(0x420042, 5, 1),
                                            structure(0x420045, wire_item(0x420043, 8, bytes(32))),
                                            number(0x420028, 5, 3),
                                            number(0x42002A, 2, 256),
                                        )
                                        split_key = structure(
                                            0x420089,
                                            number(0x42008B, 2, 2),
                                            number(0x420044, 2, part),
                                            number(0x42008C, 2, 2),
                                            number(0x42008A, 5, 1),
                                            key_block,
                                        )
                                        fields = [number(0x420057, 5, 5), request_id, split_key]
                                    else:
                                        self.assertIn(operation, (19, 20), f"unexpected cleanup operation {operation}")
                                        named = [wire_item(tag, kind, value) for tag, kind, value in payload
                                                 if tag == 0x420094 and kind == 7]
                                        self.assertEqual(1, len(named), "cleanup must name one created share")
                                        fields = named
                                    replies.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *item_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                exchanges += 1
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", exchanges)),
                                              number(0x42000D, 2, len(replies))),
                                    *replies,
                                ))
                        if process.poll() is None:
                            self.fail("Create Split Key validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=5)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{case_id}")

    def create_key_pair_exchange(self, language, minor, route, case_id="test-op-create-key-pair"):
        private_id_value, public_id_value = b"kmipkit-created-private", b"kmipkit-created-public"
        private_id = wire_item(0x420066, 7, private_id_value)
        public_id = wire_item(0x42006F, 7, public_id_value)
        with tempfile.TemporaryDirectory(prefix="kmipkit-create-key-pair-") as dirname:
            work = Path(dirname)
            full_catalog = normative_catalog(f"2.{minor}")
            selected = [case for case in full_catalog["test_cases"] if case["case_id"] == case_id]
            self.assertEqual(1, len(selected))
            catalog = with_cases(full_catalog, selected)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(0.5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        exchanges = 0
                        deadline = time.monotonic() + 45
                        while process.poll() is None and time.monotonic() < deadline:
                            try:
                                raw, _ = listener.accept()
                            except TimeoutError:
                                continue
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                header = only(request, 0x420077, 1)
                                batch_items = [value for tag, kind, value in request
                                               if tag == 0x42000F and kind == 1]
                                self.assertTrue(batch_items)
                                replies = []
                                for item in batch_items:
                                    operation = int.from_bytes(only(item, 0x42005C, 5), "big")
                                    item_ids = [wire_item(tag, kind, value) for tag, kind, value in item
                                                if tag == 0x420093]
                                    payload = only(item, 0x420079, 1)
                                    if operation == 2:
                                        self.assertEqual(exchanges, 0, "Create Key Pair must be the first exchange")
                                        tags = set()
                                        def collect_tags(nodes):
                                            for tag, kind, value in nodes:
                                                tags.add(tag)
                                                if kind == 1:
                                                    collect_tags(value)
                                        collect_tags(payload)
                                        self.assertIn(0x420028, tags, "request must include Cryptographic Algorithm")
                                        self.assertIn(0x42002A, tags, "request must include Cryptographic Length")
                                        fields = [private_id, public_id]
                                    else:
                                        self.assertIn(operation, (19, 20), f"unexpected cleanup operation {operation}")
                                        returned_ids = [wire_item(tag, kind, value) for tag, kind, value in payload
                                                        if tag in (0x420066, 0x42006F, 0x420094)]
                                        self.assertTrue(returned_ids, "cleanup must name an owned key")
                                        fields = returned_ids[:1]
                                    replies.append(structure(
                                        0x42000F, number(0x42005C, 5, operation), *item_ids,
                                        number(0x42007F, 5, 0), structure(0x42007C, *fields),
                                    ))
                                exchanges += 1
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", exchanges)),
                                              number(0x42000D, 2, len(replies))),
                                    *replies,
                                ))
                        if process.poll() is None:
                            self.fail("Create Key Pair validator exceeded the controlled exchange deadline")
                        stdout, stderr = process.communicate(timeout=5)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            if route == "high-level":
                self.assertEqual("high-level", results[0].get("actual_api_level"), report.read_text())
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{case_id}")

    def create_exchange(self, language, minor, route, case_id="test-op-create"):
        identifier_value = b"kmipkit-created-object-fixture"
        identifier = wire_item(0x420094, 7, identifier_value)
        with tempfile.TemporaryDirectory(prefix="kmipkit-create-operation-") as dirname:
            work = Path(dirname)
            source_cases = normative_catalog(f"2.{minor}")["test_cases"]
            if case_id in {
                "test-op-create-protection-storage-masks-present",
                "test-op-create-protection-storage-masks-omitted",
            }:
                matrix_catalog = json.loads(
                    (ROOT / "verification/interop/shared/catalog/kmipkit-2x-matrix-catalog.json").read_text()
                )
                selected = next(case for case in matrix_catalog["test_cases"] if case["case_id"] == case_id)
            else:
                selected = next(case for case in source_cases if case["case_id"] == case_id)
            catalog = with_cases(normative_catalog(f"2.{minor}"), [selected])
            if case_id in {
                "test-op-create-protection-storage-masks-present",
                "test-op-create-protection-storage-masks-omitted",
            }:
                # The shared matrix case carries both 2.0 and 2.1 protocol versions.
                catalog["target_versions"] = ["2.0", "2.1"]
            self.assertEqual([case_id], [case["case_id"] for case in catalog["test_cases"]])
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(catalog))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                        "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection),
                            "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(certfile=PKI / "server-cert.pem", keyfile=PKI / "server-key.pem")
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        operations = ((1, 19, 20) if language == "rust" and route != "generic-ttlv"
                                      else (1, 20))
                        for operation in operations:
                            raw, _ = self.accept_request(listener, process, f"Create lifecycle operation {operation}")
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request = only(read_message(channel), 0x420078, 1)
                                header = only(request, 0x420077, 1)
                                self.assertEqual(only(header, 0x42000D, 2), struct.pack(">I", 1))
                                batch = only(request, 0x42000F, 1)
                                self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", operation))
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                             if tag == 0x420093]
                                payload = only(batch, 0x420079, 1)
                                if operation == 1:
                                    self.assertEqual(only(payload, 0x420057, 5), struct.pack(">I", 2))
                                    template = only(payload, 0x420125, 1)
                                    self.assertEqual(only(template, 0x420028, 5), struct.pack(">I", 3))
                                    expected_length = 128 if language == "c" and route != "generic-ttlv" else 256
                                    self.assertEqual(only(template, 0x42002A, 2),
                                                     struct.pack(">I", expected_length))
                                    if case_id == "test-op-create-protection-storage-masks-present":
                                        masks = only(payload, 0x42015F, 1)
                                        self.assertEqual(
                                            [value for tag, kind, value in masks if tag == 0x42015E and kind == 2],
                                            [struct.pack(">I", 258), struct.pack(">I", 257)],
                                        )
                                    elif case_id == "test-op-create-protection-storage-masks-omitted":
                                        self.assertFalse(any(tag == 0x42015F for tag, _, _ in payload))
                                    response_payload = [number(0x420057, 5, 2), identifier]
                                else:
                                    self.assertEqual(only(payload, 0x420094, 7), identifier_value)
                                    response_payload = [identifier]
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", operation)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                              number(0x42007F, 5, 0),
                                              structure(0x42007C, *response_payload)),
                                ))
                        stdout, stderr = process.communicate(timeout=15)
                        self.assertEqual(0, process.returncode,
                                         (stdout + stderr).decode(errors="replace") +
                                         (report.read_text() if report.is_file() else "no report"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(1, len(results), report.read_text())
            self.assertEqual(case_id, results[0]["case_id"])
            self.assertEqual("passed", results[0]["status"], report.read_text())
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{case_id}")

    def test_each_installed_validator_receives_direct_tags(self):
        for language, available in installed_validators():
            for minor in (0, 1):
                for invalid in (False, True):
                    with self.subTest(language=language, minor=minor, invalid_put=invalid):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.exchange(language, minor, invalid)

    def test_each_installed_validator_receives_notify_and_put_through_typed_listener(self):
        for language, available in installed_validators():
            for minor in (0, 1):
                for invalid in (False, True):
                    with self.subTest(language=language, minor=minor, invalid=invalid):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.exchange(language, minor, invalid, api="typed-protocol")

    def test_isolated_key_attributes_use_their_own_tag_and_expected_value(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for tag, kind, value, case_id in (
                    (0x420028, 5, 3, "test-attr-cryptographic-algorithm"),
                    (0x42002A, 2, 256, "test-attr-cryptographic-length"),
                    (0x42002C, 2, 4, "test-attr-cryptographic-usage-mask"),
                    (0x420057, 5, 2, "test-attr-object-type"),
                    (0x42008D, 5, 1, "test-attr-state"),
                    (0x420022, 7, b"kmipkit-attribute-fixture", "test-attr-contact-information"),
                    (0x4200FC, 7, b"kmipkit-attribute-fixture", "test-attr-description"),
                    (0x4200FD, 7, b"kmipkit-attribute-fixture", "test-attr-comment"),
                    (0x420120, 6, 1, "test-attr-sensitive"),
                    (0x420121, 6, 1, "test-attr-always-sensitive"),
                    (0x420122, 6, 0, "test-attr-extractable"),
                    (0x420123, 6, 1, "test-attr-never-extractable"),
                ):
                    selected_routes = routes[language]
                    for route in selected_routes:
                        route_value = (128 if language == "c" and route != "generic-ttlv" and
                                       tag == 0x42002A else value)
                        invalid_values = (False, True) if route == "generic-ttlv" else (False,)
                        for invalid in invalid_values:
                            with self.subTest(language=language, minor=minor, route=route,
                                              case=case_id, invalid=invalid):
                                if not available:
                                    self.skipTest(f"Installed {language} validator required")
                                self.owned_key_exchange(language, minor, case_id, 11,
                                                        attribute=(tag, kind, route_value), invalid=invalid,
                                                        route=route)

    def test_rotate_attributes_cross_the_version_boundary_through_each_api(self):
        for language, available in installed_validators():
            routes = ["generic-ttlv", "typed-protocol", "fluent"]
            if language == "rust":
                routes.append("high-level")
            for minor in (0, 1):
                for api in routes:
                    with self.subTest(language=language, minor=minor, api=api):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.exchange_rotate_attributes(language, minor, api)

    def exchange_rotate_attributes(self, language, minor, api):
        protocol_version = f"2.{minor}"
        catalog = version_catalog(protocol_version)
        base = next(case for case in catalog["test_cases"] if case["case_id"] == "test-op-locate")
        cases = [case for _, case in rotate_cases(ROOT, protocol_version, base)]
        self.assertEqual(7, len(cases))
        expected = [parse_items(bytes.fromhex(case["requires"]["rotate_attribute_ttlv"])) for case in cases]
        with tempfile.TemporaryDirectory(prefix="kmipkit-rotate-boundary-") as dirname:
            work = Path(dirname)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(with_cases(catalog, cases)))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(15)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = api
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection)]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        if minor == 1:
                            for _ in cases:
                                raw, _ = self.accept_request(listener, process, "Locate with Rotate attribute")
                                raw.settimeout(5)
                                with raw, tls.wrap_socket(raw, server_side=True) as peer:
                                    request = only(read_message(peer), 0x420078, 1)
                                    batch = only(request, 0x42000F, 1)
                                    self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", 8))
                                    payload = only(batch, 0x420079, 1)
                                    self.assertEqual(only(payload, 0x42004F, 2), struct.pack(">i", 1))
                                    self.assertEqual(only(payload, 0x4200D4, 2), struct.pack(">i", 0))
                                    expected.remove(only(payload, 0x420125, 1))
                                    batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch if tag == 0x420093]
                                    peer.sendall(structure(
                                        0x42007B,
                                        structure(0x42007A, version(minor), wire_item(0x420092, 9, bytes(8)),
                                                  number(0x42000D, 2, 1)),
                                        structure(0x42000F, number(0x42005C, 5, 8), *batch_ids,
                                                  number(0x42007F, 5, 0), structure(0x42007C, number(0x4200D5, 2, 0))),
                                    ))
                            self.assertFalse(expected)
                        stdout, stderr = process.communicate(timeout=25)
                        self.assertEqual(process.returncode, 0, (stdout + stderr).decode(errors="replace"))
                        self.assertFalse(select.select([listener], [], [], 0)[0], "unexpected additional connection")
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            evidence = json.loads(report.read_text())
            self.assertEqual(api, evidence["execution"]["api_level"])
            self.assertEqual({case["case_id"] for case in cases}, {case["case_id"] for case in evidence["cases"]})
            for case in evidence["cases"]:
                self.assertEqual(("passed", "passed"), (case["status"], case["library_correctness"]))
                self.assertEqual(0 if minor == 1 else None, case.get("result_status_code"))
                if minor == 0:
                    case["diagnostic"] = "KMIP 2.0 Rotate tag rejected before transport; controlled peer received no request."
                if api == "high-level":
                    self.assertEqual(api, case.get("actual_api_level"))
            if minor == 0:
                report.write_text(json.dumps(evidence, indent=2) + "\n")
            save_evidence(report, catalog_path, f"{language}-{protocol_version}-{api}-rotate-boundary")

    def test_rotate_attribute_values_are_read_back_through_each_api(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        attributes = (
            (0x42016B, 6, 1, "test-attr-rotate-automatic"),
            (0x42016D, 9, 1730000000, "test-attr-rotate-date"),
            (0x42016E, 2, 2, "test-attr-rotate-generation"),
            (0x42016A, 10, 86400, "test-attr-rotate-interval"),
            (0x420172, 6, 0, "test-attr-rotate-latest"),
            (0x42016F, 1, wire_item(0x420170, 7, b"fixture-rotate") + number(0x420171, 5, 1),
             "test-attr-rotate-name"),
            (0x42016C, 10, 300, "test-attr-rotate-offset"),
        )
        for language, available in installed_validators():
            for route in routes[language]:
                for tag, kind, value, base_case_id in attributes:
                    for normative in (False, True):
                        case_id = base_case_id + ("-normative" if normative else "")
                        with self.subTest(language=language, route=route, attribute=base_case_id,
                                          normative=normative):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, 1, case_id, 11, attribute=(tag, kind, value),
                                route=route, normative=normative,
                            )

    def test_table_attribute_values_are_read_back_through_each_api(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        entries = fromstring((ROOT / "verification/interop/shared/vectors/kmip2x-table-attributes.xml").read_bytes())
        for minor in (0, 1):
            protocol = f"2.{minor}"
            catalog = normative_catalog(protocol)
            case_by_attribute = {
                case["requires"]["attribute"]: case["case_id"]
                for case in catalog["test_cases"]
                if case["operation"] == "Get Attributes" and case["requires"].get("attribute")
            }
            wire_values = WireValues(ROOT, protocol, [])
            for entry in entries:
                row = entry.get("row")
                if row in {"Certificate Attributes", "Vendor Attribute"} or (
                    entry.get("since") == "2.1" and minor == 0
                ):
                    continue
                case_id = case_by_attribute.get(row)
                if case_id is None and row == "Nist Key Type":
                    case_id = case_by_attribute.get("NIST Key Type")
                if case_id is None:
                    continue
                wire, _ = encode(entry[0], wire_values)
                tag = int.from_bytes(wire[:3], "big")
                kind = wire[3]
                length = int.from_bytes(wire[4:8], "big")
                payload = wire[8:8 + length]
                if kind in (2, 5, 6, 9, 10):
                    value = int.from_bytes(payload, "big", signed=(kind in (2, 9)))
                else:
                    value = payload
                for language, available in installed_validators():
                    for route in routes[language]:
                        with self.subTest(protocol=protocol, row=row, language=language, route=route):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, case_id, 11, attribute=(tag, kind, value),
                                route=route, normative=True,
                            )

    def test_baseline_table_attribute_recipes_are_exercised_through_each_api(self):
        """Fill baseline attribute route gaps not covered by normative variants."""
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        entries = fromstring((ROOT / "verification/interop/shared/vectors/kmip2x-table-attributes.xml").read_bytes())
        for minor in (0, 1):
            protocol = f"2.{minor}"
            catalog = normative_catalog(protocol)
            _, inventory = build_selection(ROOT, protocol)
            selected_baselines = {
                row["name"]: [case_id for case_id in row["server_cases"]
                              if case_id in BASELINE_ATTRIBUTE_CASES_WITHOUT_EXISTING_CONTROLLED_ROUTE]
                for row in inventory["rows"] if row["kind"] == "attribute"
            }
            wire_values = WireValues(ROOT, protocol, [])
            for entry in entries:
                row_name = entry.get("row")
                if row_name in {"Certificate Attributes", "Vendor Attribute"}:
                    continue
                baselines = next((ids for name, ids in selected_baselines.items()
                                  if name.casefold() == (row_name or "").casefold()), [])
                if not baselines:
                    continue
                wire, _ = encode(entry[0], wire_values)
                tag = int.from_bytes(wire[:3], "big")
                kind = wire[3]
                length = int.from_bytes(wire[4:8], "big")
                payload = wire[8:8 + length]
                value = (int.from_bytes(payload, "big", signed=(kind in (2, 9)))
                         if kind in (2, 5, 6, 9, 10) else payload)
                for case_id in baselines:
                    self.assertTrue(any(case["case_id"] == case_id for case in catalog["test_cases"]),
                                    f"baseline recipe is absent from KMIP {protocol}: {case_id}")
                    for language, available in installed_validators():
                        for route in routes[language]:
                            with self.subTest(protocol=protocol, row=row_name, case=case_id,
                                              language=language, route=route):
                                if not available:
                                    self.skipTest(f"Installed {language} validator required")
                                self.owned_key_exchange(
                                    language, minor, case_id, 11, attribute=(tag, kind, value),
                                    route=route, normative=True,
                                )

    def test_certificate_workflows_do_not_report_prerequisite_failure_as_target_evidence(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol") if language == "java" else ("generic-ttlv",)
            for minor in (0, 1):
                for api in routes:
                    with self.subTest(language=language, minor=minor, api=api):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.reject_certificate_prerequisite(language, minor, api)

    def test_activate_checks_the_returned_identifier_through_each_api(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language == "rust":
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    for invalid in (False, True):
                        with self.subTest(language=language, minor=minor, route=route, invalid=invalid):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, "test-op-activate", 18,
                                invalid=invalid, route=route, normative=True,
                            )

    def test_check_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for invalid, missing_identifier_response in ((False, False), (True, False), (False, True)):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          invalid_identifier=invalid,
                                          missing_identifier=missing_identifier_response):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, "test-op-check", 9, route=route,
                                normative=True, invalid=invalid,
                                missing_identifier_response=missing_identifier_response,
                                revoke_after_target=(language == "rust" and route != "generic-ttlv"),
                            )

    def test_delete_attribute_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        for invalid, missing_identifier_response in ((False, False), (True, False), (False, True)):
                            with self.subTest(invalid_response_identifier=invalid,
                                              missing_response_identifier=missing_identifier_response):
                                self.owned_key_exchange(
                                    language, minor, "test-op-delete-attribute", 15,
                                    route=route, normative=True, invalid=invalid,
                                    missing_identifier_response=missing_identifier_response,
                                    revoke_after_target=(language in {"rust", "java"} and route != "generic-ttlv"),
                                )

    def test_add_attribute_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    variants = ((False, False), (True, False), (False, True))
                    for invalid, missing_identifier_response in variants:
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          invalid_response_identifier=invalid,
                                          missing_response_identifier=missing_identifier_response):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, "test-op-add-attribute", 13,
                                route=route, normative=True, invalid=invalid,
                                missing_identifier_response=missing_identifier_response,
                                expected_failed_status=True,
                            )

    def test_set_attribute_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    variants = ((False, False), (True, False), (False, True))
                    for invalid, missing_identifier_response in variants:
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          invalid_response_identifier=invalid,
                                          missing_response_identifier=missing_identifier_response):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, "test-op-set-attribute", 49,
                                route=route, normative=True, invalid=invalid,
                                missing_identifier_response=missing_identifier_response,
                                expected_failed_status=True,
                            )

    def test_modify_attribute_operation_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for invalid, missing_identifier_response in ((False, False), (True, False), (False, True)):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          invalid_response_identifier=invalid,
                                          missing_response_identifier=missing_identifier_response):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, "test-op-modify-attribute", 14,
                                route=route, normative=True, invalid=invalid,
                                missing_identifier_response=missing_identifier_response,
                                expected_failed_status=True,
                            )

    def test_async_cancel_and_poll_correlate_and_clean_up_across_supported_api_levels(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for operation, case_id in ((0x19, "test-op-cancel"), (0x1A, "test-op-poll")):
                        with self.subTest(language=language, version=f"2.{minor}", route=route,
                                          operation=case_id):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.async_exchange(language, minor, route, operation, case_id)

    def test_each_async_cancel_result_is_correlated_across_supported_api_levels(self):
        routes = {
            "rust": ("typed-protocol", "fluent", "high-level"),
            "c": ("typed-protocol", "fluent"),
            "java": ("typed-protocol", "fluent"),
            "python": ("typed-protocol", "fluent", "high-level"),
        }
        cases = (
            "test-async-cancel-result-canceled",
            "test-async-cancel-result-unable-to-cancel",
            "test-async-cancel-result-completed",
            "test-async-cancel-result-failed",
            "test-async-cancel-result-unavailable",
        )
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for case_id in cases:
                        with self.subTest(language=language, version=f"2.{minor}", route=route, case=case_id):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.async_exchange(language, minor, route, 0x19, case_id)

    def test_async_poll_pending_success_and_final_failure_across_supported_api_levels(self):
        routes = {
            "rust": ("typed-protocol", "fluent", "high-level"),
            "c": ("typed-protocol", "fluent"),
            "java": ("typed-protocol", "fluent"),
            "python": ("typed-protocol", "fluent", "high-level"),
        }
        cases = ("test-async-poll-repeated-pending-to-success",
                 "test-async-poll-final-operation-failure")
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for case_id in cases:
                        with self.subTest(language=language, version=f"2.{minor}", route=route, case=case_id):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.async_exchange(language, minor, route, 0x1A, case_id)

    def test_async_poll_unknown_correlation_across_supported_api_levels(self):
        routes = {
            "rust": ("typed-protocol", "fluent", "high-level"),
            "c": ("typed-protocol", "fluent"),
            "java": ("typed-protocol", "fluent"),
            "python": ("typed-protocol", "fluent", "high-level"),
        }
        case_id = "test-async-unknown-correlation-rejected"
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.async_exchange(language, minor, route, 0x1A, case_id)

    def test_cancel_and_poll_table_unsupported_responses_across_supported_api_levels(self):
        routes = {
            "rust": ("typed-protocol", "fluent", "generic-ttlv"),
            "c": ("typed-protocol", "fluent", "generic-ttlv"),
            "java": ("typed-protocol", "fluent", "generic-ttlv"),
            "python": ("typed-protocol", "fluent", "generic-ttlv"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for case_id, operation in (("test-op-cancel", 0x19), ("test-op-poll", 0x1A)):
                        with self.subTest(language=language, version=f"2.{minor}", route=route, case=case_id):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.async_exchange(language, minor, route, operation, case_id,
                                                provider_unsupported=True)

    def async_exchange(self, language, minor, route, operation, case_id, *, provider_unsupported=False):
        catalog = normative_catalog(f"2.{minor}")
        cases = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
        self.assertEqual(len(cases), 1)
        with tempfile.TemporaryDirectory(prefix="kmipkit-async-correlation-") as dirname:
            work = Path(dirname)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(with_cases(catalog, cases)))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled",
                                                        "version": "1"}, "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            listener = socket.create_server(("127.0.0.1", 0))
            listener.settimeout(0.5)
            connection = work / "connection.json"
            config = connection_config(minor, listener.getsockname()[1], incoming=False)
            config["api_level"] = route
            connection.write_text(json.dumps(config))
            command += ["--catalog", str(catalog_path), "--connection", str(connection), "--case", case_id]
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
            initial = (b"fixture-cancel-correlation" if case_id.startswith(("test-async-cancel-result-", "test-async-poll-"))
                       else b"controlled-async-initial")
            updated = b"controlled-async-updated"
            identifier = (b"fixture-key-1" if case_id == "test-async-poll-repeated-pending-to-success"
                          else b"controlled-async-object")
            poll_count = 0
            cancel_results = {
                "test-async-cancel-result-canceled": 1,
                "test-async-cancel-result-unable-to-cancel": 2,
                "test-async-cancel-result-completed": 3,
                "test-async-cancel-result-failed": 4,
                "test-async-cancel-result-unavailable": 5,
            }
            operations = []
            with listener, subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                             stderr=subprocess.PIPE) as process:
                deadline = time.monotonic() + 25
                try:
                    while process.poll() is None and time.monotonic() < deadline:
                        try:
                            raw, _ = listener.accept()
                        except TimeoutError:
                            continue
                        raw.settimeout(5)
                        with raw, tls.wrap_socket(raw, server_side=True) as channel:
                            request = only(read_message(channel), 0x420078, 1)
                            header = only(request, 0x420077, 1)
                            batch = only(request, 0x42000F, 1)
                            operation_code = int.from_bytes(only(batch, 0x42005C, 5), "big")
                            operations.append(operation_code)
                            item_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                        if tag == 0x420093]
                            response_reason = None
                            result_message = None
                            if operation_code == 1:
                                if not case_id.startswith(("test-async-cancel-result-", "test-async-poll-")):
                                    self.assertEqual(only(header, 0x420007, 5), struct.pack(">I", 1))
                                response_status = 2
                                payload_fields = []
                                if language == "rust" and route == "generic-ttlv":
                                    payload_fields[:0] = [number(0x420057, 5, 2),
                                                          wire_item(0x420094, 7, identifier)]
                            elif operation_code == 0x19:
                                self.assertEqual(only(only(batch, 0x420079, 1), 0x420006, 8), initial)
                                if provider_unsupported and operation == 0x19:
                                    response_status = 1
                                    payload_fields = []
                                    response_reason = 5
                                else:
                                    response_status = 0
                                    payload_fields = [wire_item(0x420006, 8, initial),
                                                      number(0x420012, 5, cancel_results.get(case_id, 1))]
                            elif operation_code == 0x1A:
                                correlation = only(only(batch, 0x420079, 1), 0x420006, 8)
                                if provider_unsupported and operation == 0x1A:
                                    self.assertEqual(correlation, initial)
                                    response_status = 1
                                    payload_fields = []
                                    response_reason = 5
                                elif case_id == "test-async-unknown-correlation-rejected":
                                    self.assertEqual(correlation, b"unknown-unissued-value")
                                    response_status = 1
                                    payload_fields = []
                                    response_reason = 43
                                elif case_id == "test-async-poll-repeated-pending-to-success":
                                    self.assertEqual(correlation, initial)
                                    poll_count += 1
                                    if poll_count < 3:
                                        response_status = 2
                                        payload_fields = []
                                    else:
                                        response_status = 0
                                        payload_fields = [number(0x420057, 5, 2),
                                                          wire_item(0x420094, 7, identifier)]
                                elif case_id == "test-async-poll-final-operation-failure":
                                    self.assertEqual(correlation, initial)
                                    poll_count += 1
                                    if poll_count == 1:
                                        response_status = 2
                                        payload_fields = []
                                    else:
                                        response_status = 1
                                        payload_fields = []
                                        response_reason = 256
                                        result_message = b"controlled Create failure"
                                elif correlation == initial:
                                    response_status = 2
                                    payload_fields = []
                                else:
                                    self.assertEqual(correlation, updated)
                                    response_status = 0
                                    payload_fields = [number(0x420057, 5, 2),
                                                      wire_item(0x420094, 7, identifier)]
                            elif operation_code == 0x14:
                                self.assertEqual(only(only(batch, 0x420079, 1), 0x420094, 7), identifier)
                                response_status = 0
                                payload_fields = [wire_item(0x420094, 7, identifier)]
                            elif operation_code == 0x13:
                                self.assertEqual(only(only(batch, 0x420079, 1), 0x420094, 7), identifier)
                                response_status = 0
                                payload_fields = [wire_item(0x420094, 7, identifier)]
                            elif operation_code == 0x08:
                                response_status = 0
                                payload_fields = [wire_item(0x420094, 7, identifier)]
                            else:
                                self.fail(f"Unexpected asynchronous workflow operation 0x{operation_code:02x}")
                            response_header = structure(
                                0x42007A, version(minor), wire_item(0x420092, 9, struct.pack(">Q", 1)),
                                number(0x42000D, 2, 1),
                            )
                            pending = (initial if operation_code == 1 else
                                       initial if case_id.startswith("test-async-poll-")
                                       and operation_code == 0x1A and response_status == 2 else
                                       updated if operation_code == 0x1A and response_status == 2 else None)
                            response_item = structure(
                                0x42000F, number(0x42005C, 5, operation_code), *item_ids,
                                number(0x42007F, 5, response_status),
                                *([number(0x42007E, 5, response_reason)] if response_reason is not None else []),
                                *([wire_item(0x42007D, 7, result_message)] if result_message is not None else []),
                                *([wire_item(0x420006, 8, pending)] if pending is not None else []),
                                *([structure(0x42007C, *payload_fields)]
                                  if response_status == 0 or (operation_code == 1 and response_status == 2)
                                  else []),
                            )
                            channel.sendall(structure(0x42007B, response_header, response_item))
                    if process.poll() is None:
                        self.fail(f"{language} {route} {case_id} did not finish its asynchronous exchange")
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 0,
                                     (stdout + stderr).decode(errors="replace") +
                                     f"wire operations={operations}\n" +
                                     (report.read_text() if report.is_file() else "missing report"))
                    self.assertTrue(report.is_file(), (stdout + stderr).decode(errors="replace"))
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.communicate(timeout=5)
            expected = ([operation] if case_id == "test-async-unknown-correlation-rejected" else
                        [1, operation] if operation == 0x19 else [1, operation, operation, 20])
            if case_id.startswith("test-async-cancel-result-"):
                expected = [1, operation]
            if case_id == "test-async-poll-repeated-pending-to-success":
                expected = [1, operation, operation, operation, 20]
                if language == "rust":
                    expected = [1, operation, operation, operation, 19, 20]
                if language == "python":
                    expected = [1, operation, operation, operation, 8, 20]
            if case_id == "test-async-poll-final-operation-failure":
                expected = [1, operation, operation]
                if language == "rust":
                    expected = [1, operation, operation, 0x19]
                if language == "python":
                    expected = [1, operation, operation, 8, 20]
            if provider_unsupported:
                self.assertEqual(operations[:2], [1, operation],
                                 json.loads(report.read_text())["cases"][0])
                self.assertTrue(set(operations[2:]) <= {0x08, 0x13, 0x14, 0x19}, operations)
            else:
                if case_id == "test-op-cancel" and language == "rust" and route == "generic-ttlv":
                    expected = [1, operation, 0x13, 20]
                if case_id == "test-op-cancel" and language == "python":
                    expected = [1, operation, 0x08, 20]
                if language == "python" and case_id.startswith("test-async-cancel-result-"):
                    expected = [1, operation, 0x08, 20]
                if case_id == "test-op-poll" and language == "rust":
                    expected = [1, operation, operation, 0x13, 20]
                if case_id == "test-op-poll" and language == "python":
                    expected = [1, operation, operation, 0x08, 20]
                if language == "java" and case_id == "test-op-cancel":
                    expected = [1, operation]
                self.assertEqual(operations, expected,
                                 json.loads(report.read_text())["cases"][0])
            evidence, = json.loads(report.read_text())["cases"]
            self.assertEqual(evidence["case_id"], case_id)
            if provider_unsupported:
                self.assertEqual(evidence["status"], "server_unsupported", evidence)
                self.assertEqual(evidence.get("result_status_code"), 1)
                self.assertEqual(evidence.get("result_reason_code"), 5)
            else:
                self.assertEqual(evidence["status"], "passed")
            evidence_suffix = ("unknown-correlation" if case_id == "test-async-unknown-correlation-rejected"
                               else "table-unsupported" if provider_unsupported else "correlated-cleanup")
            save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{case_id}-{evidence_suffix}")

    def reject_certificate_prerequisite(self, language, minor, api):
        catalog = version_catalog(f"2.{minor}")
        names = {"test-op-certify", "test-op-re-certify", "test-op-validate"}
        cases = [case for case in catalog["test_cases"] if case["case_id"] in names]
        self.assertEqual(len(names), len(cases))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.verify_mode = ssl.CERT_REQUIRED
        tls.load_verify_locations(cafile=PKI / "client-cert.pem")
        tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
        with tempfile.TemporaryDirectory(prefix="kmipkit-certificate-prerequisite-") as dirname:
            work = Path(dirname)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(with_cases(catalog, cases)))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(15)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = api
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection)]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        for _ in cases:
                            raw, _ = self.accept_request(listener, process, "Create Key Pair prerequisite")
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as peer:
                                request = only(read_message(peer), 0x420078, 1)
                                batch = only(request, 0x42000F, 1)
                                self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", 2))
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch if tag == 0x420093]
                                peer.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor), wire_item(0x420092, 9, bytes(8)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, 2), *batch_ids,
                                              number(0x42007F, 5, 1), number(0x42007E, 5, 5)),
                                ))
                        stdout, stderr = process.communicate(timeout=25)
                        self.assertTrue(report.is_file(), (stdout + stderr).decode(errors="replace"))
                        self.assertFalse(select.select([listener], [], [], 0)[0], "target was sent after failed setup")
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            evidence = json.loads(report.read_text())["cases"]
            self.assertEqual(names, {case["case_id"] for case in evidence})
            for case in evidence:
                self.assertEqual(case["status"], "not_run")
                self.assertIsNone(case.get("result_status_code"))
                self.assertIsNone(case.get("result_reason_code"))

    def test_recertify_unsupported_after_valid_certificate_prerequisites(self):
        routes = {
            "rust": ("typed-protocol", "fluent", "generic-ttlv", "high-level"),
            "c": ("typed-protocol", "fluent", "generic-ttlv"),
            "java": ("typed-protocol", "fluent", "generic-ttlv"),
            "python": ("typed-protocol", "fluent", "generic-ttlv"),
        }
        case_id = "test-op-re-certify"
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    with self.subTest(language=language, version=f"2.{minor}", route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        catalog = normative_catalog(f"2.{minor}")
                        cases = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
                        self.assertEqual(len(cases), 1)
                        with tempfile.TemporaryDirectory(prefix="kmipkit-recertify-unsupported-") as dirname:
                            work = Path(dirname)
                            catalog_path = work / "catalog.json"
                            catalog_path.write_text(json.dumps(with_cases(catalog, cases)))
                            profile = work / "profile.json"
                            profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                                                                        "product": "controlled", "version": "1"},
                                                           "operations": {}}))
                            report = work / "results.json"
                            command, env = self.command(language, profile, report)
                            listener = socket.create_server(("127.0.0.1", 0))
                            listener.settimeout(0.5)
                            connection = work / "connection.json"
                            config = connection_config(minor, listener.getsockname()[1], incoming=False)
                            config["api_level"] = route
                            connection.write_text(json.dumps(config))
                            command += ["--catalog", str(catalog_path), "--connection", str(connection),
                                        "--case", case_id]
                            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                            tls.minimum_version = ssl.TLSVersion.TLSv1_3
                            tls.verify_mode = ssl.CERT_REQUIRED
                            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
                            operations = []
                            with listener, subprocess.Popen(command, cwd=work, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                                try:
                                    deadline = time.monotonic() + 30
                                    while process.poll() is None and time.monotonic() < deadline:
                                        try:
                                            raw, _ = listener.accept()
                                        except TimeoutError:
                                            continue
                                        raw.settimeout(5)
                                        with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                            request = only(read_message(channel), 0x420078, 1)
                                            header = only(request, 0x420077, 1)
                                            batch = only(request, 0x42000F, 1)
                                            op = int.from_bytes(only(batch, 0x42005C, 5), "big")
                                            operations.append(op)
                                            batch_ids = [wire_item(tag, kind, value)
                                                         for tag, kind, value in batch if tag == 0x420093]
                                            fields = []
                                            status, reason = 0, None
                                            if op == 2:
                                                fields = [wire_item(0x420066, 7, b"fixture-private-key"),
                                                          wire_item(0x42006F, 7, b"fixture-public-key")]
                                            elif op == 3:
                                                fields = [wire_item(0x420094, 7, b"fixture-certificate")]
                                            elif op == 6:
                                                fields = [wire_item(0x420094, 7, b"fixture-certificate")]
                                            elif op == 7:
                                                payload = only(batch, 0x420079, 1)
                                                requested_id = only(payload, 0x420094, 7)
                                                self.assertEqual(requested_id, b"fixture-certificate")
                                                if language == "rust" and route != "generic-ttlv":
                                                    self.assertEqual(only(payload, 0x420019, 5), struct.pack(">I", 1))
                                                    self.assertTrue(only(payload, 0x420140, 8))
                                                status, reason = 1, 5
                                            elif op == 18:
                                                requested_id = only(only(batch, 0x420079, 1), 0x420094, 7)
                                                fields = [wire_item(0x420094, 7, requested_id)]
                                            elif op in (19, 20):
                                                requested_id = only(only(batch, 0x420079, 1), 0x420094, 7)
                                                fields = [wire_item(0x420094, 7, requested_id)]
                                            response = structure(
                                                0x42007B,
                                                structure(0x42007A, version(minor),
                                                          wire_item(0x420092, 9, bytes(8)),
                                                          number(0x42000D, 2, 1)),
                                                structure(0x42000F, number(0x42005C, 5, op), *batch_ids,
                                                          number(0x42007F, 5, status),
                                                          *([number(0x42007E, 5, reason)] if reason is not None else []),
                                                          *([structure(0x42007C, *fields)] if status == 0 else [])),
                                            )
                                            channel.sendall(response)
                                    if process.poll() is None:
                                        self.fail(f"{language} {route} Re-certify exchange timed out: {operations}")
                                    stdout, stderr = process.communicate(timeout=5)
                                    self.assertEqual(process.returncode, 0,
                                                     (stdout + stderr).decode(errors="replace") + str(operations) +
                                                     (report.read_text() if report.is_file() else "missing report"))
                                    self.assertTrue(report.is_file(), (stdout + stderr).decode(errors="replace"))
                                finally:
                                    if process.poll() is None:
                                        process.terminate()
                                        process.communicate(timeout=5)
                            self.assertIn(7, operations, operations)
                            self.assertIn(operations[0], {2, 3}, operations)
                            if operations[0] == 2:
                                self.assertLess(operations.index(6), operations.index(7), operations)
                            evidence, = json.loads(report.read_text())["cases"]
                            self.assertEqual(evidence["status"], "server_unsupported", evidence)
                            self.assertEqual((evidence.get("result_status_code"),
                                              evidence.get("result_reason_code")), (1, 5))
                            save_evidence(report, catalog_path,
                                          f"{language}-2.{minor}-{route}-{case_id}-table-unsupported")

    def test_archive_and_recover_unsupported_responses_preserve_cleanup(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language == "rust":
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    for name, operation in (("archive", 21), ("recover", 22)):
                        with self.subTest(language=language, minor=minor, route=route, operation=name):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, f"test-op-{name}", operation,
                                unsupported=True, route=route, normative=True,
                            )
                    with self.subTest(language=language, minor=minor, route=route, rejected_setup="archive"):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.owned_key_exchange(
                            language, minor, "test-op-recover", 22,
                            archive_rejected=True, route=route, normative=True,
                        )

    def test_archive_and_recover_validate_successful_identifiers(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language == "rust":
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    for name, operation in (("archive", 21), ("recover", 22)):
                        for invalid in (False, True):
                            with self.subTest(language=language, minor=minor, route=route,
                                              operation=name, invalid=invalid):
                                if not available:
                                    self.skipTest(f"Installed {language} validator required")
                                self.owned_key_exchange(
                                    language, minor, f"test-op-{name}", operation,
                                    invalid=invalid, route=route, normative=True,
                                )

    def test_get_usage_allocation_unsupported_response(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language == "rust":
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    with self.subTest(language=language, minor=minor, route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.owned_key_exchange(
                            language, minor, "test-op-get-usage-allocation", 17,
                            unsupported=True, route=route, normative=True,
                        )

    def test_get_attribute_list_checks_the_returned_attribute_reference(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language in {"rust", "python"}:
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    with self.subTest(language=language, minor=minor, route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.owned_key_exchange(
                            language, minor, "test-op-get-attribute-list", 12,
                            route=route, normative=True,
                        )

    def test_get_attributes_checks_the_requested_value_across_api_levels(self):
        attribute = (0x42002A, 2, 256)
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language in {"rust", "python"}:
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    with self.subTest(language=language, minor=minor, route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.owned_key_exchange(
                            language, minor, "test-op-get-attributes", 11,
                            attribute=attribute, route=route, normative=True,
                        )

    def test_python_id_placeholder_batch_request_is_executed_and_correlated(self):
        try:
            distribution("kmipkit")
        except PackageNotFoundError:
            self.skipTest("Run this Python API test with the independently installed Python validator")
        if importlib.util.find_spec("kmipkit_validator") is None:
            self.skipTest("The Python validator package is not importable in this interpreter")
        case_operations = {
            "test-batch-create-activate-destroy": (1, 18, 12, 19, 20),
            "test-batch-order-required-placeholder-resolution": (1, 18),
            "test-batch-order-omitted-defaults-true": (1, 18),
        }
        for minor in (0, 1):
            for case_id, expected_operations in case_operations.items():
                matrix_catalog = json.loads(
                    (ROOT / "verification/interop/shared/catalog/kmipkit-2x-matrix-catalog.json").read_text()
                )
                catalog = normative_catalog(f"2.{minor}")
                matrix_case = next(case for case in matrix_catalog["test_cases"]
                                   if case["case_id"] == case_id)
                selected = json.loads(json.dumps(matrix_case))
                selected["execution"]["status"] = "implemented"
                catalog = with_cases(catalog, [selected])
                catalog["target_versions"] = ["2.0", "2.1"]
                for route in ("typed-protocol", "fluent"):
                    with self.subTest(version=f"2.{minor}", route=route, case_id=case_id), tempfile.TemporaryDirectory() as dirname:
                        work = Path(dirname)
                        catalog_path = work / "catalog.json"
                        catalog_path.write_text(json.dumps(catalog))
                        profile = work / "profile.json"
                        profile.write_text(json.dumps({"server": {"id": "controlled-fixture",
                            "product": "controlled", "version": "1"}, "operations": {}}))
                        report = work / "results.json"
                        command, env = self.command("python", profile, report)
                        with socket.create_server(("127.0.0.1", 0)) as listener:
                            listener.settimeout(5)
                            connection = work / "connection.json"
                            config = connection_config(minor, listener.getsockname()[1], incoming=False)
                            config["api_level"] = route
                            connection.write_text(json.dumps(config))
                            command += ["--catalog", str(catalog_path), "--connection", str(connection), "--case", case_id]
                            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                            tls.minimum_version = ssl.TLSVersion.TLSv1_3
                            tls.verify_mode = ssl.CERT_REQUIRED
                            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
                            with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                                  stderr=subprocess.PIPE) as process:
                                try:
                                    raw, _ = self.accept_request(listener, process, "ID Placeholder batch")
                                    with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                        request = only(read_message(channel), 0x420078, 1)
                                        header = only(request, 0x420077, 1)
                                        count = len(expected_operations)
                                        self.assertEqual(only(header, 0x42000D, 2), struct.pack(">I", count))
                                        items = [item[2] for item in request if item[0] == 0x42000F]
                                        ops = [only(item, 0x42005C, 5) for item in items]
                                        self.assertEqual(ops, [struct.pack(">I", op) for op in expected_operations])
                                        ids = [only(item, 0x420093, 8) for item in items]
                                        self.assertEqual(ids, [i.to_bytes(4, "big") for i in range(count)])
                                        if case_id == "test-batch-order-omitted-defaults-true":
                                            self.assertFalse(any(field[0] == 0x420010 for field in header))
                                        else:
                                            self.assertEqual(only(header, 0x420010, 6), b"\x00" * 7 + b"\x01")
                                        self.assertEqual(only(only(items[1], 0x420079, 1), 0x420094, 5),
                                                         struct.pack(">I", 1))
                                        results = []
                                        for i, (op, item_id) in enumerate(zip(ops, ids)):
                                            payload = ([number(0x420057, 5, 2),
                                                        wire_item(0x420094, 7, b"batch-owned-object")]
                                                       if i == 0 else
                                                       [wire_item(0x420094, 7, b"batch-owned-object")])
                                            if (case_id == "test-batch-create-activate-destroy"
                                                    and i == 2):
                                                self.assertFalse(any(field[0] == 0x420094 for field in
                                                                     only(items[2], 0x420079, 1)))
                                                payload.append(number(0x42013B, 5, 0x00540001))
                                            results.append(structure(0x42000F,
                                                number(0x42005C, 5, int.from_bytes(op, "big")),
                                                wire_item(0x420093, 8, item_id), number(0x42007F, 5, 0),
                                                structure(0x42007C, *payload)))
                                        channel.sendall(structure(0x42007B,
                                            structure(0x42007A, version(minor),
                                                wire_item(0x420092, 9, struct.pack(">Q", 1)),
                                                number(0x42000D, 2, count)), *results))
                                    if expected_operations[-1] != 20:
                                        cleanup_raw, _ = self.accept_request(listener, process, "batch fixture cleanup")
                                        with cleanup_raw, tls.wrap_socket(cleanup_raw, server_side=True) as cleanup_channel:
                                            cleanup_request = only(read_message(cleanup_channel), 0x420078, 1)
                                            cleanup_item = only(cleanup_request, 0x42000F, 1)
                                            self.assertEqual(only(cleanup_item, 0x42005C, 5), struct.pack(">I", 20))
                                            cleanup_payload = only(cleanup_item, 0x420079, 1)
                                            self.assertEqual(only(cleanup_payload, 0x420094, 7), b"batch-owned-object")
                                            cleanup_channel.sendall(structure(0x42007B,
                                                structure(0x42007A, version(minor),
                                                    wire_item(0x420092, 9, struct.pack(">Q", 1)),
                                                    number(0x42000D, 2, 1)),
                                                structure(0x42000F,
                                                    number(0x42005C, 5, 20), number(0x42007F, 5, 0),
                                                    structure(0x42007C,
                                                        wire_item(0x420094, 7, b"batch-owned-object")))))
                                    _, stderr = process.communicate(timeout=10)
                                    self.assertEqual(process.returncode, 0,
                                        f"{stderr.decode(errors='replace')} {report.read_text() if report.exists() else ''}")
                                finally:
                                    if process.poll() is None:
                                        process.terminate()
                                        process.communicate(timeout=5)
                        evidence, = json.loads(report.read_text())["cases"]
                        self.assertEqual(evidence["status"], "passed")
                        save_evidence(report, catalog_path, f"python-2.{minor}-{route}-{case_id}-success")

    def test_cryptographic_length_readback_rejects_a_wrong_value(self):
        attribute = (0x42002A, 2, 256)
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language in {"rust", "python"}:
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    with self.subTest(language=language, minor=minor, route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.owned_key_exchange(
                            language, minor, "test-attr-cryptographic-length", 11,
                            attribute=attribute, invalid=True, route=route, normative=True,
                        )

    def test_usage_allocation_checks_returned_identifier(self):
        for language, available in installed_validators():
            if language not in {"c", "java"}:
                continue
            for minor in (0, 1):
                for route in ("generic-ttlv", "typed-protocol", "fluent"):
                    for invalid in (False, True):
                        with self.subTest(language=language, minor=minor, route=route, invalid=invalid):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, "test-op-get-usage-allocation", 17,
                                invalid=invalid, route=route, normative=True,
                            )

    def test_query_operations_and_message_envelopes_across_api_levels(self):
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in ("generic-ttlv", "typed-protocol", "fluent", "high-level"):
                    for variant in ("valid", "missing-operations", "wrong-version"):
                        with self.subTest(language=language, minor=minor, route=route, variant=variant):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.query_operations(language, minor, route=route, invalid=variant == "missing-operations",
                                                  wrong_version=variant == "wrong-version")

    def test_query_fields_require_the_selected_structure(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent", "high-level")
            for minor in (0, 1):
                for route in routes:
                    for invalid in (False, True):
                        with self.subTest(language=language, minor=minor, route=route, invalid=invalid):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.query_operations(language, minor, fields=True, invalid=invalid, route=route)

    def test_generic_c_query_retains_failure_without_operation(self):
        validators = dict(installed_validators())
        if not validators.get("c"):
            self.skipTest("Installed C validator required")
        for minor in (0, 1):
            with self.subTest(minor=minor):
                self.query_operations("c", minor, fields=True, operation_omitted=True)

    def query_operations(self, language, minor, *, fields=False, invalid=False, route="generic-ttlv",
                         operation_omitted=False, wrong_version=False):
        with tempfile.TemporaryDirectory(prefix="kmipkit-query-operations-") as dirname:
            work = Path(dirname)
            catalog = version_catalog(f"2.{minor}")
            query = next(case for case in catalog["test_cases"] if case["case_id"] == "test-op-query")
            cases = list(query_cases(f"2.{minor}", query)) if fields else [query]
            if operation_omitted:
                cases = [case for case in cases if case["case_id"] == "test-query-rng-parameters"]
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(with_cases(catalog, cases)))
            members = {
                3: wire_item(0x42012D, 7, b"controlled-server"),
                5: wire_item(0x4200A5, 7, b"org.kmipkit.fixture"),
                8: number(0x4200DA, 5, 1),
                9: number(0x4200E0, 5, 1),
                10: number(0x4200EC, 5, 1),
                11: wire_item(0x4200EF, 6, struct.pack(">Q", 1)),
            }
            failed = invalid or operation_omitted or wrong_version
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(10)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection)]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        expected_functions = {
                            int(case["requires"].get("query_function", 1)): case for case in cases
                        }
                        for _ in cases:
                            raw, _ = self.accept_request(listener, process, "Query")
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as peer:
                                request = only(read_message(peer), 0x420078, 1)
                                header = only(request, 0x420077, 1)
                                self.assertEqual(only(header, 0x420069, 1), parse_items(version(minor))[0][2])
                                self.assertEqual(only(header, 0x42000D, 2), struct.pack(">I", 1))
                                batch = only(request, 0x42000F, 1)
                                self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", 0x18))
                                payload = only(batch, 0x420079, 1)
                                if fields:
                                    function = int.from_bytes(only(payload, 0x420074, 5), "big")
                                    self.assertEqual(len(payload), 1)
                                    self.assertIn(function, expected_functions)
                                    case = expected_functions.pop(function)
                                    target = int(case["requires"]["query_result_tag"])
                                    field = (wire_item(target, 7, b"wrong-type") if invalid
                                             else structure(target, members[function]))
                                    returned = field + structure(0x42015F)
                                else:
                                    functions = (1,)
                                    if route != "generic-ttlv":
                                        functions = {"rust": (1, 2, 11), "python": (1, 2)}.get(language, (1,))
                                    self.assertEqual(payload, [(0x420074, 5, struct.pack(">I", fn)) for fn in functions])
                                    returned = b"" if invalid else number(0x42005C, 5, 1) + number(0x42005C, 5, 0x18)
                                    if 2 in functions:
                                        returned += number(0x420057, 5, 2)
                                    if 11 in functions:
                                        returned += structure(0x4200F7, members[11])
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch if tag == 0x420093]
                                if operation_omitted:
                                    result_fields = [number(0x42007F, 5, 1), number(0x42007E, 5, 4)]
                                else:
                                    result_fields = [number(0x42005C, 5, 0x18), *batch_ids,
                                                     number(0x42007F, 5, 0), structure(0x42007C, returned)]
                                peer.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(1 - minor if wrong_version else minor), wire_item(0x420092, 9, bytes(8)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, *result_fields),
                                ))
                        _, stderr = process.communicate(timeout=15)
                        self.assertEqual(process.returncode != 0, failed,
                                         stderr.decode(errors="replace"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual({result["case_id"] for result in results}, {case["case_id"] for case in cases})
            for result in results:
                self.assertEqual(result["status"], "failed" if failed else "passed")
                if operation_omitted:
                    self.assertEqual((result["result_status_code"], result["result_reason_code"]), (1, 4))
                elif not failed:
                    self.assertEqual(result["result_status_code"], 0)
                    if route == "high-level":
                        self.assertEqual(result["actual_api_level"], route)
            if not failed:
                label = "query-fields" if fields else "query-operations"
                save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{label}")

    def test_discover_versions_checks_the_explicit_offer(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent", "high-level")
            for minor in (0, 1):
                for route in routes:
                    for valid in (True, False):
                        with self.subTest(language=language, minor=minor, route=route, valid=valid):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.header_fixture_exchange(language, minor, route, valid)

    def test_attestation_nonce_checks_response_header(self):
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in ("generic-ttlv", "typed-protocol", "fluent", "high-level"):
                    for variant in ("valid", "absent", "wrong-type"):
                        with self.subTest(language=language, minor=minor, route=route, variant=variant):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.header_fixture_exchange(language, minor, route, variant == "valid", nonce=variant)

    def test_query_credential_is_sent_and_rejection_is_preserved(self):
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in ("generic-ttlv", "typed-protocol", "fluent", "high-level"):
                    for supported in (True, False):
                        with self.subTest(language=language, minor=minor, route=route, supported=supported):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.header_fixture_exchange(language, minor, route, True,
                                                         credential="accepted" if supported else "unsupported")

    def header_fixture_exchange(self, language, minor, route, valid, *, nonce=None, credential=None):
        with tempfile.TemporaryDirectory(prefix="kmipkit-typed-header-") as dirname:
            work = Path(dirname)
            catalog = version_catalog(f"2.{minor}")
            source_id = "test-op-query" if (nonce or credential) else "test-op-discover-versions"
            case = next(case for case in catalog["test_cases"] if case["case_id"] == source_id)
            if nonce:
                case = nonce_case(f"2.{minor}", case)
            if credential:
                case = credential_case(f"2.{minor}", case)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(with_cases(catalog, [case])))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled",
                                                      "version": "1"}, "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(10)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                if credential:
                    config["authentication"] = {"username_password": {
                        "username_env": "KMIPKIT_INTEROP_TEST_USERNAME",
                        "password_env": "KMIPKIT_INTEROP_TEST_PASSWORD",
                    }}
                    env["KMIPKIT_INTEROP_TEST_USERNAME"] = "public-fixture-user"
                    env["KMIPKIT_INTEROP_TEST_PASSWORD"] = "public-fixture-input"
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection)]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        raw, _ = self.accept_request(listener, process, case["operation"])
                        raw.settimeout(5)
                        with raw, tls.wrap_socket(raw, server_side=True) as peer:
                            request = only(read_message(peer), 0x420078, 1)
                            header = only(request, 0x420077, 1)
                            self.assertEqual(only(header, 0x420069, 1), parse_items(version(minor))[0][2])
                            batch = only(request, 0x42000F, 1)
                            operation = 0x18 if (nonce or credential) else 0x1E
                            self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", operation))
                            extra_header = []
                            if nonce:
                                self.assertEqual(only(header, 0x4200D3, 6), struct.pack(">Q", 1))
                                self.assertEqual(only(batch, 0x420079, 1), parse_items(number(0x420074, 5, 7)))
                                if nonce != "absent":
                                    extra_header.append(structure(
                                        0x4200C8,
                                        wire_item(0x4200C9, 8, b"nonce-id"),
                                        wire_item(0x4200CA, 8 if valid else 7, b"nonce-value"),
                                    ))
                                payload = number(0x4200C7, 5, 1)
                            elif credential:
                                authentication = only(header, 0x42000C, 1)
                                body = only(authentication, 0x420023, 1)
                                self.assertTrue(only(body, 0x420024, 5) == struct.pack(">I", 1))
                                values = only(body, 0x420025, 1)
                                self.assertTrue(only(values, 0x420099, 7) == b"public-fixture-user")
                                self.assertTrue(only(values, 0x4200A1, 7) == b"public-fixture-input")
                                self.assertEqual(only(batch, 0x420079, 1), parse_items(number(0x420074, 5, 1)))
                                payload = number(0x42005C, 5, 0x18)
                            else:
                                self.assertEqual(only(batch, 0x420079, 1), parse_items(version(minor)))
                                payload = version(minor if valid else 1 - minor)
                            batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch if tag == 0x420093]
                            result = ([number(0x42007F, 5, 1), number(0x42007E, 5, 5)]
                                      if credential == "unsupported"
                                      else [number(0x42007F, 5, 0), structure(0x42007C, payload)])
                            peer.sendall(structure(
                                0x42007B,
                                structure(0x42007A, version(minor), wire_item(0x420092, 9, bytes(8)),
                                          *extra_header, number(0x42000D, 2, 1)),
                                structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                          *result),
                            ))
                        _, stderr = process.communicate(timeout=15)
                        self.assertEqual(process.returncode == 0, valid, stderr.decode(errors="replace"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            report_text = report.read_text()
            observed, = json.loads(report_text)["cases"]
            if credential:
                self.assertNotIn("public-fixture-user", report_text)
                self.assertNotIn("public-fixture-input", report_text)
            if credential == "unsupported":
                self.assertEqual(observed["status"], "server_unsupported")
                self.assertEqual((observed["result_status_code"], observed["result_reason_code"]), (1, 5))
                if route == "high-level":
                    self.assertEqual(observed["actual_api_level"], route)
                save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-credential-unsupported")
                return
            self.assertEqual(observed["status"], "passed" if valid else "failed")
            if valid or nonce == "absent":
                self.assertEqual(observed["result_status_code"], 0)
                if route == "high-level":
                    self.assertEqual(observed["actual_api_level"], route)
            if valid:
                fixture = "attestation-nonce" if nonce else "credential" if credential else "discover-versions"
                save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{fixture}")

    def test_authenticated_encryption_round_trip_and_invalid_tag(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language == "rust":
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    with self.subTest(language=language, minor=minor, route=route):
                        if not available:
                            self.skipTest(f"Installed {language} validator required")
                        self.authenticated_encryption(language, minor, route)

    def authenticated_encryption(self, language, minor, route):
        identifier = wire_item(0x420094, 7, b"gcm-fixture-key")
        plaintext, ciphertext = b"A" * 16, b"C" * 16
        auth_tag = b"T" * 16
        with tempfile.TemporaryDirectory(prefix="kmipkit-gcm-") as dirname:
            work = Path(dirname)
            catalog = version_catalog(f"2.{minor}")
            by_id = {case["case_id"]: case for case in catalog["test_cases"]}
            cases = list(authenticated_encryption_cases(f"2.{minor}", by_id))
            selection = work / "catalog.json"
            selection.write_text(json.dumps(with_cases(catalog, cases)))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(8)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(selection), "--connection", str(connection)]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        for case in cases:
                            decrypt = case["operation"] == "Decrypt"
                            invalid = case["requires"].get("expected_status") == "OperationFailed"
                            for operation in (1, 0x12, 0x1F, *((0x20,) if decrypt else ()), 0x13, 0x14):
                                raw, _ = self.accept_request(listener, process, f"AES-GCM operation {operation}")
                                raw.settimeout(5)
                                with raw, tls.wrap_socket(raw, server_side=True) as peer:
                                    batch = only(only(read_message(peer), 0x420078, 1), 0x42000F, 1)
                                    self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", operation))
                                    request = only(batch, 0x420079, 1)
                                    fields = [identifier]
                                    if operation == 1:
                                        attributes = only(request, 0x420125, 1)
                                        self.assertEqual(only(attributes, 0x420028, 5), struct.pack(">I", 3))
                                        self.assertIn(only(attributes, 0x42002A, 2),
                                                      (struct.pack(">I", 128), struct.pack(">I", 256)))
                                        fields.insert(0, number(0x420057, 5, 2))
                                    else:
                                        self.assertEqual(only(request, 0x420094, 7), b"gcm-fixture-key")
                                    if operation in (0x1F, 0x20):
                                        params = only(request, 0x42002B, 1)
                                        self.assertEqual(only(params, 0x420011, 5), struct.pack(">I", 9))
                                        self.assertEqual(only(params, 0x4200CD, 2), struct.pack(">I", 96))
                                        self.assertEqual(only(params, 0x4200CE, 2), struct.pack(">I", 16))
                                        self.assertEqual(only(request, 0x42003D, 8), bytes(12))
                                        self.assertEqual(only(request, 0x4200FE, 8), b"kmipkit authenticated data")
                                        self.assertEqual(only(request, 0x4200C2, 8), ciphertext if operation == 0x20 else plaintext)
                                        if operation == 0x20:
                                            sent = bytes([auth_tag[0] ^ 1]) + auth_tag[1:] if invalid else auth_tag
                                            self.assertEqual(only(request, 0x4200FF, 8), sent)
                                            fields.append(wire_item(0x4200C2, 8, plaintext))
                                        else:
                                            fields.extend((wire_item(0x4200C2, 8, ciphertext), wire_item(0x4200FF, 8, auth_tag)))
                                    ids = [wire_item(tag, kind, value) for tag, kind, value in batch if tag == 0x420093]
                                    result = ([number(0x42007F, 5, 1), number(0x42007E, 5, 10)]
                                              if operation == 0x20 and invalid else
                                              [number(0x42007F, 5, 0), structure(0x42007C, *fields)])
                                    peer.sendall(structure(
                                        0x42007B,
                                        structure(0x42007A, version(minor), wire_item(0x420092, 9, bytes(8)),
                                                  number(0x42000D, 2, 1)),
                                        structure(0x42000F, number(0x42005C, 5, operation), *ids, *result),
                                    ))
                        _, stderr = process.communicate(timeout=12)
                        self.assertEqual(process.returncode, 0, stderr.decode(errors="replace"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual(len(results), len(cases))
            for result, case in zip(results, cases):
                self.assertEqual(result["case_id"], case["case_id"])
                self.assertEqual(result["status"], "passed")
                invalid = case["requires"].get("expected_status") == "OperationFailed"
                self.assertEqual(result["result_status_code"], 1 if invalid else 0)
                if invalid:
                    self.assertEqual(result["result_reason_code"], 10)
                if route == "high-level":
                    self.assertEqual(result["actual_api_level"], route)
            save_evidence(report, selection, f"{language}-2.{minor}-{route}-authenticated-encryption")

    def test_transparent_registration_sends_each_key_structure(self):
        for language, available in installed_validators():
            routes = ["generic-ttlv", "typed-protocol", "fluent"]
            if language == "rust":
                routes.append("high-level")
            for minor in (0, 1):
                for route in routes:
                    for supported in (True, False):
                        with self.subTest(language=language, minor=minor, route=route, supported=supported):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.transparent_registration(language, minor, route, supported)

    def test_registered_attribute_checks_exact_readback_and_cleans_up_on_rejection(self):
        for language, available in installed_validators():
            routes = ["generic-ttlv", "typed-protocol", "fluent"]
            if language == "rust":
                routes.append("high-level")
            for minor in (0, 1):
                for route in routes:
                    for variant in ("valid", "wrong-value", "missing", "unsupported"):
                        with self.subTest(language=language, minor=minor, route=route, variant=variant):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.transparent_registration(language, minor, route, variant != "unsupported", variant)

    def transparent_registration(self, language, minor, route, supported, attribute_variant=None):
        with tempfile.TemporaryDirectory(prefix="kmipkit-transparent-register-") as dirname:
            work = Path(dirname)
            protocol = f"2.{minor}"
            catalog = version_catalog(protocol)
            base = next(case for case in catalog["test_cases"] if case["case_id"] == "test-op-register")
            cases = [attribute_exchange(ROOT, protocol, base)] if attribute_variant else list(
                transparent_registration_cases(ROOT, protocol, base)
            )
            selection = work / "catalog.json"
            selection.write_text(json.dumps(with_cases(catalog, cases)))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled",
                                                      "version": "1"}, "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(10)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(selection), "--connection", str(connection)]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    def receive(stage, check):
                        raw, _ = self.accept_request(listener, process, stage)
                        raw.settimeout(5)
                        with raw, tls.wrap_socket(raw, server_side=True) as peer:
                            request = only(read_message(peer), 0x420078, 1)
                            header = only(request, 0x420077, 1)
                            self.assertEqual(only(header, 0x420069, 1), parse_items(version(minor))[0][2])
                            batch = only(request, 0x42000F, 1)
                            operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                            result = check(operation, only(batch, 0x420079, 1))
                            ids = [wire_item(tag, kind, value) for tag, kind, value in batch if tag == 0x420093]
                            peer.sendall(structure(
                                0x42007B,
                                structure(0x42007A, version(minor), wire_item(0x420092, 9, bytes(8)),
                                          number(0x42000D, 2, 1)),
                                structure(0x42000F, number(0x42005C, 5, operation), *ids, *result),
                            ))
                            return operation

                    def expect_register(operation, request):
                        self.assertEqual(operation, 3)
                        self.assertEqual(request, expected)
                        if not supported:
                            return number(0x42007F, 5, 1), number(0x42007E, 5, 5)
                        return number(0x42007F, 5, 0), structure(0x42007C, wire_item(0x420094, 7, identifier))

                    def expect_readback(operation, request):
                        self.assertEqual(operation, 0x0b)
                        self.assertEqual(only(request, 0x420094, 7), identifier)
                        reference = only(request, 0x42013b, 1)
                        vendor = fields["attribute_vendor_identification"].encode()
                        name = fields["attribute_reference_name"].encode()
                        self.assertEqual(only(reference, 0x42009d, 7), vendor)
                        self.assertEqual(only(reference, 0x42000a, 7), name)
                        value = fields["register_attribute_value"].encode()
                        if attribute_variant == "wrong-value":
                            value = b"another value"
                        attrs = [] if attribute_variant == "missing" else [
                            structure(0x420125, structure(
                                0x420008, wire_item(0x42009d, 7, vendor), wire_item(0x42000a, 7, name),
                                wire_item(0x42000b, 7, value),
                            )),
                        ]
                        return number(0x42007f, 5, 0), structure(
                            0x42007c, wire_item(0x420094, 7, identifier), *attrs,
                        )

                    def expect_cleanup(operation, request):
                        self.assertIn(operation, (0x13, 0x14))
                        self.assertEqual(only(request, 0x420094, 7), identifier)
                        return number(0x42007F, 5, 0), structure(0x42007C, wire_item(0x420094, 7, identifier))

                    try:
                        for case in cases:
                            fields = case["requires"]
                            expected = parse_items(number(0x420057, 5, int(fields["register_object_type"])))
                            expected += parse_items(bytes.fromhex(fields["register_attributes_ttlv"]))
                            expected += parse_items(bytes.fromhex(fields["register_object_ttlv"]))
                            identifier = case["case_id"].encode("ascii")
                            receive(case["case_id"], expect_register)
                            if supported:
                                if attribute_variant:
                                    receive("Get Attributes for the registered fixture", expect_readback)
                                stage = receive("Destroy the registered fixture", expect_cleanup)
                                if stage == 0x13:
                                    self.assertEqual(receive("Destroy the revoked fixture", expect_cleanup), 0x14)
                        _, stderr = process.communicate(timeout=20)
                        invalid_attribute = attribute_variant in {"wrong-value", "missing"}
                        self.assertEqual(process.returncode != 0, invalid_attribute, stderr.decode(errors="replace"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            observations = json.loads(report.read_text())["cases"]
            self.assertEqual({result["case_id"] for result in observations}, {case["case_id"] for case in cases})
            for result in observations:
                expected_status = "server_unsupported" if not supported else "failed" if invalid_attribute else "passed"
                self.assertEqual(result["status"], expected_status)
                self.assertEqual(result["result_status_code"], 0 if supported else 1)
                if not supported:
                    self.assertEqual(result["result_reason_code"], 5)
                if route == "high-level":
                    self.assertEqual(result["actual_api_level"], route)
            suffix = "" if supported else "-unsupported"
            label = f"attribute-register-{attribute_variant}" if attribute_variant else f"transparent-register{suffix}"
            save_evidence(report, selection, f"{language}-{protocol}-{route}-{label}")

    def test_key_block_get_checks_wrapping_and_transparent_material(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol")
            routes += ("fluent",)
            if language == "rust":
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    for invalid in (False, True):
                        with self.subTest(language=language, minor=minor, route=route, invalid=invalid):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.key_block_get(language, minor, route, invalid)

    def key_block_get(self, language, minor, route, invalid):
        target_id = b"target-key-block-fixture"
        wrapping_id = b"wrapping-key-block-fixture"
        private_id = b"private-key-block-fixture"
        public_id = b"public-key-block-fixture"
        with tempfile.TemporaryDirectory(prefix="kmipkit-key-block-") as dirname:
            work = Path(dirname)
            catalog = version_catalog(f"2.{minor}")
            base = next(case for case in catalog["test_cases"] if case["case_id"] == "test-op-get")
            cases = [*key_block_cases(f"2.{minor}", base), *asymmetric_key_cases(f"2.{minor}", base)]
            selection = work / "catalog.json"
            selection.write_text(json.dumps(with_cases(catalog, cases)))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled", "version": "1"},
                                           "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(7)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(selection), "--connection", str(connection)]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    def receive(stage, expect, build_payload):
                        raw, _ = self.accept_request(listener, process, stage)
                        raw.settimeout(5)
                        with raw, tls.wrap_socket(raw, server_side=True) as peer:
                            batch = only(only(read_message(peer), 0x420078, 1), 0x42000F, 1)
                            operation = int.from_bytes(only(batch, 0x42005C, 5), "big")
                            self.assertIn(operation, expect)
                            request = only(batch, 0x420079, 1)
                            payload = build_payload(operation, request)
                            ids = [wire_item(tag, kind, value) for tag, kind, value in batch if tag == 0x420093]
                            peer.sendall(structure(
                                0x42007B,
                                structure(0x42007A, version(minor), wire_item(0x420092, 9, bytes(8)),
                                          number(0x42000D, 2, 1)),
                                structure(0x42000F, number(0x42005C, 5, operation), *ids,
                                          number(0x42007F, 5, 0), structure(0x42007C, *payload)),
                            ))

                    def create_payload(request, key, usage_mask):
                        self.assertEqual(only(request, 0x420057, 5), struct.pack(">I", 2))
                        attributes = only(request, 0x420125, 1)
                        self.assertEqual(only(attributes, 0x420028, 5), struct.pack(">I", 3))
                        self.assertEqual(only(attributes, 0x42002A, 2), struct.pack(">I", 256))
                        self.assertEqual(only(attributes, 0x42002C, 2), struct.pack(">I", usage_mask))
                        self.assertEqual(only(attributes, 0x420122, 6), struct.pack(">Q", 1))
                        return number(0x420057, 5, 2), wire_item(0x420094, 7, key)

                    def activate_payload(request):
                        self.assertEqual(only(request, 0x420094, 7), wrapping_id)
                        return (wire_item(0x420094, 7, wrapping_id),)

                    def get_payload(request, wrapped):
                        self.assertEqual(only(request, 0x420094, 7), target_id)
                        encoding = number(0x4200A3, 5, 1)
                        wrapping_method = number(0x42009E, 5, 1)
                        wrapping = []
                        if wrapped:
                            self.assertFalse(any(tag == 0x420042 for tag, _, _ in request))
                            spec = only(request, 0x420047, 1)
                            self.assertEqual(only(spec, 0x42009E, 5), struct.pack(">I", 1))
                            self.assertEqual(only(spec, 0x4200A3, 5), struct.pack(">I", 1))
                            key_info = only(spec, 0x420036, 1)
                            self.assertEqual(only(key_info, 0x420094, 7), wrapping_id)
                            parameters = only(key_info, 0x42002B, 1)
                            self.assertEqual(only(parameters, 0x420011, 5), struct.pack(">I", 12))
                            value = wire_item(0x420045, 8, bytes(40))
                            wrapper = b"foreign-key-block-fixture" if invalid else wrapping_id
                            wrapping = [structure(0x420046, wrapping_method,
                                                  structure(0x420036, wire_item(0x420094, 7, wrapper)), encoding)]
                        else:
                            self.assertEqual(only(request, 0x420042, 5), struct.pack(">I", 7))
                            self.assertFalse(any(tag == 0x420047 for tag, _, _ in request))
                            value = structure(0x420045, structure(0x420043, wire_item(0x42003F, 8, bytes(31 if invalid else 32))))
                        block = structure(0x420040, number(0x420042, 5, 7), value, number(0x420028, 5, 3),
                                          number(0x42002A, 2, 256), *wrapping)
                        return number(0x420057, 5, 2), wire_item(0x420094, 7, target_id), structure(0x42008F, block)

                    def pair_payload(request, format_code):
                        ec = format_code in {20, 21}
                        common = only(request, 0x420126, 1)
                        self.assertEqual(only(common, 0x420028, 5), struct.pack(">I", 26 if ec else 4))
                        self.assertEqual(only(common, 0x42002A, 2), struct.pack(">I", 256 if ec else 2048))
                        if ec:
                            domain = only(common, 0x420029, 1)
                            self.assertEqual(only(domain, 0x420075, 5), struct.pack(">I", 7))
                        for tag, usage in ((0x420127, 1), (0x420128, 2)):
                            attributes = only(request, tag, 1)
                            self.assertEqual(only(attributes, 0x42002C, 2), struct.pack(">I", usage))
                            self.assertEqual(only(attributes, 0x420122, 6), struct.pack(">Q", 1))
                        return wire_item(0x420066, 7, private_id), wire_item(0x42006F, 7, public_id)

                    def asymmetric_payload(request, format_code):
                        ec = format_code in {20, 21}
                        public = format_code in {11, 21}
                        key_id = public_id if public else private_id
                        self.assertEqual(only(request, 0x420094, 7), key_id)
                        self.assertEqual(only(request, 0x420042, 5), struct.pack(">I", format_code))
                        if ec:
                            component = (wire_item(0x420072, 8, b"\x04" + bytes(64)) if public
                                         else wire_item(0x42002E, 4, bytes(31) + b"\x01"))
                            fields = [number(0x420075, 5, 10 if invalid else 7), component]
                        else:
                            exponent = wire_item(0x42006C if public else 0x420063, 4, bytes(7) + b"\x03")
                            fields = [wire_item(0x420052, 4, b"\x01" + bytes(247 if invalid else 255)), exponent]
                            if not public:
                                fields.append(wire_item(0x42006C, 4, bytes(7) + b"\x03"))
                        value = structure(0x420045, structure(0x420043, *fields))
                        block = structure(0x420040, number(0x420042, 5, format_code), value,
                                          number(0x420028, 5, 14 if ec else 4),
                                          number(0x42002A, 2, 256 if ec else 2048))
                        return (number(0x420057, 5, 3 if public else 4),
                                wire_item(0x420094, 7, key_id),
                                structure(0x42006D if public else 0x420064, block))

                    def clean_payload(operation, request, outstanding, revoke_pending):
                        key = only(request, 0x420094, 7)
                        self.assertIn(key, outstanding)
                        if operation == 0x14:
                            self.assertNotIn(key, revoke_pending)
                            outstanding.remove(key)
                        else:
                            revoke_pending.discard(key)
                        return (wire_item(0x420094, 7, key),)

                    try:
                        for case in cases:
                            requires = case["requires"]
                            if "key_material_format" in requires:
                                format_code = int(requires["key_material_format"])
                                receive("Create Key Pair", {2}, lambda _, request: pair_payload(request, format_code))
                                receive("Get", {0x0A}, lambda _, request: asymmetric_payload(request, format_code))
                                outstanding, revoke_pending = {private_id, public_id}, set()
                            else:
                                wrapped = requires["key_block_shape"] == "wrapped"
                                receive("Create data key", {1}, lambda _, request: create_payload(request, target_id, 12))
                                if wrapped:
                                    receive("Create wrapping key", {1}, lambda _, request: create_payload(request, wrapping_id, 48))
                                    receive("Activate wrapping key", {0x12}, lambda _, request: activate_payload(request))
                                receive("Get", {0x0A}, lambda _, request: get_payload(request, wrapped))
                                outstanding = {target_id, wrapping_id} if wrapped else {target_id}
                                revoke_pending = {wrapping_id} if wrapped else set()
                            # Older teardown helpers also revoke the pre-active fixture before destroying it.
                            for _ in range(2 * len(outstanding)):
                                if not outstanding:
                                    break
                                receive("Clean up", {0x13, 0x14},
                                        lambda operation, request: clean_payload(operation, request, outstanding, revoke_pending))
                            self.assertFalse(outstanding)
                        _, stderr = process.communicate(timeout=12)
                        self.assertEqual(process.returncode != 0, invalid, stderr.decode(errors="replace"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual({case["case_id"] for case in cases}, {result["case_id"] for result in results})
            for result in results:
                self.assertEqual(result["status"], "failed" if invalid else "passed")
                if not invalid and route == "high-level":
                    self.assertEqual(result["actual_api_level"], route)
            if not invalid:
                save_evidence(report, selection, f"{language}-2.{minor}-{route}-key-block")

    def test_obtain_lease_validates_result_and_cleans_up(self):
        routes = {
            "rust": ("generic-ttlv", "typed-protocol", "fluent", "high-level"),
            "c": ("generic-ttlv", "typed-protocol", "fluent"),
            "java": ("generic-ttlv", "typed-protocol", "fluent"),
            "python": ("generic-ttlv", "typed-protocol", "fluent"),
        }
        for language, available in installed_validators():
            for minor in (0, 1):
                for route in routes[language]:
                    for verdict in ("passed", "failed", "server_unsupported"):
                        with self.subTest(language=language, minor=minor, route=route, verdict=verdict):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.owned_key_exchange(
                                language, minor, "test-op-obtain-lease", 16,
                                invalid=verdict == "failed", unsupported=verdict == "server_unsupported",
                                route=route, normative=True,
                                revoke_after_target=(language == "rust" and route != "generic-ttlv"),
                            )

    def test_single_and_multipart_hash_across_api_levels(self):
        for language, available in installed_validators():
            routes = ("typed-protocol", "fluent", "generic-ttlv")
            if language == "rust":
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    for invalid in (False, True):
                        with self.subTest(language=language, minor=minor, route=route, invalid=invalid):
                            if not available:
                                self.skipTest(f"Installed {language} validator required")
                            self.hash_exchange(language, minor, route, invalid)

    def test_rng_retrieve_and_seed_validate_response_limits_across_api_levels(self):
        for language, available in installed_validators():
            routes = ("generic-ttlv", "typed-protocol", "fluent")
            if language in {"rust", "c"}:
                routes += ("high-level",)
            for minor in (0, 1):
                for route in routes:
                    for case_id in (
                        "test-op-rng-retrieve", "test-crypto-rng-retrieve-rng-32",
                        "test-op-rng-seed", "test-crypto-rng-seed-rng-32",
                    ):
                        invalid_cases = (False, True) if route == "generic-ttlv" else (False,)
                        for invalid in invalid_cases:
                            with self.subTest(language=language, minor=minor, route=route,
                                              case_id=case_id, invalid=invalid):
                                if not available:
                                    self.skipTest(f"Installed {language} validator required")
                                self.rng_exchange(language, minor, route, case_id, invalid)

    def rng_exchange(self, language, minor, route, case_id, invalid):
        retrieve = "rng-retrieve" in case_id
        operation = 0x25 if retrieve else 0x26
        seed = bytes(32) if language == "python" and route != "generic-ttlv" else b"A" * 32
        with tempfile.TemporaryDirectory(prefix="kmipkit-rng-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            case = next(case for case in catalog["test_cases"] if case["case_id"] == case_id)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(with_cases(catalog, [case])))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled",
                                                       "version": "1"}, "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=PKI / "client-cert.pem")
            tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(10)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection)]
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        raw, _ = self.accept_request(listener, process, case_id)
                        raw.settimeout(5)
                        try:
                            peer_context = tls.wrap_socket(raw, server_side=True)
                        except ssl.SSLError as error:
                            stdout, stderr = process.communicate(timeout=5)
                            self.fail(f"{case_id} TLS failed: {error}. "
                                      f"{(stdout + stderr).decode(errors='replace')}")
                        with raw, peer_context as peer:
                            request = only(read_message(peer), 0x420078, 1)
                            batch = only(request, 0x42000F, 1)
                            self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", operation))
                            payload = only(batch, 0x420079, 1)
                            if retrieve:
                                self.assertEqual(only(payload, 0x4200C4, 2), struct.pack(">i", 32))
                                returned = (wire_item(0x4200C2, 8, bytes(31)) if invalid else wire_item(0x4200C2, 8, bytes(32)))
                            else:
                                self.assertEqual(only(payload, 0x4200C2, 8), seed)
                                returned = (number(0x4200C4, 2, 33) if invalid else number(0x4200C4, 2, 32))
                            batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                         if tag == 0x420093]
                            peer.sendall(structure(
                                0x42007B,
                                structure(0x42007A, version(minor), wire_item(0x420092, 9, bytes(8)),
                                          number(0x42000D, 2, 1)),
                                structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                          number(0x42007F, 5, 0), structure(0x42007C, returned)),
                            ))
                        _, stderr = process.communicate(timeout=10)
                        self.assertEqual(process.returncode != 0, invalid, stderr.decode(errors="replace"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            result, = json.loads(report.read_text())["cases"]
            self.assertEqual(result["status"], "failed" if invalid else "passed", result)
            if not invalid:
                self.assertEqual(result["result_status_code"], 0)
                save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-{case_id}")

    def hash_exchange(self, language, minor, route, invalid):
        correlation = b"validator-peer-correlation"
        multipart_id = "test-multipart-hash-sha256"
        case_ids = {"test-op-hash", "test-crypto-hash-sha_256-0",
                    "test-crypto-hash-sha_256-0-normative", multipart_id}

        def digest_for(data):
            digest = bytearray(hashlib.sha256(data).digest())
            if invalid:
                digest[-1] ^= 1
            return wire_item(0x4200C2, 8, digest)

        single = [(b"abc", b"", digest_for(b"abc"))]
        continuation = wire_item(0x4200D6, 8, correlation)
        multipart = [
            (b"KMIP ", wire_item(0x4200D7, 6, struct.pack(">Q", 1)), continuation),
            (b"Hash", continuation, b""),
            (b"!", continuation + wire_item(0x4200D8, 6, struct.pack(">Q", 1)), digest_for(b"KMIP Hash!")),
        ]
        with tempfile.TemporaryDirectory(prefix="kmipkit-hash-") as dirname:
            work = Path(dirname)
            catalog = normative_catalog(f"2.{minor}")
            cases = [case for case in catalog["test_cases"] if case["case_id"] in case_ids]
            self.assertEqual({case["case_id"] for case in cases}, case_ids)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(with_cases(catalog, cases)))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled", "version": "1"}, "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(10)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection)]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        for case in cases:
                            case_id = case["case_id"]
                            steps = multipart if case_id == multipart_id else single
                            for stage, (chunk, expected_framing, response_fields) in enumerate(steps, start=1):
                                raw, _ = self.accept_request(listener, process, f"{case_id}, Hash stage {stage}")
                                raw.settimeout(5)
                                with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                    request = only(read_message(channel), 0x420078, 1)
                                    batch = only(request, 0x42000F, 1)
                                    operation = only(batch, 0x42005C, 5)
                                    self.assertEqual(operation, struct.pack(">I", 0x27))
                                    payload = only(batch, 0x420079, 1)
                                    self.assertEqual(only(payload, 0x4200C2, 8), chunk)
                                    parameters = only(payload, 0x42002B, 1)
                                    self.assertEqual(only(parameters, 0x420038, 5), struct.pack(">I", 6))
                                    framing = [(tag, kind, value) for tag, kind, value in payload
                                               if tag in (0x4200D6, 0x4200D7, 0x4200D8)]
                                    self.assertCountEqual(framing, parse_items(expected_framing))
                                    batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                                 if tag == 0x420093]
                                    channel.sendall(structure(
                                        0x42007B,
                                        structure(0x42007A, version(minor),
                                                  wire_item(0x420092, 9, struct.pack(">Q", 1)),
                                                  number(0x42000D, 2, 1)),
                                        structure(0x42000F, wire_item(0x42005C, 5, operation), *batch_ids,
                                                  number(0x42007F, 5, 0), structure(0x42007C, response_fields)),
                                    ))
                        _, stderr = process.communicate(timeout=10)
                        self.assertEqual(process.returncode != 0, invalid, stderr.decode(errors="replace"))
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            results = json.loads(report.read_text())["cases"]
            self.assertEqual({result["case_id"] for result in results}, case_ids)
            for result in results:
                self.assertEqual(result["status"], "failed" if invalid else "passed", result)
                if not invalid:
                    self.assertEqual(result["result_status_code"], 0)
                    if route == "high-level":
                        self.assertEqual(result["actual_api_level"], route)
            if not invalid:
                save_evidence(report, catalog_path, f"{language}-2.{minor}-{route}-hash")

    def accept_request(self, listener, process, stage):
        try:
            return listener.accept()
        except TimeoutError as error:
            if process.poll() is not None:
                stdout, stderr = process.communicate()
                self.fail(f"{stage} did not reach the peer. Exit {process.returncode}: "
                          f"{(stdout + stderr).decode(errors='replace')}")
            raise AssertionError(f"{stage} did not reach the peer") from error

    def owned_key_exchange(self, language, minor, case_id, target, *, attribute=None, invalid=False,
                           missing_identifier_response=False,
                           unsupported=False, archive_rejected=False, route="generic-ttlv", normative=False,
                           revoke_after_target=False, expected_failed_status=False):
        tag, kind, value = attribute or (None, None, None)
        identifier = wire_item(0x420094, 7, b"owned-attribute-fixture")
        with tempfile.TemporaryDirectory(prefix="kmipkit-read-attributes-") as dirname:
            work = Path(dirname)
            if normative:
                catalog = normative_catalog(f"2.{minor}")
                cases = [case for case in catalog["test_cases"] if case["case_id"] == case_id]
                self.assertEqual(len(cases), 1)
                catalog = with_cases(catalog, cases)
                catalog_path = work / "catalog.json"
                catalog_path.write_text(json.dumps(catalog))
            else:
                catalog_path = INTEROP / "shared/catalog/kmipkit-1.0-test-catalog.json"
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled", "version": "1"}, "operations": {}}))
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            with socket.create_server(("127.0.0.1", 0)) as listener:
                listener.settimeout(5)
                connection = work / "connection.json"
                config = connection_config(minor, listener.getsockname()[1], incoming=False)
                config["api_level"] = route
                connection.write_text(json.dumps(config))
                command += ["--catalog", str(catalog_path), "--connection", str(connection), "--case", case_id]
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.verify_mode = ssl.CERT_REQUIRED
                tls.load_verify_locations(cafile=PKI / "client-cert.pem")
                tls.load_cert_chain(PKI / "server-cert.pem", PKI / "server-key.pem")
                with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        revokes_allocation_fixture = target == 17 and (
                            route == "generic-ttlv" or language not in {"c", "python"}
                        )
                        certificate_registration = (
                            language == "rust" and target == 11 and normative and
                            any(case_id == case["case_id"] and case.get("requires", {}).get("attribute") in {
                                "Certificate Length", "Certificate Type", "X.509 Certificate Identifier",
                                "X.509 Certificate Issuer", "X.509 Certificate Subject"
                            } for case in catalog.get("test_cases", []))
                        )
                        operations = (3, target, 20) if certificate_registration else (
                            (1, target, 19, 20)
                            if revokes_allocation_fixture or target == 18 or revoke_after_target
                            or (language == "rust" and route != "generic-ttlv" and target == 12)
                            else (1, target, 20)
                        )
                        if target == 9 and route == "generic-ttlv":
                            operations = (1, 18, target, 19, 20)
                        if target == 9 and language == "java":
                            operations = (1, 18, target, 19, 20)
                        if target == 9 and language == "rust" and route != "generic-ttlv":
                            operations = (1, target, 19, 20)
                        if target == 13:
                            if route == "generic-ttlv":
                                operations = ((1, 11, 13, 20) if invalid or missing_identifier_response
                                              else (1, 11, 13, 11, 20))
                            elif language == "c":
                                operations = (1, 13, -1)
                            elif language == "python":
                                operations = (1, 13, 20)
                            else:
                                operations = (1, 13, 19, 20)
                        if target == 49:
                            if route == "generic-ttlv":
                                operations = ((1, 11, 49, 20) if invalid or missing_identifier_response
                                              else (1, 11, 49, 11, 20))
                            elif language == "c":
                                operations = (1, 49, -1)
                            elif language == "python":
                                operations = (1, 49, 20)
                            else:
                                operations = (1, 49, 19, 20)
                        if target == 14:
                            if route == "generic-ttlv":
                                operations = ((1, 11, 14, 20) if invalid or missing_identifier_response
                                              else (1, 11, 14, 11, 20))
                            elif language == "c":
                                operations = (1, 13, 14, -1)
                            elif language == "python":
                                operations = (1, 14, 20)
                            else:
                                operations = (1, 14, 19, 20)
                        if target == 15 and route == "generic-ttlv":
                            operations = ((1, 11, 15, 20) if invalid or missing_identifier_response
                                          else (1, 11, 15, 11, 20))
                        elif target == 15 and language == "c":
                            operations = (1, 13, 15, -1)
                        elif target == 15 and language in {"rust", "java"}:
                            operations = (1, 15, 19, 20)
                        elif target == 15:
                            operations = (1, 15, 20)
                        if target == 18 and invalid and language == "c" and route != "generic-ttlv":
                            operations = (1, target, 20)
                        if target == 21:
                            operations = (1, 21, 20) if unsupported else (1, 21, 22, 20)
                        if target == 22:
                            operations = (1, 21, 20) if archive_rejected else (1, 21, target, 20)
                        if target in {11, 21, 22} and language == "rust" and route != "generic-ttlv":
                            operations = (*operations[:-1], 19, 20)
                        for operation_index, operation in enumerate(operations):
                            raw, _ = self.accept_request(listener, process, f"operation {operation}")
                            raw.settimeout(5)
                            with raw, tls.wrap_socket(raw, server_side=True) as channel:
                                request_items = read_message(channel)
                                request = only(request_items, 0x420078, 1)
                                if operation == -1:
                                    request_header = only(request, 0x420077, 1)
                                    requests = [item for tag, _, item in request if tag == 0x42000F]
                                    self.assertEqual(only(request_header, 0x42000D, 2),
                                                     struct.pack(">I", 2))
                                    self.assertEqual(
                                        [only(item, 0x42005C, 5) for item in requests],
                                        [struct.pack(">I", 19), struct.pack(">I", 20)],
                                    )
                                    responses = []
                                    for item in requests:
                                        target_operation = int.from_bytes(only(item, 0x42005C, 5), "big")
                                        item_payload = only(item, 0x420079, 1)
                                        self.assertEqual(only(item_payload, 0x420094, 7),
                                                         b"owned-attribute-fixture")
                                        item_ids = [repack_item((tag, kind, value)) for tag, kind, value in item
                                                    if tag == 0x420093]
                                        response_fields = [identifier]
                                        responses.append(structure(
                                            0x42000F, number(0x42005C, 5, target_operation), *item_ids,
                                            number(0x42007F, 5, 0), structure(0x42007C, *response_fields),
                                        ))
                                    channel.sendall(structure(
                                        0x42007B,
                                        structure(0x42007A, version(minor),
                                                  wire_item(0x420092, 9, struct.pack(">Q", 1)),
                                                  number(0x42000D, 2, len(responses))),
                                        *responses,
                                    ))
                                    continue
                                try:
                                    batch = only(request, 0x42000F, 1)
                                except ValueError as error:
                                    self.fail(f"Expected a Request Batch for {language} {route} operation {operation}: {request_items!r}")
                                self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", operation))
                                batch_ids = [wire_item(tag, kind, value) for tag, kind, value in batch
                                             if tag == 0x420093]
                                payload = only(batch, 0x420079, 1)
                                if operation == 1:
                                    attributes = only(payload, 0x420125, 1)
                                    self.assertEqual(only(attributes, 0x420028, 5), struct.pack(">I", 3))
                                    if not normative:
                                        self.assertIn(only(attributes, 0x42002A, 2),
                                                      (struct.pack(">I", 128), struct.pack(">I", 256)))
                                        usage_masks = [wire_item(attr_tag, attr_kind, attr_value)
                                                       for attr_tag, attr_kind, attr_value in attributes
                                                       if attr_tag == 0x42002C and attr_kind == 2]
                                        if route == "generic-ttlv":
                                            self.assertEqual(len(usage_masks), 1)
                                        for usage_mask in usage_masks:
                                            self.assertIn(usage_mask[8:12],
                                                          (struct.pack(">I", 4), struct.pack(">I", 12)))
                                        if kind == 7 and route == "generic-ttlv":
                                            self.assertEqual(only(attributes, tag, kind), value)
                                    created_algorithm = only(attributes, 0x420028, 5)
                                    created_length = only(attributes, 0x42002A, 2)
                                    fields = [number(0x420057, 5, 2), identifier]
                                    created_name = [repack_item(item) for item in attributes if item[0] == 0x420053]
                                elif operation == 3:
                                    self.assertEqual(only(payload, 0x420057, 5), struct.pack(">I", 1))
                                    fields = [number(0x420057, 5, 2), identifier]
                                elif operation == 13 and target == 15:
                                    self.assertEqual(only(payload, 0x420094, 7),
                                                     b"owned-attribute-fixture")
                                    new_attribute = only(payload, 0x42013D, 1)
                                    self.assertEqual(only(new_attribute, 0x4200FD, 7),
                                                     b"KMIPKit interoperability comment")
                                    fields = [identifier]
                                else:
                                    self.assertEqual(only(payload, 0x420094, 7), b"owned-attribute-fixture")
                                    fields = [identifier]
                                    if operation == 15 and target == 15:
                                        reference = (0x4200FD if route == "generic-ttlv" else
                                                     0x4200FC if language in {"rust", "java"} else
                                                     0x4200FD)
                                        self.assertEqual(only(payload, 0x42013B, 5),
                                                         struct.pack(">I", reference))
                                    if operation == target and invalid and target in {18, 21, 22}:
                                        fields = [wire_item(0x420094, 7, b"wrong-lifecycle-id")]
                                    if operation == target and invalid and target == 9:
                                        fields = [wire_item(0x420094, 7, b"wrong-check-id")]
                                    if operation == target and missing_identifier_response and target == 9:
                                        fields = []
                                    if operation == target and invalid and target == 13:
                                        fields = [wire_item(0x420094, 7, b"wrong-add-attribute-id")]
                                    if operation == target and missing_identifier_response and target == 13:
                                        fields = []
                                    if operation == target and invalid and target == 49:
                                        fields = [wire_item(0x420094, 7, b"wrong-set-attribute-id")]
                                    if operation == target and missing_identifier_response and target == 49:
                                        fields = []
                                    if operation == target and invalid and target == 14:
                                        fields = [wire_item(0x420094, 7, b"wrong-modify-attribute-id")]
                                    if operation == target and missing_identifier_response and target == 14:
                                        fields = []
                                    if operation == target and invalid and target == 15:
                                        fields = [wire_item(0x420094, 7, b"wrong-delete-attribute-id")]
                                    if operation == target and missing_identifier_response and target == 15:
                                        fields = []
                                    if operation == 17 and language in {"c", "java"}:
                                        count = 1 if language == "c" and route != "generic-ttlv" else 32
                                        self.assertEqual(only(payload, 0x420096, 3), struct.pack(">q", count))
                                        if invalid:
                                            fields = [wire_item(0x420094, 7, b"wrong-allocation-id")]
                                    if operation == 11:
                                        if target == 15:
                                            self.assertEqual(only(payload, 0x42013B, 5),
                                                             struct.pack(">I", 0x4200FD))
                                            if operation_index == 1:
                                                fields.append(structure(
                                                    0x420125,
                                                    wire_item(0x4200FD, 7,
                                                              b"kmipkit-attribute-fixture"),
                                                ))
                                        elif target in {13, 14, 49}:
                                            self.assertEqual(only(payload, 0x42013B, 5),
                                                             struct.pack(">I", 0x4200FC))
                                            fields = [identifier]
                                            if operation_index == 1:
                                                attributes = (() if target == 13 else (
                                                    wire_item(0x4200FC, 7, b"kmipkit-attribute-fixture"),
                                                ))
                                                fields.append(structure(0x420125, *attributes))
                                            else:
                                                fields.append(structure(
                                                    0x420125,
                                                    wire_item(0x4200FC, 7, b"kmipkit-changed-description"),
                                                ))
                                        elif case_id == "test-op-get-attributes":
                                            if route == "generic-ttlv":
                                                self.assertEqual(only(payload, 0x42013B, 5),
                                                                 struct.pack(">I", 0x42002A))
                                            fields.append(structure(
                                                0x420125,
                                                wire_item(0x420028, 5, created_algorithm),
                                                wire_item(0x42002A, 2, created_length),
                                                *created_name,
                                            ))
                                        else:
                                            self.assertEqual(only(payload, 0x42013B, 5), struct.pack(">I", tag))
                                            if kind in {1, 3, 4, 8, 11, 12, 13}:
                                                attribute = wire_item(tag, kind, value)
                                            elif kind == 9:
                                                attribute = wire_item(tag, kind, struct.pack(">q", value + int(invalid)))
                                            elif kind == 6:
                                                attribute = wire_item(tag, kind, struct.pack(">Q", value ^ int(invalid)))
                                            elif kind in {2, 5, 10}:
                                                attribute = number(tag, kind, value + int(invalid))
                                            else:
                                                attribute = wire_item(tag, kind, b"wrong value" if invalid else value)
                                            if tag == 0x420053 and "created_name" in locals():
                                                fields.append(structure(0x420125, *created_name))
                                            else:
                                                fields.append(structure(0x420125, attribute))
                                    if operation == 16:
                                        fields.extend((number(0x420049, 2 if invalid else 10, 60),
                                                       wire_item(0x420048, 9, struct.pack(">q", 1))))
                                    if operation == 12:
                                        references = (0x42002C,) if invalid and operation == target else (
                                            0x420028, 0x42002A, 0x420053
                                        )
                                        fields.extend(number(0x42013B, 5, reference)
                                                      for reference in references)
                                if operation == 22 and target == 21:
                                    self.assertEqual(only(payload, 0x420094, 7), b"owned-attribute-fixture")
                                reject = (operation == target and unsupported) or (operation == 21 and archive_rejected)
                                response = ([number(0x42007F, 5, 1), number(0x42007E, 5, 5)]
                                            if reject else
                                            [number(0x42007F, 5, 0), structure(0x42007C, *fields)])
                                channel.sendall(structure(
                                    0x42007B,
                                    structure(0x42007A, version(minor),
                                              wire_item(0x420092, 9, struct.pack(">Q", 1)),
                                              number(0x42000D, 2, 1)),
                                    structure(0x42000F, number(0x42005C, 5, operation), *batch_ids,
                                              *response),
                                ))
                        _, stderr = process.communicate(timeout=10)
                        expected_invalid = invalid or missing_identifier_response
                        if not unsupported and not archive_rejected:
                            if expected_failed_status:
                                result = json.loads(report.read_text())
                                self.assertEqual(result["cases"][0]["status"] == "failed", expected_invalid,
                                                 f"{stderr.decode(errors='replace')} {report.read_text()}")
                            else:
                                self.assertEqual(process.returncode != 0, expected_invalid,
                                                 f"{stderr.decode(errors='replace')} {report.read_text()}")
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.communicate(timeout=5)
            evidence, = json.loads(report.read_text())["cases"]
            self.assertEqual(evidence["case_id"], case_id)
            if archive_rejected:
                self.assertEqual(evidence["status"], "not_run")
                self.assertIsNone(evidence.get("result_status_code"))
                self.assertIsNone(evidence.get("result_reason_code"))
            elif unsupported:
                self.assertEqual(evidence["status"], "server_unsupported")
                self.assertEqual(evidence["result_status_code"], 1)
                self.assertEqual(evidence["result_reason_code"], 5)
                if route == "high-level":
                    self.assertEqual(evidence["actual_api_level"], route)
            else:
                self.assertEqual(evidence["status"], "failed" if expected_invalid else "passed")
            if normative and not expected_invalid:
                if route == "high-level":
                    if evidence["status"] == "passed":
                        self.assertEqual(evidence["actual_api_level"], route)
                save_evidence(report, catalog_path,
                              f"{language}-2.{minor}-{route}-{case_id}-{evidence['status']}")
            if not expected_invalid and not normative:
                result = "unsupported" if unsupported else "success"
                save_evidence(report, catalog_path,
                              f"{language}-2.{minor}-{route}-{case_id}-{result}")

    def exchange(self, language, minor, invalid, *, api="generic-ttlv"):
        protocol_version = f"2.{minor}"
        catalog = normative_catalog(protocol_version)
        cases = [case for case in catalog["test_cases"] if direction(case) == "server_to_client"
                 and (not invalid or case["operation"] == "Put")
                 and (api == "generic-ttlv" or case["operation"] in {"Notify", "Put"})]
        self.assertEqual(len(cases), 1 if invalid else 5 if api == "generic-ttlv" else 2)
        with tempfile.TemporaryDirectory(prefix="kmipkit-incoming-") as dirname:
            work = Path(dirname)
            catalog_path = work / "catalog.json"
            catalog_path.write_text(json.dumps(with_cases(catalog, cases)))
            connection = work / "connection.json"
            config = connection_config(minor, 1, incoming=True)
            config["api_level"] = api
            connection.write_text(json.dumps(config))
            profile = work / "profile.json"
            profile.write_text(json.dumps({"server": {"id": "controlled-fixture", "product": "controlled", "version": "1"}, "operations": {}}))
            ready = work / "ready"
            report = work / "results.json"
            command, env = self.command(language, profile, report)
            command += [
                "--catalog", str(catalog_path), "--connection", str(connection),
                "--listen", "127.0.0.1:0", "--listener-cert", str(PKI / "server-cert.pem"),
                "--listener-key", str(PKI / "server-key.pem"), "--listener-ready-file", str(ready),
            ]
            with subprocess.Popen(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                try:
                    peer = self.wait_for_listener(process, ready)
                    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    tls.minimum_version = ssl.TLSVersion.TLSv1_3
                    tls.load_verify_locations(cafile=PKI / "server-cert.pem")
                    tls.load_cert_chain(PKI / "client-cert.pem", PKI / "client-key.pem")
                    for case in cases:
                        self.trigger(tls, peer, case["operation"], minor, invalid, api)
                    _, stderr = process.communicate(timeout=15)
                    self.assertEqual(process.returncode != 0, invalid, stderr.decode(errors="replace"))
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.communicate(timeout=5)
            results = json.loads(report.read_text())
            self.assertEqual(results["execution"]["api_level"], api)
            self.assertEqual([case["case_id"] for case in results["cases"]], [case["case_id"] for case in cases])
            for evidence in results["cases"]:
                self.assertEqual(evidence["status"], "failed" if invalid else "passed")
                status = None if invalid and api == "typed-protocol" else int(invalid)
                reason = 7 if invalid and api == "generic-ttlv" else None
                self.assertEqual(evidence.get("result_status_code"), status)
                self.assertEqual(evidence.get("result_reason_code"), reason)
            if not invalid:
                save_evidence(report, catalog_path, f"{language}-2.{minor}-{api}-incoming")

    def wait_for_listener(self, process, ready):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and process.poll() is None:
            if ready.exists() and (address := ready.read_text()):
                host, port = address.rsplit(":", 1)
                return host, int(port)
            time.sleep(.01)
        _, stderr = process.communicate(timeout=5)
        self.fail(f"Listener did not become ready: {stderr.decode(errors='replace')}")

    def trigger(self, context, peer, name, minor, invalid, api):
        operation = OPERATIONS[name]
        payload = offered_payload(name, minor, invalid)
        header_fields = [version(minor)]
        batch_fields = [number(0x42005C, 5, operation)]
        if api == "generic-ttlv":
            header_fields.append(wire_item(0x420105, 7, b"test-correlation"))
            batch_fields.append(wire_item(0x420093, 8, b"test-item"))
        header_fields.append(number(0x42000D, 2, 1))
        batch_fields.append(structure(0x420079, *payload))
        packet = structure(0x420078, structure(0x420077, *header_fields), structure(0x42000F, *batch_fields))
        with socket.create_connection(peer, timeout=5) as tcp, context.wrap_socket(tcp, server_hostname="localhost") as channel:
            channel.sendall(packet)
            if invalid and api == "typed-protocol":
                self.assertEqual(channel.recv(1), b"")
                return
            response = only(read_message(channel), 0x42007B, 1)
        header = only(response, 0x42007A, 1)
        batch = only(response, 0x42000F, 1)
        self.assertEqual(only(header, 0x420069, 1), only(parse_items(version(minor)), 0x420069, 1))
        self.assertEqual(len(only(header, 0x420092, 9)), 8)
        self.assertEqual(only(header, 0x42000D, 2), struct.pack(">I", 1))
        if api == "generic-ttlv":
            self.assertEqual(only(header, 0x420105, 7), b"test-correlation")
            self.assertEqual(only(batch, 0x420093, 8), b"test-item")
        self.assertEqual(only(batch, 0x42005C, 5), struct.pack(">I", operation))
        self.assertEqual(only(batch, 0x42007F, 5), struct.pack(">I", int(invalid)))
        if invalid:
            self.assertEqual(only(batch, 0x42007E, 5), struct.pack(">I", 7))
            self.assertFalse(any(tag == 0x42007C for tag, _, _ in batch))
        elif name == "Discover Versions":
            self.assertEqual(only(batch, 0x42007C, 1), parse_items(version(minor)))
        elif name == "Query":
            result = only(batch, 0x42007C, 1)
            self.assertEqual([int.from_bytes(value, "big") for tag, kind, value in result
                              if tag == 0x42005C and kind == 5], list(OPERATIONS.values()))
            self.assertEqual(only(result, 0x42009D, 7), b"KMIPKit")
            self.assertEqual(only(result, 0x420088, 1), [])
        elif name == "Set Endpoint Role":
            self.assertEqual(only(only(batch, 0x42007C, 1), 0x420151, 5), struct.pack(">I", 1))
        elif api == "generic-ttlv" or any(tag == 0x42007C for tag, _, _ in batch):
            self.assertEqual(only(batch, 0x42007C, 1), [])

    def command(self, language, profile, report):
        env = dict(os.environ)
        if language == "rust":
            return [str(RUST), "run", "--capabilities", str(profile), "--output", str(report)], env
        if language == "c":
            return [str(C), "run", "--allow-mutations", "--output", str(report)], env
        if language == "java":
            # The JNI loader stages a private native library copy for each
            # validator process. Keep those copies inside this test's
            # TemporaryDirectory so repeated Java cases do not fill the host
            # temp filesystem.
            java_options = [
                option for option in env.get("JAVA_TOOL_OPTIONS", "").split()
                if not option.startswith("-Djava.io.tmpdir=")
            ]
            java_options.append(f"-Djava.io.tmpdir={report.parent}")
            env["JAVA_TOOL_OPTIONS"] = " ".join(java_options)
            return [str(JAVA), "run", "--enable-mutations", "--output-dir", str(report.parent),
                    "--artifact-manifest", str(JAR_CONSUMER / "build/artifact-manifest.json")], env
        python_paths = [str((PYTHON_CONSUMER / "src").resolve())]
        python_paths.extend(path for path in env.get("PYTHONPATH", "").split(os.pathsep) if path)
        env["PYTHONPATH"] = os.pathsep.join(python_paths)
        env.setdefault("KMIPKIT_INTEROP_LIBRARY_COMMIT", json.loads(PYTHON_MANIFEST.read_text())["library_commit"])
        python = env.get("KMIPKIT_INTEROP_PYTHON", sys.executable)
        return [python, "-m", "kmipkit_validator", "run", "--enable-mutations",
                "--output-dir", str(report.parent), "--artifact-manifest", str(PYTHON_MANIFEST)], env
