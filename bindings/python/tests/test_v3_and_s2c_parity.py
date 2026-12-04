"""Comprehensive parity test for KMIP 3.0, Server-to-Client (S2C) v6, and protocol utilities."""

from __future__ import annotations

import base64
import hashlib
import queue
import re
import ssl
import struct
import sys
import threading
from pathlib import Path

import pytest

from _test_support import (
    read_ttlv_frame,
    start_tls13_mtls_peer,
    ttlv_enumeration as _test_ttlv_enumeration,
    ttlv_item as _test_ttlv_item,
    ttlv_structure as _test_ttlv_structure,
)

from test_extension_registry import VENDOR_IDENTIFIER, _shared_configuration_definition

from kmipkit import (
    client,
    credentials,
    errors,
    extensions,
    messages,
    protocol,
    server_to_client,
    ttlv,
)
from kmipkit.protocol import LeaseContext, LinkNormalizer, NistKeyLifecycle, VersionGate, VersionSpan
from kmipkit.protocol import EphemeralMode
from kmipkit.server_to_client import (
    ClientListener,
    ClientListenerConnection,
    IncomingServerBatch,
    ItemView,
    ListenerOptions,
    ListenerTransportConfiguration,
    ProtocolVersion,
    PutItemDetails,
    S2cCapabilities,
    S2cEndpointRoleResponse,
    S2cOperationResult,
    S2cUtilities,
    ServerRequestDispatcher,
    ServerRequestHandler,
)

_FIXTURES = Path(__file__).resolve().parents[3] / "bindings" / "shared" / "fixtures" / "login-mtls"


def _ttlv_test_item(tag: int, item_type: int, value: bytes) -> bytes:
    tag_bytes = bytes([(tag >> 16) & 0xFF, (tag >> 8) & 0xFF, tag & 0xFF])
    type_byte = bytes([item_type])
    length = len(value)
    len_bytes = struct.pack(">I", length)
    pad_len = (8 - (length % 8)) % 8
    return tag_bytes + type_byte + len_bytes + value + (b"\x00" * pad_len)


def _int_val(val: int) -> bytes:
    return struct.pack(">i", val)


def _build_full_s2c_batch_bytes(continuation_option: int | None = 1) -> bytes:
    # Item 1: Put
    put_payload = (
        _ttlv_test_item(0x00420070, 0x05, _int_val(2))  # PutFunction = Replace (2)
        + _ttlv_test_item(0x00420094, 0x07, b"sym-key-uid")  # UniqueIdentifier
        + _ttlv_test_item(0x00420076, 0x07, b"replaced-sym-uid")  # ReplacedUniqueIdentifier
        + _ttlv_test_item(0x0042005B, 0x01, _ttlv_test_item(0x00420059, 0x05, _int_val(1)) + _ttlv_test_item(0x0042005A, 0x08, b"\x01"))
        + _ttlv_test_item(
            0x00420125,
            0x01,
            _ttlv_test_item(0x00420048, 0x09, struct.pack(">q", 1_700_000_000))
            + _ttlv_test_item(
                0x00420008,
                0x01,
                _ttlv_test_item(0x0042009D, 0x07, b"vendor")
                + _ttlv_test_item(0x0042000A, 0x07, b"CustomAttr")
                + _ttlv_test_item(0x0042000B, 0x07, b"value"),
            ),
        )  # AttrStruct
    )
    item1 = (
        _ttlv_test_item(0x0042005C, 0x05, _int_val(0x0000001C))  # Put
        + _ttlv_test_item(0x00420093, 0x08, b"item-put")
        + _ttlv_test_item(0x00420079, 0x01, put_payload)
    )
    batch_item1 = _ttlv_test_item(0x0042000F, 0x01, item1)

    # Item 2: Query
    query_payload = (
        _ttlv_test_item(0x00420074, 0x05, _int_val(1))  # Operations (1)
        + _ttlv_test_item(0x00420074, 0x05, _int_val(3))  # ServerInformation (3)
    )
    item2 = (
        _ttlv_test_item(0x0042005C, 0x05, _int_val(0x00000018))  # Query
        + _ttlv_test_item(0x00420093, 0x08, b"item-query")
        + _ttlv_test_item(0x00420079, 0x01, query_payload)
    )
    batch_item2 = _ttlv_test_item(0x0042000F, 0x01, item2)

    # Item 3: DiscoverVersions
    disc_pv = _ttlv_test_item(0x0042006A, 0x02, _int_val(2)) + _ttlv_test_item(0x0042006B, 0x02, _int_val(1))
    disc_payload = _ttlv_test_item(0x00420069, 0x01, disc_pv)
    item3 = (
        _ttlv_test_item(0x0042005C, 0x05, _int_val(0x0000001E))  # DiscoverVersions
        + _ttlv_test_item(0x00420093, 0x08, b"item-disc")
        + _ttlv_test_item(0x00420079, 0x01, disc_payload)
    )
    batch_item3 = _ttlv_test_item(0x0042000F, 0x01, item3)

    # Item 4: Notify
    notify_payload = (
        _ttlv_test_item(0x00420094, 0x07, b"notify-uid")
        + _ttlv_test_item(
            0x00420125,
            0x01,
            _ttlv_test_item(0x00420048, 0x09, struct.pack(">q", 1_700_000_000))
            + _ttlv_test_item(
                0x00420008,
                0x01,
                _ttlv_test_item(0x0042009D, 0x07, b"vendor")
                + _ttlv_test_item(0x0042000A, 0x07, b"CustomAttr")
                + _ttlv_test_item(0x0042000B, 0x07, b"value"),
            ),
        )
        + _ttlv_test_item(
            0x42013B,
            0x01,
            _ttlv_test_item(0x0042009D, 0x07, b"vendor")
            + _ttlv_test_item(0x42000A, 0x07, b"first"),
        )
        + _ttlv_test_item(
            0x42013B,
            0x01,
            _ttlv_test_item(0x0042009D, 0x07, b"vendor")
            + _ttlv_test_item(0x42000A, 0x07, b"second"),
        )
    )
    item4 = (
        _ttlv_test_item(0x0042005C, 0x05, _int_val(0x0000001B))  # Notify
        + _ttlv_test_item(0x00420093, 0x08, b"item-notify")
        + _ttlv_test_item(0x00420079, 0x01, notify_payload)
    )
    batch_item4 = _ttlv_test_item(0x0042000F, 0x01, item4)

    # Item 5: SetEndpointRole (normative EndpointRole only)
    role_payload = _ttlv_test_item(0x00420151, 0x05, _int_val(2))  # EndpointRole = SERVER (2)
    item5 = (
        _ttlv_test_item(0x0042005C, 0x05, _int_val(0x00000032))  # SetEndpointRole
        + _ttlv_test_item(0x00420093, 0x08, b"item-role")
        + _ttlv_test_item(0x00420079, 0x01, role_payload)
    )
    batch_item5 = _ttlv_test_item(0x0042000F, 0x01, item5)

    # Header
    hdr_pv = _ttlv_test_item(0x0042006A, 0x02, _int_val(2)) + _ttlv_test_item(0x0042006B, 0x02, _int_val(1))
    header = _ttlv_test_item(0x00420069, 0x01, hdr_pv)
    if continuation_option is not None:
        header += _ttlv_test_item(0x0042000E, 0x05, _int_val(continuation_option))
    header += _ttlv_test_item(0x0042000D, 0x02, _int_val(5))
    request_header = _ttlv_test_item(0x00420077, 0x01, header)

    root = request_header + batch_item1 + batch_item2 + batch_item3 + batch_item4 + batch_item5
    return _ttlv_test_item(0x00420078, 0x01, root)


def _critical_extension_registry() -> extensions.ClientExtensionRegistry:
    with _shared_configuration_definition("s2c-fixture", "s2c-fixture", "540092") as definition:
        return extensions.create_client_extension_registry(
            (definition,), extensions.default_extension_registry_limits(),
        )


def _critical_s2c_batch(extension_status: str = "registered") -> bytes:
    version = _test_ttlv_structure(0x420069,
        _ttlv_test_item(0x42006A, 2, _int_val(2)), _ttlv_test_item(0x42006B, 2, _int_val(1)))
    header = _test_ttlv_structure(0x420077, version,
        _test_ttlv_enumeration(0x42000E, 1), _ttlv_test_item(0x42000D, 2, _int_val(2)))
    vendor_fields = [_ttlv_test_item(0x540092, 7, b"s2c-fixture")]
    if extension_status == "malformed":
        vendor_fields.append(_ttlv_test_item(0x540093, 7, b"unexpected"))
    vendor = "unknown.vendor" if extension_status == "unknown" else VENDOR_IDENTIFIER
    extension = _test_ttlv_structure(0x420051,
        _ttlv_test_item(0x42009D, 7, vendor.encode()),
        _ttlv_test_item(0x420026, 6, struct.pack(">Q", 1)),
        _test_ttlv_structure(0x42009C, *vendor_fields))

    def notify(item_id: bytes, *extensions: bytes) -> bytes:
        return _test_ttlv_structure(0x42000F,
            _test_ttlv_enumeration(0x42005C, 0x1B), _ttlv_test_item(0x420093, 8, item_id),
            _test_ttlv_structure(0x420079, _ttlv_test_item(0x420094, 7, b"id")), *extensions)

    return _test_ttlv_structure(0x420078, header, notify(b"first"), notify(b"second", extension))


class _CriticalExtensionHandler(ServerRequestHandler):
    def __init__(self):
        self.calls = 0

    def handle_notify(self, item, uid, attributes, deleted_references):
        self.calls += 1
        return S2cOperationResult.success()

    def handle_discover_versions(self, item, versions):
        raise AssertionError("expected Notify")

    def handle_put(self, item, details):
        raise AssertionError("expected Notify")

    def handle_query(self, item, flags):
        raise AssertionError("expected Notify")


@pytest.mark.parametrize("extension_status", ["registered", "unknown", "malformed"])
def test_s2c_critical_extension_preflight_uses_local_registry(extension_status: str) -> None:
    with _critical_extension_registry() as registry:
        batch = IncomingServerBatch.decode_ttlv(
            _critical_s2c_batch(extension_status), extension_registry=registry,
        )
    # The batch retains the registry after the original handle is released.
    with batch, ServerRequestDispatcher.create() as dispatcher:
        handler = _CriticalExtensionHandler()
        if extension_status == "registered":
            with dispatcher.dispatch_v6(batch, handler) as response:
                assert response.batch_item_count == handler.calls == 2
        else:
            with pytest.raises(errors.KmipKitError):
                dispatcher.dispatch_v6(batch, handler)
            assert handler.calls == 0


def test_ttlv_v3_primitive_types() -> None:
    with ttlv.codec_limits_defaults() as limits:
        with (
            ttlv.raw_tag_from_raw(0x420094) as r1,
            ttlv.raw_tag_try_checked(r1) as tag1,
            ttlv.ttlv_value_identifier(b"id-12345", limits) as val1,
            ttlv.ttlv_item_create(tag1, val1, limits) as item1,
            ttlv.ttlv_item_view_from_item(item1) as view1,
        ):
            assert view1.item_type == ttlv.ItemType.Identifier

        with (
            ttlv.raw_tag_from_raw(0x420094) as r2,
            ttlv.raw_tag_try_checked(r2) as tag2,
            ttlv.ttlv_value_reference(b"ref-67890", limits) as val2,
            ttlv.ttlv_item_create(tag2, val2, limits) as item2,
            ttlv.ttlv_item_view_from_item(item2) as view2,
        ):
            assert view2.item_type == ttlv.ItemType.Reference

        with (
            ttlv.raw_tag_from_raw(0x420094) as r3,
            ttlv.raw_tag_try_checked(r3) as tag3,
            ttlv.ttlv_value_name_reference(b"nameref-abc", limits) as val3,
            ttlv.ttlv_item_create(tag3, val3, limits) as item3,
            ttlv.ttlv_item_view_from_item(item3) as view3,
        ):
            assert view3.item_type != ttlv.ItemType.Reference
            assert view3.item_type == ttlv.ItemType.NameReference


def test_s2c_capabilities_validation() -> None:
    caps = S2cCapabilities(
        operations=[0x01, 0x02, 0x03],
        object_types=[0x01, 0x02],
        extension_tags=[0x540001],
        vendor_identification="KMIPKitTest",
    )
    assert caps.operations == [1, 2, 3]
    assert caps.object_types == [1, 2]
    assert caps.extension_tags == [0x540001]
    assert caps.vendor_identification == "KMIPKitTest"

    # Strict bounds: > 1024 items must be rejected
    too_many = list(range(1025))
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(operations=too_many)
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(object_types=too_many)
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(extension_tags=too_many)

    # uint32 range check: negative or > 0xFFFFFFFF rejected
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(operations=[-1])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(operations=[0x1_0000_0000])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(object_types=[-1])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(extension_tags=[0x1_0000_0000])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(extension_information=[object()])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(extension_information=[object()] * 1025)
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(application_namespaces=[object()])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(attestation_types=[-1])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(client_registration_methods=[0x1_0000_0000])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(server_information=object())
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(defaults_information=object())
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(protection_storage_masks=object())
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(rng_parameters=[object()])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(profile_information=[object()])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(validation_information=[object()])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(capability_information=[object()])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(credential_information=[object()])
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(credential_information=[object()] * 1025)
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(application_namespaces=["namespace"] * 1025)
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(attestation_types=list(range(1025)))
    with pytest.raises(errors.KmipKitError):
        S2cCapabilities(client_registration_methods=list(range(1025)))


def test_server_request_handler_defaults_are_explicit_failures() -> None:
    class DefaultHandler(ServerRequestHandler):
        def handle_discover_versions(self, item_view, client_versions):
            return (), S2cOperationResult.success()

        def handle_put(self, item_view, put_details):
            return S2cOperationResult.success()

        def handle_query(self, item_view, query_function_flags):
            return S2cCapabilities(), S2cOperationResult.success()

    handler = DefaultHandler()
    item = ItemView(0x1B)
    assert handler.begin_undo_batch() is False
    handler.commit_undo_batch()
    handler.rollback_undo_batch()
    assert handler.handle_notify(item, None, None).result_status == 1
    assert handler.handle_notify_v2(
        item, extensions.UniqueIdentifier.identifier("binary-id"), None
    ).result_status == 1
    assert ServerRequestHandler.parse_deleted_attribute_references(None) == []


def test_listener_options_and_timeout_validation() -> None:
    # Negative timeout rejection
    builder = ListenerTransportConfiguration.builder()
    with pytest.raises(errors.KmipKitError):
        builder.read_timeout_ms(-1)
    with pytest.raises(errors.KmipKitError):
        builder.write_timeout_ms(-100)
    with pytest.raises(errors.KmipKitError):
        builder.max_request_bytes(0)
    with pytest.raises(errors.KmipKitError):
        builder.max_request_bytes(-5)

    # ListenerOptions target_path validation: must start with "/"
    with pytest.raises(errors.KmipKitError):
        ListenerOptions(target_path="no-leading-slash")
    opts = ListenerOptions(target_path="/kmip")
    assert opts.target_path == "/kmip"


def test_listener_and_dispatcher_reject_invalid_setup_before_native_calls() -> None:
    with pytest.raises(errors.KmipKitError):
        ClientListener.bind_https("", 0, None)  # type: ignore[arg-type]
    with pytest.raises(errors.KmipKitError):
        ClientListener.set_extension_registry(None, object())  # type: ignore[arg-type]
    with pytest.raises(errors.KmipKitError):
        ServerRequestDispatcher.set_hashed_password(
            None, "user", object(), b"secret"
        )  # type: ignore[arg-type]


def test_server_request_dispatcher_full_dispatch_and_error_preservation() -> None:
    batch_bytes = _build_full_s2c_batch_bytes()
    with ttlv.codec_limits_defaults() as limits:
        with IncomingServerBatch.from_bytes(batch_bytes, limits) as batch:
            assert batch.item_count() == 5
            dispatcher = ServerRequestDispatcher.create()

            # 1. Successful handler
            class SuccessHandler(ServerRequestHandler):
                def __init__(self) -> None:
                    self.disc_called = False
                    self.notify_called = False
                    self.put_called = False
                    self.query_called = False
                    self.role_called = False

                def handle_discover_versions(
                    self, item: ItemView, client_versions: list[tuple[int, int]]
                ) -> tuple[list[tuple[int, int]], S2cOperationResult]:
                    self.disc_called = True
                    return [(2, 1)], S2cOperationResult.success()

                def handle_notify(
                    self,
                    item: ItemView,
                    unique_identifier: bytes | None,
                    attributes_ttlv: bytes | None,
                    deleted_references_ttlv: bytes | None = None,
                ) -> S2cOperationResult:
                    self.notify_called = True
                    assert unique_identifier == b"notify-uid"
                    return S2cOperationResult.success()

                def handle_put(
                    self,
                    item: ItemView,
                    put_details: PutItemDetails,
                ) -> S2cOperationResult:
                    self.put_called = True
                    assert put_details.put_function == 2
                    assert put_details.unique_identifier == b"sym-key-uid"
                    assert put_details.replaced_unique_identifier == b"replaced-sym-uid"
                    return S2cOperationResult.success()

                def handle_query(
                    self, item: ItemView, query_function_flags: int
                ) -> tuple[S2cCapabilities, S2cOperationResult]:
                    self.query_called = True
                    caps = S2cCapabilities(
                        operations=[0x1C, 0x18],
                        object_types=[1, 2],
                        vendor_identification="KMIPKitPythonQuery",
                    )
                    return caps, S2cOperationResult.success()

                def handle_set_endpoint_role(
                    self, item: ItemView, target_role: int, vendor_identification: str | None = None
                ) -> tuple[S2cEndpointRoleResponse | None, S2cOperationResult]:
                    self.role_called = True
                    assert target_role == 2
                    assert vendor_identification is None
                    resp = S2cEndpointRoleResponse(1)
                    return resp, S2cOperationResult.success()

            h = SuccessHandler()
            with dispatcher.dispatch_v6(batch, h) as resp:
                assert resp.batch_item_count == 5
                for i in range(5):
                    with resp.batch_item_at(i) as bi:
                        assert bi.result_status == 0
            assert h.disc_called and h.notify_called and h.put_called and h.query_called and h.role_called

            # 2. Error handler preserving status, reason, message
            class CustomErrorHandler(ServerRequestHandler):
                def handle_discover_versions(
                    self, item: ItemView, client_versions: tuple[ProtocolVersion, ...]
                ) -> tuple[list[tuple[int, int]], S2cOperationResult]:
                    return [], S2cOperationResult.failure(0x01, 0x02, "Custom DiscoverVersions Error")

                def handle_put(
                    self, item: ItemView, put_details: PutItemDetails
                ) -> S2cOperationResult:
                    return S2cOperationResult.failure(0x01, 0x03, "Custom Put Error")

                def handle_query(
                    self, item: ItemView, flags: int
                ) -> tuple[S2cCapabilities, S2cOperationResult]:
                    return S2cCapabilities(), S2cOperationResult.failure(0x01, 0x04, "Custom Query Error")

            eh = CustomErrorHandler()
            with dispatcher.dispatch_v6(batch, eh) as err_resp:
                assert err_resp.batch_item_count == 5
                with err_resp.batch_item_at(0) as bi:  # Put
                    assert bi.result_status == 0x01
                    assert bi.result_reason == 0x03
                    assert bi.result_message == "Custom Put Error"
                with err_resp.batch_item_at(1) as bi:  # Query
                    assert bi.result_status == 0x01
                    assert bi.result_reason == 0x04
                    assert bi.result_message == "Custom Query Error"
                with err_resp.batch_item_at(2) as bi:  # DiscoverVersions
                    assert bi.result_status == 0x01
                    assert bi.result_reason == 0x02
                    assert bi.result_message == "Custom DiscoverVersions Error"
                # Notify and SetEndpointRole default methods should return status 1, reason 5 (OperationNotSupported), NOT silent success (0)
                with err_resp.batch_item_at(3) as bi:  # Notify
                    assert bi.result_status == 0x01
                    assert bi.result_reason == 0x05
                with err_resp.batch_item_at(4) as bi:  # SetEndpointRole
                    assert bi.result_status == 0x01
                    assert bi.result_reason == 0x05


def test_client_listener_end_to_end_network_exchange() -> None:
    import socket
    import ssl

    server_cert = (_FIXTURES / "server-cert.pem").read_bytes()
    server_key = bytearray((_FIXTURES / "server-key.pem").read_bytes())
    client_cert = (_FIXTURES / "client-cert.pem").read_bytes()

    cfg = (
        ListenerTransportConfiguration.builder()
        .add_server_certificate(server_cert)
        .server_private_key(server_key)
        .add_trust_certificate(client_cert)
        .read_timeout_ms(5000)
        .write_timeout_ms(5000)
        .build()
    )

    with _critical_extension_registry() as registry:
        listener = ClientListener.bind_raw_tls(
            "127.0.0.1", 0, cfg, ListenerOptions(), extension_registry=registry,
        )
    port = listener.get_port()
    assert port > 0

    accepted_queue: queue.Queue[ClientListenerConnection] = queue.Queue()
    errors_queue: queue.Queue[Exception] = queue.Queue()

    def server_thread() -> None:
        try:
            conn = listener.accept(timeout_ms=5000)
            accepted_queue.put(conn)
        except Exception as ex:
            errors_queue.put(ex)

    t = threading.Thread(target=server_thread, daemon=True)
    t.start()

    client_result: queue.Queue[bytes] = queue.Queue()

    def client_worker() -> None:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_verify_locations(cafile=str(_FIXTURES / "server-cert.pem"))
            ctx.load_cert_chain(
                certfile=str(_FIXTURES / "client-cert.pem"),
                keyfile=str(_FIXTURES / "client-key.pem"),
            )
            with socket.create_connection(("127.0.0.1", port)) as sock:
                with ctx.wrap_socket(sock, server_hostname="localhost") as ssock:
                    batch_bytes = _critical_s2c_batch()
                    ssock.sendall(batch_bytes)
                    resp_data = bytearray()
                    while True:
                        chunk = ssock.recv(4096)
                        if not chunk:
                            break
                        resp_data.extend(chunk)
                        if len(resp_data) >= 8:
                            expected_len = 8 + int.from_bytes(resp_data[4:8], "big")
                            if len(resp_data) >= expected_len:
                                break
                    client_result.put(bytes(resp_data))
        except Exception as ex:
            errors_queue.put(ex)

    ct = threading.Thread(target=client_worker, daemon=True)
    ct.start()

    try:
        # Server side
        conn = accepted_queue.get(timeout=6)
        inbound_batch = conn.recv_batch(timeout_ms=5000)
        assert inbound_batch.item_count() == 2

        # Dispatch ping
        dispatcher = ServerRequestDispatcher.create()

        handler = _CriticalExtensionHandler()
        with dispatcher.dispatch_v6(inbound_batch, handler) as response:
            assert handler.calls == 2
            conn.send_response(response, timeout_ms=5000)

        # Role reversed session test
        with conn.into_role_reversed() as session:
            assert session is not None
            assert not session.closed

        ct.join(timeout=6)
        t.join(timeout=6)
        assert errors_queue.empty()
        client_resp = client_result.get(timeout=6)
        assert len(client_resp) > 0
    finally:
        listener.close()


def test_protocol_utilities() -> None:
    # VersionGate
    assert VersionGate.validate_operation(2, 1, 0x01)
    assert VersionGate.validate_tag(2, 1, 0x420001)

    span = VersionGate.operation_span(0x01)
    assert span is not None
    assert span.introduced_major >= 1

    # NistKeyLifecycle
    assert NistKeyLifecycle.can_originate(2)
    assert NistKeyLifecycle.can_process(2)

    # LeaseContext
    uid = extensions.UniqueIdentifier.text_string("lease-target-id")
    with LeaseContext.create(uid, 1700000000, 3600) as ctx:
        assert ctx.expires_at() == 1700003600
        assert not ctx.is_expired(1700001000)
        assert ctx.is_expired(1700004000)
        ctx.check_valid(1700001000)
        with pytest.raises(errors.KmipKitError):
            ctx.check_valid(1700004000)


def test_s2c_utilities() -> None:
    # negotiate_discover_versions
    selected = S2cUtilities.negotiate_discover_versions((2, 1), [(1, 4), (2, 1)])
    assert selected == ProtocolVersion(2, 1)

    # put_effective_function
    eff = S2cUtilities.put_effective_function(1, False)
    assert eff == 1
    eff2 = S2cUtilities.put_effective_function(2, False)
    assert eff2 == 1
    eff3 = S2cUtilities.put_effective_function(2, True)
    assert eff3 == 2

    # build_query_response_ttlv
    caps = S2cCapabilities(operations=[0x1C], object_types=[1])
    with S2cUtilities.build_query_response_ttlv(1, capabilities=caps) as ttlv_data:
        assert ttlv_data is not None


def _make_ttlv_item_helper(raw_tag: int, val: ttlv.Value, limits: ttlv.CodecLimits) -> ttlv.TtlvItem:
    raw = ttlv.raw_tag_from_raw(raw_tag)
    try:
        checked = ttlv.raw_tag_try_checked(raw)
    finally:
        raw.close()
    try:
        return ttlv.ttlv_item_create(checked, val, limits)
    finally:
        checked.close()


def _make_structure_helper(fields: list[tuple[int, ttlv.Value]], limits: ttlv.CodecLimits) -> ttlv.Structure:
    st = ttlv.ttlv_structure_create()
    for tag, val in fields:
        st = ttlv.ttlv_structure_with_item(st, _make_ttlv_item_helper(tag, val, limits), limits)
    return st


def test_wire_batch_count_two_items_and_absent() -> None:
    limits = ttlv.codec_limits_defaults()

    # 1. KMIP 2.1 Request with BatchCount = 2
    ver21 = _make_structure_helper([
        (0x42006A, ttlv.ttlv_value_integer(2)),
        (0x42006B, ttlv.ttlv_value_integer(1)),
    ], limits)
    hdr21 = _make_structure_helper([
        (0x420069, ttlv.ttlv_value_structure(ver21, limits)),
        (0x42000D, ttlv.ttlv_value_integer(2)),
    ], limits)
    it1_p = _make_structure_helper([(0x540002, ttlv.ttlv_value_integer(1))], limits)
    it1 = _make_structure_helper([
        (0x42005C, ttlv.ttlv_value_enumeration(0x01)),
        (0x420093, ttlv.ttlv_value_byte_string(b"1", limits)),
        (0x420079, ttlv.ttlv_value_structure(it1_p, limits)),
    ], limits)
    it2_p = _make_structure_helper([(0x540002, ttlv.ttlv_value_integer(2))], limits)
    it2 = _make_structure_helper([
        (0x42005C, ttlv.ttlv_value_enumeration(0x01)),
        (0x420093, ttlv.ttlv_value_byte_string(b"2", limits)),
        (0x420079, ttlv.ttlv_value_structure(it2_p, limits)),
    ], limits)
    req21_st = _make_structure_helper([
        (0x420077, ttlv.ttlv_value_structure(hdr21, limits)),
        (0x42000F, ttlv.ttlv_value_structure(it1, limits)),
        (0x42000F, ttlv.ttlv_value_structure(it2, limits)),
    ], limits)

    with messages.RequestMessage.from_ttlv(req21_st) as req21:
        assert req21.batch_item_count == 2
        hdr = req21.header()
        assert hdr.batch_count == 2
        assert hdr.wire_batch_count == 2

    # 2. KMIP 3.0 Request with omitted batch count (Option A)
    ver30 = _make_structure_helper([
        (0x42006A, ttlv.ttlv_value_integer(3)),
        (0x42006B, ttlv.ttlv_value_integer(0)),
    ], limits)
    hdr30 = _make_structure_helper([
        (0x420069, ttlv.ttlv_value_structure(ver30, limits)),
    ], limits)
    it1_3_p = _make_structure_helper([(0x540002, ttlv.ttlv_value_integer(1))], limits)
    it1_3 = _make_structure_helper([
        (0x42005C, ttlv.ttlv_value_enumeration(0x01)),
        (0x420079, ttlv.ttlv_value_structure(it1_3_p, limits)),
    ], limits)
    it2_3_p = _make_structure_helper([(0x540002, ttlv.ttlv_value_integer(2))], limits)
    it2_3 = _make_structure_helper([
        (0x42005C, ttlv.ttlv_value_enumeration(0x01)),
        (0x420079, ttlv.ttlv_value_structure(it2_3_p, limits)),
    ], limits)
    req30_st = _make_structure_helper([
        (0x420077, ttlv.ttlv_value_structure(hdr30, limits)),
        (0x42000F, ttlv.ttlv_value_structure(it1_3, limits)),
        (0x42000F, ttlv.ttlv_value_structure(it2_3, limits)),
    ], limits)

    with messages.RequestMessage.from_ttlv(req30_st) as req30:
        assert req30.batch_item_count == 2
        hdr_30 = req30.header()
        assert hdr_30.batch_count == 2
        assert hdr_30.wire_batch_count is None

    # 3. KMIP 2.1 Response with BatchCount = 2
    resp_ver21 = _make_structure_helper([
        (0x42006A, ttlv.ttlv_value_integer(2)),
        (0x42006B, ttlv.ttlv_value_integer(1)),
    ], limits)
    resp_hdr21 = _make_structure_helper([
        (0x420069, ttlv.ttlv_value_structure(resp_ver21, limits)),
        (0x420092, ttlv.ttlv_value_date_time(123456789)),
        (0x42000D, ttlv.ttlv_value_integer(2)),
    ], limits)
    resp_it1_p = _make_structure_helper([(0x540002, ttlv.ttlv_value_integer(1))], limits)
    resp_it1 = _make_structure_helper([
        (0x42005C, ttlv.ttlv_value_enumeration(0x01)),
        (0x420093, ttlv.ttlv_value_byte_string(b"1", limits)),
        (0x42007F, ttlv.ttlv_value_enumeration(0)),
        (0x42007C, ttlv.ttlv_value_structure(resp_it1_p, limits)),
    ], limits)
    resp_it2_p = _make_structure_helper([(0x540002, ttlv.ttlv_value_integer(2))], limits)
    resp_it2 = _make_structure_helper([
        (0x42005C, ttlv.ttlv_value_enumeration(0x01)),
        (0x420093, ttlv.ttlv_value_byte_string(b"2", limits)),
        (0x42007F, ttlv.ttlv_value_enumeration(0)),
        (0x42007C, ttlv.ttlv_value_structure(resp_it2_p, limits)),
    ], limits)
    resp21_st = _make_structure_helper([
        (0x42007A, ttlv.ttlv_value_structure(resp_hdr21, limits)),
        (0x42000F, ttlv.ttlv_value_structure(resp_it1, limits)),
        (0x42000F, ttlv.ttlv_value_structure(resp_it2, limits)),
    ], limits)

    with messages.ResponseMessage.from_ttlv(resp21_st) as resp21:
        assert resp21.batch_item_count == 2
        r_hdr21 = resp21.header()
        assert r_hdr21.batch_count == 2
        assert r_hdr21.wire_batch_count == 2

    # 4. KMIP 3.0 Response with omitted batch count
    resp_ver30 = _make_structure_helper([
        (0x42006A, ttlv.ttlv_value_integer(3)),
        (0x42006B, ttlv.ttlv_value_integer(0)),
    ], limits)
    resp_hdr30 = _make_structure_helper([
        (0x420069, ttlv.ttlv_value_structure(resp_ver30, limits)),
        (0x420092, ttlv.ttlv_value_date_time(123456789)),
    ], limits)
    resp_it1_3_p = _make_structure_helper([(0x540002, ttlv.ttlv_value_integer(1))], limits)
    resp_it1_3 = _make_structure_helper([
        (0x42005C, ttlv.ttlv_value_enumeration(0x01)),
        (0x42007F, ttlv.ttlv_value_enumeration(0)),
        (0x42007C, ttlv.ttlv_value_structure(resp_it1_3_p, limits)),
    ], limits)
    resp_it2_3_p = _make_structure_helper([(0x540002, ttlv.ttlv_value_integer(2))], limits)
    resp_it2_3 = _make_structure_helper([
        (0x42005C, ttlv.ttlv_value_enumeration(0x01)),
        (0x42007F, ttlv.ttlv_value_enumeration(0)),
        (0x42007C, ttlv.ttlv_value_structure(resp_it2_3_p, limits)),
    ], limits)
    resp30_st = _make_structure_helper([
        (0x42007A, ttlv.ttlv_value_structure(resp_hdr30, limits)),
        (0x42000F, ttlv.ttlv_value_structure(resp_it1_3, limits)),
        (0x42000F, ttlv.ttlv_value_structure(resp_it2_3, limits)),
    ], limits)

    with messages.ResponseMessage.from_ttlv(resp30_st) as resp30:
        assert resp30.batch_item_count == 2
        r_hdr30 = resp30.header()
        assert r_hdr30.batch_count == 2
        assert r_hdr30.wire_batch_count is None


def test_client_create_mtls_der_and_zeroization_contract() -> None:
    server_cert_pem = (_FIXTURES / "server-cert.pem").read_text()
    client_cert_pem = (_FIXTURES / "client-cert.pem").read_text()
    client_key_pem = (_FIXTURES / "client-key.pem").read_text()

    client_cert_der = ssl.PEM_cert_to_DER_cert(client_cert_pem)
    server_cert_der = ssl.PEM_cert_to_DER_cert(server_cert_pem)
    key_lines = [l for l in client_key_pem.splitlines() if not l.startswith("-----")]
    client_key_der = bytearray(base64.b64decode("".join(key_lines)))
    client_key_der_original = bytearray(client_key_der)

    reg = extensions.create_client_extension_registry((), extensions.default_extension_registry_limits())
    conf = extensions.create_client_configuration(reg)

    # 1. Success case: caller's bytearray remains preserved
    with client.Client.create_mtls(
        conf,
        "127.0.0.1",
        4433,
        [client_cert_der],
        client_key_der,
        [server_cert_der],
        tls_server_name="localhost",
    ) as c:
        assert c is not None
        assert not c.closed
        assert client_key_der == client_key_der_original, "Caller private key buffer must not be zeroized"

    # 2. Error case with invalid DER input: caller's bytearray must also remain preserved
    invalid_key = bytearray(b"invalid-der-pkcs8-key-content-bytes")
    invalid_key_copy = bytearray(invalid_key)
    with pytest.raises((errors.InvalidInputError, errors.KmipKitError)):
        client.Client.create_mtls(
            conf,
            "127.0.0.1",
            4433,
            [client_cert_der],
            invalid_key,
            [server_cert_der],
            tls_server_name="localhost",
        )
    assert invalid_key == invalid_key_copy, "Caller key buffer must not be zeroized on failure"


def test_client_set_endpoint_role_end_to_end_local_tls() -> None:
    server_cert_pem = (_FIXTURES / "server-cert.pem").read_text()
    client_cert_pem = (_FIXTURES / "client-cert.pem").read_text()
    client_key_pem = (_FIXTURES / "client-key.pem").read_text()

    client_cert_der = ssl.PEM_cert_to_DER_cert(client_cert_pem)
    server_cert_der = ssl.PEM_cert_to_DER_cert(server_cert_pem)
    key_lines = [l for l in client_key_pem.splitlines() if not l.startswith("-----")]
    client_key_der = bytearray(base64.b64decode("".join(key_lines)))

    def _build_set_endpoint_role_response(role: int, vendor: str | None) -> bytes:
        ver = _test_ttlv_structure(
            0x420069,
            _test_ttlv_item(0x42006A, 2, struct.pack(">i", 2)),
            _test_ttlv_item(0x42006B, 2, struct.pack(">i", 1)),
        )
        hdr = _test_ttlv_structure(
            0x42007A,
            ver,
            _test_ttlv_item(0x420092, 9, struct.pack(">q", 1)),
            _test_ttlv_item(0x42000D, 2, struct.pack(">i", 1)),
        )
        payload_items = [_test_ttlv_enumeration(0x00420151, role)]
        if vendor is not None:
            payload_items.append(_test_ttlv_item(0x0042009D, 7, vendor.encode("utf-8")))
        resp_item = _test_ttlv_structure(
            0x42000F,
            _test_ttlv_enumeration(0x42005C, 0x32),
            _test_ttlv_enumeration(0x42007F, 0),
            _test_ttlv_structure(0x42007C, *payload_items),
        )
        return _test_ttlv_structure(0x42007B, hdr, resp_item)

    def _make_conf() -> extensions.ClientConfiguration:
        reg = extensions.create_client_extension_registry((), extensions.default_extension_registry_limits())
        return extensions.create_client_configuration(reg)

    # Test 1: normative SetEndpointRole (limits=None, EndpointRole only)
    def handler1(stream: ssl.SSLSocket) -> None:
        wire = read_ttlv_frame(stream)
        assert bytes.fromhex("42009D") not in wire
        stream.sendall(_build_set_endpoint_role_response(1, None))

    port1, failures1, peer1 = start_tls13_mtls_peer(_FIXTURES, handler1)
    with client.Client.create_mtls(
        _make_conf(), "127.0.0.1", port1, [client_cert_der], client_key_der, [server_cert_der], tls_server_name="localhost"
    ) as c1:
        res1 = c1.set_endpoint_role(1)
        assert res1.result_status == 0
        assert res1.outcome == client.BatchOutcome.COMPLETED
        resp1 = res1.set_endpoint_role_response
        assert resp1 is not None
        assert resp1.endpoint_role == 1
        assert resp1.vendor_identification is None
    peer1.join(timeout=3)
    assert failures1.empty()

    # Test 2: non-normative vendor_identification is rejected on client request and server response
    def handler2(stream: ssl.SSLSocket) -> None:
        read_ttlv_frame(stream)
        stream.sendall(_build_set_endpoint_role_response(2, "my-vendor-ack"))

    port2, failures2, peer2 = start_tls13_mtls_peer(_FIXTURES, handler2)
    with client.Client.create_mtls(
        _make_conf(), "127.0.0.1", port2, [client_cert_der], client_key_der, [server_cert_der], tls_server_name="localhost"
    ) as c2:
        with pytest.raises(errors.InvalidInputError):
            c2.set_endpoint_role(2, vendor_identification="custom-vendor")
        with pytest.raises(errors.KmipKitError):
            c2.set_endpoint_role(2)
    peer2.join(timeout=3)
    assert failures2.empty()

    # Test 3: with options and caller-provided limits (caller limits remain open)
    def handler3(stream: ssl.SSLSocket) -> None:
        read_ttlv_frame(stream)
        stream.sendall(_build_set_endpoint_role_response(1, None))

    port3, failures3, peer3 = start_tls13_mtls_peer(_FIXTURES, handler3)
    caller_limits = ttlv.codec_limits_defaults()
    opts = client.RequestOptions()
    try:
        with client.Client.create_mtls(
            _make_conf(), "127.0.0.1", port3, [client_cert_der], client_key_der, [server_cert_der], tls_server_name="localhost"
        ) as c3:
            res3 = c3.set_endpoint_role(1, limits=caller_limits, options=opts)
            assert res3.result_status == 0
            assert res3.outcome == client.BatchOutcome.COMPLETED
            resp3 = res3.set_endpoint_role_response
            assert resp3 is not None
            assert resp3.endpoint_role == 1
            assert resp3.vendor_identification is None
            assert not caller_limits.closed, "Caller limits must remain open"
    finally:
        caller_limits.close()
    peer3.join(timeout=3)
    assert failures3.empty()


    for vendor in (None, "server-vendor"):
        def peer_reply(stream: ssl.SSLSocket) -> None:
            wire = read_ttlv_frame(stream)
            assert bytes.fromhex("42009D07") not in wire
            stream.sendall(_build_set_endpoint_role_response(1, vendor))

        port, failures, peer = start_tls13_mtls_peer(_FIXTURES, peer_reply)
        with _make_conf() as base, base.with_strict_endpoint_role() as strict:
            with client.Client.create_mtls(
                strict, "127.0.0.1", port, [client_cert_der], client_key_der,
                [server_cert_der], tls_server_name="localhost",
            ) as connection:
                with pytest.raises(errors.KmipKitError):
                    connection.set_endpoint_role(1, vendor_identification="unexpected")
                if vendor is None:
                    result = connection.set_endpoint_role(1)
                    assert result.set_endpoint_role_response.endpoint_role == 1
                else:
                    with pytest.raises(errors.KmipKitError):
                        connection.set_endpoint_role(1)
        peer.join(timeout=3)
        assert not peer.is_alive() and failures.empty()

    def reverse_peer(stream: ssl.SSLSocket) -> None:
        read_ttlv_frame(stream)
        stream.sendall(_build_set_endpoint_role_response(1, None))
        stream.sendall(_critical_s2c_batch())
        read_ttlv_frame(stream)
        version = _test_ttlv_structure(0x420069,
            _ttlv_test_item(0x42006A, 2, _int_val(2)), _ttlv_test_item(0x42006B, 2, _int_val(1)))
        count = _ttlv_test_item(0x42000D, 2, _int_val(1))
        stream.sendall(_test_ttlv_structure(0x420078,
            _test_ttlv_structure(0x420077, version, count),
            _test_ttlv_structure(0x42000F, _test_ttlv_enumeration(0x42005C, 0x32),
                _test_ttlv_structure(0x420079, _test_ttlv_enumeration(0x420151, 1)))))
        assert bytes.fromhex("42005C050000000400000032") in read_ttlv_frame(stream)
        assert bytes.fromhex("42005C05000000040000003B") in read_ttlv_frame(stream)
        stream.sendall(_test_ttlv_structure(0x42007B,
            _test_ttlv_structure(0x42007A, version, _ttlv_test_item(0x420092, 9, bytes(8)), count),
            _test_ttlv_structure(0x42000F, _test_ttlv_enumeration(0x42005C, 0x3B),
                _test_ttlv_enumeration(0x42007F, 0), _test_ttlv_structure(0x42007C))))

    port, failures, peer = start_tls13_mtls_peer(_FIXTURES, reverse_peer)
    server_cert_der = ssl.PEM_cert_to_DER_cert((_FIXTURES / "server-cert.pem").read_text())
    client_cert_der = ssl.PEM_cert_to_DER_cert((_FIXTURES / "client-cert.pem").read_text())
    client_key_pem = (_FIXTURES / "client-key.pem").read_text()
    client_key_der = bytearray(base64.b64decode("".join(
        l for l in client_key_pem.splitlines() if not l.startswith("-----")
    )))
    with (_critical_extension_registry() as registry,
          extensions.create_client_configuration(registry) as config,
          ttlv.codec_limits_defaults() as limits):
        with client.Client.create_mtls(
            config, "127.0.0.1", port, [client_cert_der], client_key_der,
            [server_cert_der], tls_server_name="localhost",
        ) as connection:
            with connection.reverse_endpoint_role(limits) as session:
                assert connection.closed
                with session.recv_batch(timeout_ms=3000, limits=limits) as batch:
                    handler = _CriticalExtensionHandler()
                    with ServerRequestDispatcher.create() as dispatcher:
                        with dispatcher.dispatch_v6(batch, handler) as response:
                            assert response.batch_item_count == handler.calls == 2
                            session.send_response(response, timeout_ms=3000)
                with session.resume_client(timeout_ms=3000, limits=limits) as resumed, client.Batch.create() as batch:
                    batch.add_item(extensions.client_batch_item_ping())
                    with resumed.execute(batch, limits) as result:
                        assert result.item_at(0).result_status == 0
    peer.join(timeout=3)
    assert not peer.is_alive()
    assert failures.empty()


def test_s2c_strict_endpoint_role_checks_request_and_emits_only_standard_field() -> None:
    version = _test_ttlv_structure(
        0x420069, _ttlv_test_item(0x42006A, 2, _int_val(2)), _ttlv_test_item(0x42006B, 2, _int_val(1)),
    )
    header = _test_ttlv_structure(0x420077, version, _ttlv_test_item(0x42000D, 2, _int_val(1)))
    role = _test_ttlv_enumeration(0x420151, 2)
    vendor = _ttlv_test_item(0x42009D, 7, b"compatibility")
    for extra, accepted in (
        (b"", True),
        (vendor, False),
        (role, False),
        (_test_ttlv_enumeration(0x42005C, 1), False),
    ):
        batch_item = _test_ttlv_structure(
            0x42000F, _test_ttlv_enumeration(0x42005C, 0x32),
            _test_ttlv_structure(0x420079, role, extra),
        )

        class Handler(_CriticalExtensionHandler):
            def handle_set_endpoint_role(self, item, target_role, vendor_identification=None):
                self.calls += 1
                return S2cEndpointRoleResponse(target_role), S2cOperationResult.success()

        handler = Handler()
        with (IncomingServerBatch.decode_ttlv(
                  _test_ttlv_structure(0x420078, header, batch_item)) as batch,
              ServerRequestDispatcher.create_strict_endpoint_role() as dispatcher):
            if accepted:
                with dispatcher.dispatch_v6(batch, handler) as reply, reply.batch_item_at(0) as item:
                    with item.response_payload as payload:
                        assert ttlv.ttlv_structure_view_item_count(payload) == 1
                assert handler.calls == 1
            else:
                with pytest.raises(errors.KmipKitError):
                    dispatcher.dispatch_v6(batch, handler)
                assert handler.calls == 0


@pytest.mark.parametrize("should_fail", [False, True])
def test_s2c_undo_transaction_callbacks(should_fail: bool) -> None:
    calls = []
    state = []

    class Handler(ServerRequestHandler):
        def begin_undo_batch(self):
            calls.append("begin")
            return True

        def commit_undo_batch(self):
            calls.append("commit")

        def rollback_undo_batch(self):
            calls.append("rollback")
            state.clear()

        def handle_put(self, item, details):
            state.append("put")
            return S2cOperationResult.success()

        def handle_query(self, item, flags):
            if should_fail:
                return S2cCapabilities(), S2cOperationResult.failure(1, 7)
            return S2cCapabilities(
                operations=[0x18],
                object_types=[1],
                vendor_identification="fixture-peer",
            ), S2cOperationResult.success()

        def handle_discover_versions(self, item, versions):
            return [ProtocolVersion(2, 1)], S2cOperationResult.success()

        def handle_notify(self, item, uid, attributes, deleted_references):
            return S2cOperationResult.success()

        def handle_set_endpoint_role(self, item, target_role, vendor_identification=None):
            return S2cEndpointRoleResponse(target_role), S2cOperationResult.success()

    with IncomingServerBatch.from_bytes(_build_full_s2c_batch_bytes(3)) as batch:
        with ServerRequestDispatcher.create() as dispatcher:
            with dispatcher.dispatch_v6(batch, Handler()) as response:
                with response.batch_item_at(0) as first:
                    assert first.result_status == (3 if should_fail else 0)
                if should_fail:
                    with response.batch_item_at(1) as failed:
                        assert failed.result_status == 1
    assert calls == ["begin", "rollback" if should_fail else "commit"]
    assert state == ([] if should_fail else ["put"])


def test_server_hashed_password_secrets_configuration() -> None:
    with extensions.create_client_extension_registry(
        (), extensions.default_extension_registry_limits()
    ) as registry:
        with extensions.create_client_configuration(registry) as config:
            with config.with_server_hashed_password_secrets(b"a" * 32, b"b" * 32) as authenticated:
                with authenticated.with_protocol_version(ProtocolVersion(3, 0)) as versioned:
                    assert versioned.protocol_version == ProtocolVersion(3, 0)
            with pytest.raises(errors.KmipKitError):
                config.with_server_hashed_password_secrets(b"", b"b")


@pytest.mark.parametrize("proof_kind", ["valid", "incorrect", "missing"])
def test_kmip30_hashed_password_proof_is_checked_before_delivering_results(proof_kind: str) -> None:
    client_cert = ssl.PEM_cert_to_DER_cert((_FIXTURES / "client-cert.pem").read_text())
    trusted_cert = ssl.PEM_cert_to_DER_cert((_FIXTURES / "server-cert.pem").read_text())
    key = (_FIXTURES / "client-key.pem").read_text().splitlines()[1:-1]
    client_key = bytearray(base64.b64decode("".join(key)))
    s1, s2 = b"a" * 32, b"b" * 32
    timestamp = struct.pack(">q", 1_800_000_000)
    proof = hashlib.sha256(timestamp + s1 + hashlib.sha256(s2).digest()).digest()
    version = _test_ttlv_structure(
        0x420069, _ttlv_test_item(0x42006A, 2, _int_val(3)), _ttlv_test_item(0x42006B, 2, _int_val(0)),
    )
    header = [version, _ttlv_test_item(0x420092, 9, timestamp)]
    if proof_kind != "missing":
        header.append(_ttlv_test_item(0x420155, 8, proof if proof_kind == "valid" else bytes(32)))
    response = _test_ttlv_structure(
        0x42007B,
        _test_ttlv_structure(0x42007A, *header),
        _test_ttlv_structure(
            0x42000F, _test_ttlv_enumeration(0x42005C, 0x3B), _test_ttlv_enumeration(0x42007F, 0),
            _test_ttlv_structure(0x42007C),
        ),
    )

    def reply(stream: ssl.SSLSocket) -> None:
        read_ttlv_frame(stream)
        stream.sendall(response)

    credential = _test_ttlv_structure(
        0x420023,
        _test_ttlv_enumeration(0x420024, 5),
        _test_ttlv_structure(
            0x420025,
            _ttlv_test_item(0x420099, 7, b"alice"),
            _ttlv_test_item(0x420092, 0x0B, timestamp),
            _ttlv_test_item(0x420157, 8, bytes(32)),
        ),
    )
    port, failures, peer = start_tls13_mtls_peer(_FIXTURES, reply)
    with (ttlv.codec_limits_defaults() as limits,
          extensions.create_client_extension_registry((), extensions.default_extension_registry_limits()) as registry,
          extensions.create_client_configuration(registry) as base,
          base.with_server_hashed_password_secrets(s1, s2) as configured,
          configured.with_protocol_version(ProtocolVersion(3, 0)) as versioned,
          versioned.with_wire_encoding(extensions.WireEncoding.TTLV) as config,
          client.Client.create_mtls(config, "127.0.0.1", port, [client_cert], client_key, [trusted_cert],
                                    tls_server_name="localhost") as connection,
          client.Batch.create() as batch):
        auth = credentials.Authentication.from_ttlv(ttlv.ttlv_structure_with_item(
            ttlv.ttlv_structure_create(), ttlv.ttlv_decode_with_limits(credential, limits), limits,
        ))
        batch.set_authentication(auth).add_item(extensions.client_batch_item_ping())
        if proof_kind == "valid":
            with connection.execute(batch, limits) as result, result.item_at(0) as item:
                assert item.result_status == 0
        else:
            with pytest.raises(errors.ClientExecutionError) as failure:
                connection.execute(batch, limits)
            assert failure.value.client_category == errors.ClientErrorCategory.PROTOCOL
            assert failure.value.delivery == errors.DeliveryState.RESPONSE_STARTED
    peer.join(timeout=3)
    assert not peer.is_alive()
    assert failures.empty()


def test_ffi_signatures_match_rust_sources() -> None:
    ffi_root = Path(__file__).resolve().parents[3] / "crates" / "kmipkit-ffi" / "src"
    py_root = Path(__file__).resolve().parents[1] / "src" / "kmipkit"

    rust_pattern = re.compile(
        r"pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+([a-zA-Z0-9_]+)\s*\((.*?)\)",
        re.DOTALL,
    )
    rust_fns: dict[str, list[str]] = {}
    for rf in ffi_root.rglob("*.rs"):
        text = rf.read_text(encoding="utf-8")
        for match in rust_pattern.finditer(text):
            name = match.group(1)
            params_str = match.group(2).strip()
            params = [p.strip() for p in params_str.split(",") if p.strip()] if params_str else []
            rust_fns[name] = params

    cdef_pattern = re.compile(
        r"^\s*(?:int32_t|void|uint64_t|uint32_t|int64_t|size_t|\w+\s*\*)\s+([a-zA-Z0-9_]+)\s*\((.*?)\);",
        re.MULTILINE | re.DOTALL,
    )
    py_cdef_fns: dict[str, list[str]] = {}
    for pf in py_root.rglob("*.py"):
        text = pf.read_text(encoding="utf-8")
        for match in cdef_pattern.finditer(text):
            name = match.group(1)
            params_str = match.group(2).strip()
            params = [p.strip() for p in params_str.split(",") if p.strip() and p.strip() != "void"]
            py_cdef_fns[name] = params

    # 1. Critical targeted functions:
    assert len(rust_fns["kmipkit_request_header_view_wire_batch_count"]) == 3
    assert len(py_cdef_fns["kmipkit_request_header_view_wire_batch_count"]) == 3

    assert len(rust_fns["kmipkit_response_header_view_wire_batch_count"]) == 3
    assert len(py_cdef_fns["kmipkit_response_header_view_wire_batch_count"]) == 3

    assert len(rust_fns["kmipkit_client_create_mtls_v1"]) == 3
    assert len(py_cdef_fns["kmipkit_client_create_mtls_v1"]) == 3

    # 2. Complete check across all shared functions between Python cdef and Rust
    mismatches = []
    for name, py_params in py_cdef_fns.items():
        if name in rust_fns:
            rs_params = rust_fns[name]
            if len(py_params) != len(rs_params):
                mismatches.append((name, len(py_params), len(rs_params), py_params, rs_params))

    assert len(mismatches) == 0, f"Found FFI signature mismatches against Rust: {mismatches}"


def test_cryptographic_parameters_v3_round_trip() -> None:
    from kmipkit.cryptographic_parameters import CryptographicParameters

    with (
        CryptographicParameters.builder()
        .cryptographic_algorithm(0x03)
        .kem_algorithm(0x0A)
        .deterministic(True)
        .context_string(b"kem-ctx")
        .seed(b"\x01\x02\x03")
        .input_key_material(b"\x04\x05\x06")
        .internal(True)
        .external_mu(False)
        .random(b"\xAA\xBB\xCC")
        .build() as params
    ):
        assert params.kem_algorithm() == 0x0A
        assert params.deterministic() is True
        assert params.context_string() == b"kem-ctx"
        assert params.seed() == b"\x01\x02\x03"
        assert params.input_key_material() == b"\x04\x05\x06"
        assert params.internal() is True
        assert params.external_mu() is False
        assert params.random() == b"\xAA\xBB\xCC"


def test_s2c_capabilities_v3_and_notify_v2() -> None:
    from kmipkit import ttlv
    from kmipkit.extensions import UniqueIdentifier, UniqueIdentifierKind
    from kmipkit.protocol import ProtocolVersion
    from kmipkit.server_to_client import IncomingServerBatch, S2cCapabilities, S2cUtilities

    limits = ttlv.codec_limits_defaults()
    with (
        _make_structure_helper([(0x0042009D, ttlv.ttlv_value_text_string(b"py-v3", limits))], limits) as server_info,
        _make_structure_helper([(0x004200DA, ttlv.ttlv_value_enumeration(1))], limits) as rng_params,
    ):
        caps = S2cCapabilities(
            operations=[0x18, 0x1C],
            object_types=[1, 2],
            vendor_identification="py-v3",
            server_information=server_info,
            application_namespaces=["urn:example:py"],
            attestation_types=[1],
            client_registration_methods=[1],
            extension_information=(),
            rng_parameters=[rng_params],
            profile_information=[server_info],
            validation_information=[server_info],
            capability_information=[server_info],
            defaults_information=server_info,
            protection_storage_masks=server_info,
            credential_information=[server_info],
        )
        with S2cUtilities.build_query_response_ttlv(
            0x7FF,
            capabilities=caps,
            version=ProtocolVersion(3, 0),
        ) as resp_struct:
            with ttlv.ttlv_structure_view(resp_struct) as rview:
                assert ttlv.ttlv_structure_view_item_count(rview) >= 4

    notify_payload = (
        _ttlv_test_item(0x00420094, 0x0C, b"id-uid-py")
        + _ttlv_test_item(0x0042013B, 0x05, _int_val(0x00420028))
    )
    item = _ttlv_test_item(0x0042005C, 0x05, _int_val(0x1B)) + _ttlv_test_item(0x00420079, 0x01, notify_payload)
    hdr_pv = _ttlv_test_item(0x0042006A, 0x02, _int_val(3)) + _ttlv_test_item(0x0042006B, 0x02, _int_val(0))
    header = _ttlv_test_item(0x00420069, 0x01, hdr_pv)
    batch_bytes = _ttlv_test_item(
        0x00420078,
        0x01,
        _ttlv_test_item(0x00420077, 0x01, header) + _ttlv_test_item(0x0042000F, 0x01, item),
    )
    with IncomingServerBatch.decode_ttlv(batch_bytes, limits) as batch:
        uid, attrs, deleted = batch.notify_item_v2(0)
        try:
            assert uid.kind == UniqueIdentifierKind.IDENTIFIER
            assert uid.text == "id-uid-py"
            with ttlv.ttlv_structure_view(deleted) as dview:
                assert ttlv.ttlv_structure_view_item_count(dview) == 1
        finally:
            deleted.close()
            if attrs is not None:
                attrs.close()

        from kmipkit.server_to_client import (
            S2cOperationResult,
            ServerRequestDispatcher,
            ServerRequestHandler,
        )

        seen: list[tuple[UniqueIdentifier | None, bytes | None]] = []

        class _NotifyV2Handler(ServerRequestHandler):
            def handle_discover_versions(self, item_view, client_versions):
                return (), S2cOperationResult.success()

            def handle_notify_v2(self, item_view, unique_identifier, attributes_ttlv, deleted_references_ttlv=None):
                seen.append((unique_identifier, deleted_references_ttlv))
                return S2cOperationResult.success()

            def handle_put(self, item_view, put_details):
                return S2cOperationResult.success()

            def handle_query(self, item_view, query_function_flags):
                return S2cCapabilities(), S2cOperationResult.success()

        with ServerRequestDispatcher.create() as dispatcher:
            with dispatcher.dispatch_v6(batch, _NotifyV2Handler()) as resp:
                assert resp is not None
        assert len(seen) == 1
        assert seen[0][0] == UniqueIdentifier.identifier("id-uid-py")
        assert seen[0][1] is not None and len(seen[0][1]) > 0

    version = _test_ttlv_structure(
        0x420069,
        _ttlv_test_item(0x42006A, 2, _int_val(3)),
        _ttlv_test_item(0x42006B, 2, _int_val(0)),
    )
    header = _test_ttlv_structure(0x420077, version)
    query_payload = _test_ttlv_structure(0x420079, _test_ttlv_enumeration(0x420074, 1))
    query_item = _test_ttlv_structure(
        0x42000F,
        _test_ttlv_enumeration(0x42005C, 0x18),
        query_payload,
    )
    query_batch_bytes = _test_ttlv_structure(0x420078, header, query_item)

    with _make_structure_helper([], limits) as rich_structure:
        capabilities = S2cCapabilities(
            operations=[0x18, 0x1C],
            object_types=[1, 2],
            vendor_identification="python-v3",
            server_information=rich_structure,
            application_namespaces=["urn:python:v3"],
            attestation_types=[1],
            rng_parameters=[rich_structure],
            profile_information=[rich_structure],
            validation_information=[rich_structure],
            capability_information=[rich_structure],
            client_registration_methods=[1],
            defaults_information=rich_structure,
            protection_storage_masks=rich_structure,
            credential_information=[rich_structure],
        )

        class _RichQueryHandler(ServerRequestHandler):
            def handle_discover_versions(self, item_view, client_versions):
                raise AssertionError("expected Query")

            def handle_put(self, item_view, put_details):
                raise AssertionError("expected Query")

            def handle_query(self, item_view, query_function_flags):
                return capabilities, S2cOperationResult.success()

        with IncomingServerBatch.decode_ttlv(query_batch_bytes, limits) as query_batch:
            with ServerRequestDispatcher.create() as dispatcher:
                with dispatcher.dispatch_v6(query_batch, _RichQueryHandler()) as response:
                    with response.batch_item_at(0) as item:
                        assert item.result_status == 0


def test_notify_item_v2_preserves_textual_unique_identifier_wire_kinds() -> None:
    from kmipkit import ttlv
    from kmipkit.extensions import UniqueIdentifier
    from kmipkit.server_to_client import IncomingServerBatch

    limits = ttlv.codec_limits_defaults()
    fixtures = (
        (0x0C, b"identifier", UniqueIdentifier.identifier("identifier")),
        (0x0D, b"reference", UniqueIdentifier.reference("reference")),
        (0x0E, b"name-reference", UniqueIdentifier.name_reference("name-reference")),
    )
    for wire_type, wire_value, expected in fixtures:
        deleted_reference = _ttlv_test_item(0x0042013B, 0x05, _int_val(0x00420028))
        notify_payload = (
            _ttlv_test_item(0x00420094, wire_type, wire_value)
            + deleted_reference
        )
        item = (
            _ttlv_test_item(0x0042005C, 0x05, _int_val(0x1B))
            + _ttlv_test_item(0x00420079, 0x01, notify_payload)
        )
        header = _ttlv_test_item(
            0x00420069,
            0x01,
            _ttlv_test_item(0x0042006A, 0x02, _int_val(3))
            + _ttlv_test_item(0x0042006B, 0x02, _int_val(0))
            + _ttlv_test_item(0x0042000E, 0x05, _int_val(1))
            + _ttlv_test_item(0x0042000D, 0x02, _int_val(1)),
        )
        batch_bytes = _ttlv_test_item(
            0x00420078,
            0x01,
            _ttlv_test_item(0x00420077, 0x01, header)
            + _ttlv_test_item(0x0042000F, 0x01, item),
        )
        with IncomingServerBatch.decode_ttlv(batch_bytes, limits) as batch:
            uid, attrs, deleted = batch.notify_item_v2(0)
            try:
                assert uid == expected
                assert attrs is None
                with ttlv.ttlv_structure_view(deleted) as dview:
                    assert ttlv.ttlv_structure_view_item_count(dview) == 1
            finally:
                deleted.close()

    with IncomingServerBatch.decode_ttlv(_build_full_s2c_batch_bytes(), limits) as batch:
        uid, attrs, deleted = batch.notify_item_v2(3)
        try:
            assert uid == UniqueIdentifier.text_string("notify-uid")
            assert attrs is not None
            with ttlv.ttlv_structure_view(deleted) as dview:
                assert ttlv.ttlv_structure_view_item_count(dview) == 2
        finally:
            deleted.close()
            attrs.close()



@pytest.mark.parametrize("major,minor", [(2, 1), (3, 0)])
def test_fluent_conformance_payloads_on_wire(major: int, minor: int) -> None:
    def capture(stream: ssl.SSLSocket) -> None:
        request = read_ttlv_frame(stream)
        if major == 3:
            assert _test_ttlv_item(0x42019F, 2, struct.pack(">i", 1)) in request
            assert _test_ttlv_item(0x4201C6, 8, b"seed") in request
            assert (_test_ttlv_enumeration(0x42005C, 0x13) + _test_ttlv_structure(
                0x420079, _test_ttlv_item(0x420094, 13, b"object"),
            )) in request
            expected_group_links = _test_ttlv_structure(
                0x420166,
                _test_ttlv_item(0x4201B3, 13, b"group-ref"),
                _test_ttlv_item(0x4201B3, 14, b"group-name"),
            )
            assert request.count(expected_group_links) == 2
        else:
            assert (_test_ttlv_enumeration(0x42005C, 0x14) + _test_ttlv_item(0x420093, 8, b"\x01")
                    + _test_ttlv_structure(0x420079)) in request
            assert _test_ttlv_enumeration(0x42015A, 1) in request
            assert _test_ttlv_item(0x42015A, 2, struct.pack(">i", -42)) in request
            assert _test_ttlv_structure(0x420167, _test_ttlv_enumeration(0x420057, 2)) in request
            assert _test_ttlv_structure(0x42014F, _test_ttlv_enumeration(0x42005C, 0x0A)) in request
            assert _test_ttlv_structure(0x42014E, _test_ttlv_item(0x420094, 7, b"object")) in request

    port, failures, peer = start_tls13_mtls_peer(_FIXTURES, capture)
    client_cert, server_cert = (
        ssl.PEM_cert_to_DER_cert((_FIXTURES / name).read_text())
        for name in ("client-cert.pem", "server-cert.pem")
    )
    private_key = (_FIXTURES / "client-key.pem").read_text().splitlines()
    client_key = bytearray(base64.b64decode("".join(line for line in private_key if not line.startswith("-----"))))
    from contextlib import ExitStack
    from kmipkit import attribute_operations, fluent
    with ExitStack() as stack:
        enter = stack.enter_context
        registry = enter(extensions.create_client_extension_registry((), extensions.default_extension_registry_limits()))
        config = enter(extensions.create_client_configuration(registry))
        versioned = enter(config.with_protocol_version(ProtocolVersion(major, minor)))
        connection = enter(client.Client.create_mtls(versioned, "127.0.0.1", port, [client_cert], client_key,
                                                     [server_cert], tls_server_name="localhost"))
        batch = enter(client.Batch.create())
        limits = enter(ttlv.codec_limits_defaults())
        empty = enter(ttlv.ttlv_structure_create())
        attributes = enter(attribute_operations.AttributeSet.try_new(empty))
        request = fluent.Request(connection)
        if major == 3:
            group_links = (
                extensions.UniqueIdentifier.reference("group-ref"),
                extensions.UniqueIdentifier.name_reference("group-name"),
            )
            with request.set_constraints() as bad_constraints:
                with pytest.raises(errors.InvalidInputError):
                    bad_constraints.add_group_link_constraint(
                        object_types=(2,),
                        group_links=(extensions.UniqueIdentifier.text_string("bad"),),
                    )
            with request.delegated_login() as bad_rights:
                with pytest.raises(errors.InvalidInputError):
                    bad_rights.add_group_link_right(
                        operations=(0x0A,),
                        objects=(extensions.UniqueIdentifier.reference("object"),),
                        group_links=(extensions.UniqueIdentifier.identifier("bad"),),
                    )
            builders = (
                enter(request.locate(attributes)).object_class_mask(1),
                enter(request.create_key_pair()).algorithm(3).length(2048).seed(b"seed"),
                request.revoke(extensions.UniqueIdentifier.reference("object")),
                enter(request.set_constraints()).add_group_link_constraint(
                    object_types=(2,), group_links=group_links,
                ),
                enter(request.delegated_login()).add_group_link_right(
                    operations=(0x0A,),
                    objects=(extensions.UniqueIdentifier.reference("object"),),
                    group_links=group_links,
                    usage_limits=(5, 3, 1),
                ),
            )
        else:
            builders = (
                enter(request.create_symmetric_key()).aes_256().usage_mask(0x0C),
                request.destroy(),
                enter(request.pkcs11_code(1)),
                enter(request.pkcs11_vendor(-42)),
                enter(request.set_constraints()).add_constraint(
                    object_types=(2,), object_groups=("group",)
                ).allow_legacy_object_groups(True),
                enter(request.delegated_login()).add_right(
                    operations=(0x0A,), objects=(extensions.UniqueIdentifier.text_string("object"),),
                    object_groups=("group",), usage_limits=(5, 3, 1),
                ).allow_legacy_object_groups(True),
            )
        for index, builder in enumerate(builders):
            with builder.build() as item:
                if major == 2:
                    with extensions.with_unique_batch_item_id(item, bytes([index])) as identified:
                        batch.add_item(identified)
                else:
                    batch.add_item(item)
        with pytest.raises(errors.ClientExecutionError) as disconnected:
            connection.execute(batch, limits)
        assert disconnected.value.client_category == errors.ClientErrorCategory.TRANSPORT, disconnected.value.cause
    peer.join(timeout=5)
    assert not peer.is_alive()
    if not failures.empty():
        raise failures.get()


def test_ephemeral_get_exposes_typed_identifier_over_tls() -> None:
    version = _test_ttlv_structure(
        0x420069,
        _test_ttlv_item(0x42006A, 2, struct.pack(">i", 3)),
        _test_ttlv_item(0x42006B, 2, struct.pack(">i", 0)),
    )
    header = _test_ttlv_structure(0x42007A, version, _test_ttlv_item(0x420092, 9, bytes(8)))
    result = _test_ttlv_structure(
        0x42000F, _test_ttlv_enumeration(0x42005C, 0x0A), _test_ttlv_enumeration(0x42007F, 0),
        _test_ttlv_structure(0x42007C, _test_ttlv_item(0x420094, 12, b"retained")),
    )

    def reply(stream: ssl.SSLSocket) -> None:
        assert _test_ttlv_enumeration(0x420154, EphemeralMode.UNIQUE_IDENTIFIER) in read_ttlv_frame(stream)
        stream.sendall(_test_ttlv_structure(0x42007B, header, result))

    port, failures, peer = start_tls13_mtls_peer(_FIXTURES, reply)
    client_cert = ssl.PEM_cert_to_DER_cert((_FIXTURES / "client-cert.pem").read_text())
    server_cert = ssl.PEM_cert_to_DER_cert((_FIXTURES / "server-cert.pem").read_text())
    pem_key = (_FIXTURES / "client-key.pem").read_text().splitlines()
    client_key = bytearray(base64.b64decode("".join(line for line in pem_key if not line.startswith("-----"))))
    with (
        extensions.create_client_extension_registry((), extensions.default_extension_registry_limits()) as registry,
        extensions.create_client_configuration(registry) as config,
        config.with_protocol_version(ProtocolVersion(3, 0)) as versioned,
        client.Client.create_mtls(versioned, "127.0.0.1", port, [client_cert], client_key, [server_cert],
                                  tls_server_name="localhost") as connection,
        client.Batch.create() as batch,
        ttlv.codec_limits_defaults() as limits,
        extensions.client_batch_item_get(extensions.UniqueIdentifier.reference("retained")) as get,
        extensions.with_ephemeral(get, EphemeralMode.UNIQUE_IDENTIFIER) as ephemeral,
    ):
        batch.add_item(ephemeral)
        with connection.execute(batch, limits) as response, response.item_at(0) as item:
            assert item.ephemeral_unique_identifiers() == (extensions.UniqueIdentifier.identifier("retained"),)
    peer.join(timeout=5)
    assert not peer.is_alive() and failures.empty()


@pytest.mark.parametrize("kind", ["Reference", "NameReference"])
def test_dispatched_put_distinguishes_reference_types(kind: str) -> None:
    from kmipkit.server_to_client import PutIdentifierType

    suffix = "reference" if kind == "Reference" else "name-reference"
    xml = (Path(__file__).resolve().parents[2] / "shared" / "fixtures" / "s2c"
           / f"3.0-Put-typed-{suffix}-req.xml").read_bytes()
    expected = PutIdentifierType.REFERENCE if kind == "Reference" else PutIdentifierType.NAME_REFERENCE

    class Handler(_CriticalExtensionHandler):
        def handle_put(self, item, details):
            self.calls += 1
            assert details.replaced_unique_identifier == b"same-id"
            assert details.replaced_identifier_type is expected
            return S2cOperationResult.success()

    handler = Handler()
    with IncomingServerBatch.from_bytes(xml, extensions.WireEncoding.XML) as batch, ServerRequestDispatcher.create() as dispatcher:
        with batch.put_item(0) as details:
            assert details.replaced_identifier_type is expected
        with dispatcher.dispatch_v6(batch, handler) as response:
            assert handler.calls == 1
            assert response.batch_item_count == 1


@pytest.mark.parametrize("major,minor", [(2, 0), (2, 1), (3, 0)])
def test_s2c_hashed_password_verifies_and_returns_header_proof(major: int, minor: int) -> None:
    s1, s2 = bytes([1]) * 32, bytes([2]) * 32
    version = _test_ttlv_structure(0x420069,
        _ttlv_test_item(0x42006A, 2, _int_val(major)), _ttlv_test_item(0x42006B, 2, _int_val(minor)))
    timestamp = struct.pack(">q", 1234)
    hashed = hashlib.sha256(s1 + timestamp).digest() + s2

    def request(credential: bytes | None) -> bytes:
        fields = [version]
        if credential is not None:
            fields.append(_test_ttlv_structure(0x42000C,
                _test_ttlv_structure(0x420023, _test_ttlv_enumeration(0x420024, 5),
                    _test_ttlv_structure(0x420025,
                        _ttlv_test_item(0x420099, 7, b"test-peer"),
                        _ttlv_test_item(0x420092, 0x0B, timestamp),
                        _ttlv_test_item(0x420157, 8, credential)))))
        if major == 2:
            fields.append(_ttlv_test_item(0x42000D, 2, _int_val(1)))
        return _test_ttlv_structure(0x420078, _test_ttlv_structure(0x420077, *fields),
            _test_ttlv_structure(0x42000F, _test_ttlv_enumeration(0x42005C, 0x1B),
                _test_ttlv_structure(0x420079, _ttlv_test_item(0x420094, 12 if major == 3 else 7, b"id"))))

    with ServerRequestDispatcher.create() as dispatcher:
        dispatcher.set_hashed_password("test-peer", s1, s2)
        handler = _CriticalExtensionHandler()
        for value, expected in [(None, 1), (bytes(64), 1), (hashed, 0), (hashed, 1)]:
            with IncomingServerBatch.decode_ttlv(request(value)) as batch:
                with dispatcher.dispatch_v6(batch, handler) as response:
                    with response.batch_item_at(0) as item:
                        assert item.result_status == expected
                    if expected == 0:
                        with response.header() as header:
                            ts = struct.pack(">q", header.time_stamp)
                            assert header.server_hashed_password == hashlib.sha256(ts + s1 + hashlib.sha256(s2).digest()).digest()
        assert handler.calls == 1


@pytest.mark.parametrize("accept", [False, True])
def test_reverse_role_resume_client_verifies_hashed_password_and_emits_proof(accept: bool) -> None:
    s1, s2 = bytes([0xA5]) * 32, bytes([0x73]) * 32
    req_timestamp = struct.pack(">q", 1234)
    valid_hash = hashlib.sha256(s1 + req_timestamp).digest() + s2
    cred_hash = valid_hash if accept else bytes(64)
    client_cert_der, server_cert_der = (
        ssl.PEM_cert_to_DER_cert((_FIXTURES / name).read_text())
        for name in ("client-cert.pem", "server-cert.pem")
    )
    private_key_lines = (_FIXTURES / "client-key.pem").read_text().splitlines()
    client_key_der = bytearray(base64.b64decode("".join(line for line in private_key_lines if not line.startswith("-----"))))

    def reverse_peer(stream: ssl.SSLSocket) -> None:
        read_ttlv_frame(stream)
        version = _test_ttlv_structure(
            0x420069, _ttlv_test_item(0x42006A, 2, _int_val(2)), _ttlv_test_item(0x42006B, 2, _int_val(1))
        )
        count = _ttlv_test_item(0x42000D, 2, _int_val(1))
        role_ok = _test_ttlv_structure(
            0x42007B,
            _test_ttlv_structure(0x42007A, version, _ttlv_test_item(0x420092, 9, bytes(8)), count),
            _test_ttlv_structure(
                0x42000F,
                _test_ttlv_enumeration(0x42005C, 0x32),
                _test_ttlv_enumeration(0x42007F, 0),
                _test_ttlv_structure(0x42007C, _test_ttlv_enumeration(0x420151, 1)),
            ),
        )
        stream.sendall(role_ok)
        stream.sendall(_critical_s2c_batch())
        read_ttlv_frame(stream)
        auth = _test_ttlv_structure(
            0x42000C,
            _test_ttlv_structure(
                0x420023,
                _test_ttlv_enumeration(0x420024, 5),
                _test_ttlv_structure(
                    0x420025,
                    _ttlv_test_item(0x420099, 7, b"test-peer"),
                    _ttlv_test_item(0x420092, 0x0B, req_timestamp),
                    _ttlv_test_item(0x420157, 8, cred_hash),
                ),
            ),
        )
        stream.sendall(
            _test_ttlv_structure(
                0x420078,
                _test_ttlv_structure(0x420077, version, auth, count),
                _test_ttlv_structure(
                    0x42000F,
                    _test_ttlv_enumeration(0x42005C, 0x32),
                    _test_ttlv_structure(0x420079, _test_ttlv_enumeration(0x420151, 1)),
                ),
            )
        )
        confirm = read_ttlv_frame(stream)
        if accept:
            assert _test_ttlv_enumeration(0x42007F, 0) in confirm
            ts_tag = bytes.fromhex("4200920900000008")
            ts_idx = confirm.index(ts_tag) + len(ts_tag)
            ts_bytes = confirm[ts_idx:ts_idx + 8]
            expected_proof = hashlib.sha256(ts_bytes + s1 + hashlib.sha256(s2).digest()).digest()
            assert bytes.fromhex("4201550800000020") + expected_proof in confirm
            read_ttlv_frame(stream)
            stream.sendall(
                _test_ttlv_structure(
                    0x42007B,
                    _test_ttlv_structure(0x42007A, version, _ttlv_test_item(0x420092, 9, bytes(8)), count),
                    _test_ttlv_structure(
                        0x42000F,
                        _test_ttlv_enumeration(0x42005C, 0x3B),
                        _test_ttlv_enumeration(0x42007F, 0),
                        _test_ttlv_structure(0x42007C),
                    ),
                )
            )
        else:
            assert _test_ttlv_enumeration(0x42007F, 1) in confirm
            assert _test_ttlv_enumeration(0x42007E, 3) in confirm
            assert bytes.fromhex("42015508") not in confirm

    port, failures, peer = start_tls13_mtls_peer(_FIXTURES, reverse_peer)
    server_cert_der = ssl.PEM_cert_to_DER_cert((_FIXTURES / "server-cert.pem").read_text())
    client_cert_der = ssl.PEM_cert_to_DER_cert((_FIXTURES / "client-cert.pem").read_text())
    client_key_pem = (_FIXTURES / "client-key.pem").read_text()
    client_key_der = bytearray(base64.b64decode("".join(
        l for l in client_key_pem.splitlines() if not l.startswith("-----")
    )))
    with (_critical_extension_registry() as registry,
          extensions.create_client_configuration(registry) as config,
          ttlv.codec_limits_defaults() as limits):
        with client.Client.create_mtls(
            config, "127.0.0.1", port, [client_cert_der], client_key_der,
            [server_cert_der], tls_server_name="localhost",
        ) as connection:
            with connection.reverse_endpoint_role(limits) as session:
                session.set_hashed_password("test-peer", s1, s2)
                with session.recv_batch(timeout_ms=3000, limits=limits) as batch:
                    handler = _CriticalExtensionHandler()
                    with ServerRequestDispatcher.create() as dispatcher:
                        with dispatcher.dispatch_v6(batch, handler) as response:
                            session.send_response(response, timeout_ms=3000)
                if accept:
                    with session.resume_client(timeout_ms=3000, limits=limits) as resumed, client.Batch.create() as batch:
                        batch.add_item(extensions.client_batch_item_ping())
                        with resumed.execute(batch, limits) as result:
                            assert result.item_at(0).result_status == 0
                else:
                    with pytest.raises(errors.KmipKitError):
                        session.resume_client(timeout_ms=3000, limits=limits)
    peer.join(timeout=3)
    assert not peer.is_alive() and failures.empty()


def test_fluent_poll_original_operation_validates_external_correlation() -> None:
    from kmipkit import fluent

    server_cert_pem = (_FIXTURES / "server-cert.pem").read_text()
    client_cert_pem = (_FIXTURES / "client-cert.pem").read_text()
    client_key_pem = (_FIXTURES / "client-key.pem").read_text()
    client_cert_der = ssl.PEM_cert_to_DER_cert(client_cert_pem)
    server_cert_der = ssl.PEM_cert_to_DER_cert(server_cert_pem)
    key_lines = [l for l in client_key_pem.splitlines() if not l.startswith("-----")]
    client_key_der = bytearray(base64.b64decode("".join(key_lines)))

    for accept in (False, True):
        def handler(stream: ssl.SSLSocket, with_uid: bool = accept) -> None:
            read_ttlv_frame(stream)
            ver = _test_ttlv_structure(
                0x420069,
                _test_ttlv_item(0x42006A, 2, struct.pack(">i", 2)),
                _test_ttlv_item(0x42006B, 2, struct.pack(">i", 1)),
            )
            hdr = _test_ttlv_structure(
                0x42007A,
                ver,
                _test_ttlv_item(0x420092, 9, bytes(8)),
                _test_ttlv_item(0x42000D, 2, struct.pack(">i", 1)),
            )
            payload_items = (
                [_test_ttlv_item(0x420094, 7, b"revoked-obj")] if with_uid else []
            )
            resp_item = _test_ttlv_structure(
                0x42000F,
                _test_ttlv_enumeration(0x42005C, 0x1A),
                _test_ttlv_enumeration(0x42007F, 0),
                _test_ttlv_structure(0x42007C, *payload_items),
            )
            stream.sendall(_test_ttlv_structure(0x42007B, hdr, resp_item))

        port, failures, peer = start_tls13_mtls_peer(_FIXTURES, handler)
        with (extensions.create_client_extension_registry(
                  (), extensions.default_extension_registry_limits()
              ) as reg,
              extensions.create_client_configuration(reg) as cfg,
              ttlv.codec_limits_defaults() as limits,
              client.Client.create_mtls(
                  cfg, "127.0.0.1", port, [client_cert_der], client_key_der,
                  [server_cert_der], tls_server_name="localhost",
              ) as conn):
            with fluent.Request(conn).poll(b"external-py-corr").original_operation(0x12) as poll_builder:
                if accept:
                    with poll_builder.execute(limits) as res:
                        assert res.item_at(0).outcome == client.BatchOutcome.COMPLETED
                else:
                    with pytest.raises(errors.ClientExecutionError):
                        poll_builder.execute(limits)
        peer.join(timeout=3)
        assert not peer.is_alive() and failures.empty()


def test_kmip30_group_builders_reject_legacy_object_group_by_default() -> None:
    from kmipkit import fluent

    req = fluent.Request.offline()
    group_links = (
        extensions.UniqueIdentifier.reference("ref-group"),
        extensions.UniqueIdentifier.name_reference("name-group"),
    )

    with req.set_constraints().add_constraint(
        object_types=(2,), object_groups=("legacy-group",)
    ) as bad_constraints:
        with pytest.raises(errors.InvalidInputError):
            bad_constraints.validate()
        with pytest.raises(errors.InvalidInputError):
            bad_constraints.build()
        bad_constraints.allow_legacy_object_groups(True)
        with bad_constraints.build() as item:
            assert item.operation == 0x37

    with req.set_constraints().add_group_link_constraint(
        object_types=(2,), group_links=group_links
    ) as ok_constraints:
        with ok_constraints.build() as item:
            assert item.operation == 0x37

    with req.delegated_login().add_right(
        operations=(0x0A,), object_groups=("legacy-group",)
    ) as bad_login:
        with pytest.raises(errors.InvalidInputError):
            bad_login.validate()
        bad_login.allow_legacy_object_groups(True)
        with bad_login.build() as item:
            assert item.operation == 0x2F

    with req.delegated_login().add_group_link_right(
        operations=(0x0A,), group_links=group_links
    ) as ok_login:
        with ok_login.build() as item:
            assert item.operation == 0x2F

    from contextlib import ExitStack

    with ExitStack() as stack:
        enter = stack.enter_context

        def checked_tag(raw: int) -> ttlv.Tag:
            with ttlv.raw_tag_from_raw(raw) as raw_tag:
                return enter(ttlv.raw_tag_try_checked(raw_tag))

        limits = enter(ttlv.codec_limits_defaults())
        s_empty_attrs = enter(ttlv.ttlv_structure_create())
        attrs_val = enter(ttlv.ttlv_value_structure(s_empty_attrs, limits))
        attrs_item = enter(ttlv.ttlv_item_create(checked_tag(0x00420125), attrs_val, limits))
        ot_val = enter(ttlv.ttlv_value_enumeration(2))
        ot_item = enter(ttlv.ttlv_item_create(checked_tag(0x00420057), ot_val, limits))
        s_groups = enter(ttlv.ttlv_structure_create())
        og_val = enter(ttlv.ttlv_value_text_string(b"legacy-group", limits))
        og_item = enter(ttlv.ttlv_item_create(checked_tag(0x00420056), og_val, limits))
        groups_struct = enter(ttlv.ttlv_structure_with_item(s_groups, og_item, limits))
        groups_val = enter(ttlv.ttlv_value_structure(groups_struct, limits))
        groups_item = enter(ttlv.ttlv_item_create(checked_tag(0x00420166), groups_val, limits))
        s_od = enter(ttlv.ttlv_structure_create())
        od_1 = enter(ttlv.ttlv_structure_with_item(s_od, ot_item, limits))
        od_2 = enter(ttlv.ttlv_structure_with_item(od_1, attrs_item, limits))
        od_struct = enter(ttlv.ttlv_structure_with_item(od_2, groups_item, limits))
        od_val = enter(ttlv.ttlv_value_structure(od_struct, limits))
        od_item = enter(ttlv.ttlv_item_create(checked_tag(0x00420153), od_val, limits))
        s_di = enter(ttlv.ttlv_structure_create())
        di_legacy = enter(ttlv.ttlv_structure_with_item(s_di, od_item, limits))
        defaults_builder = enter(req.set_defaults().defaults_information(di_legacy))
        with pytest.raises(errors.InvalidInputError):
            defaults_builder.validate()
        defaults_builder.allow_legacy_object_groups(True)
        with defaults_builder.build() as item:
            assert item.operation == 0x36


def test_python_kmip30_attribute_responses_accept_identifier_and_reject_invalid() -> None:
    from kmipkit import fluent

    def wrap_single_response(major: int, minor: int, op: int, payload_bytes: bytes) -> bytes:
        pv = _ttlv_test_item(
            0x00420069,
            0x01,
            _ttlv_test_item(0x0042006A, 0x02, _int_val(major))
            + _ttlv_test_item(0x0042006B, 0x02, _int_val(minor)),
        )
        hdr_children = pv + _ttlv_test_item(0x00420092, 0x09, struct.pack(">q", 1))
        if major != 3:
            hdr_children += _ttlv_test_item(0x0042000D, 0x02, _int_val(1))
        hdr = _ttlv_test_item(0x0042007A, 0x01, hdr_children)
        bi = _ttlv_test_item(
            0x0042000F,
            0x01,
            _ttlv_test_item(0x0042005C, 0x05, _int_val(op))
            + _ttlv_test_item(0x0042007F, 0x05, _int_val(0))
            + _ttlv_test_item(0x0042007C, 0x01, payload_bytes),
        )
        return _ttlv_test_item(0x0042007B, 0x01, hdr + bi)

    def decode_single_item_with_request(
        version: tuple[int, int],
        request_item: extensions.ClientBatchItem,
        raw_response: bytes,
        prop: str,
    ):
        from _test_support import mtls_transport_config

        def handle(stream: ssl.SSLSocket) -> None:
            read_ttlv_frame(stream)
            stream.sendall(raw_response)

        port, failures, peer = start_tls13_mtls_peer(_FIXTURES, handle)
        reg = extensions.create_client_extension_registry(
            (), extensions.default_extension_registry_limits()
        )
        cfg = extensions.create_client_configuration(reg).with_protocol_version(
            client.ProtocolVersion(version[0], version[1])
        )
        try:
            with (
                ttlv.codec_limits_defaults() as limits,
                client.Client.create(cfg, mtls_transport_config(port, _FIXTURES)) as kmip,
                client.Batch.create() as batch,
            ):
                batch.add_item(request_item)
                with kmip.execute(batch, limits) as resp:
                    return getattr(resp.items[0], prop)
        finally:
            peer.join(timeout=4)

    uid_text = b"v3-attr-uid"
    uid_v3_ident = _ttlv_test_item(0x00420094, 0x0C, uid_text)
    req = fluent.Request.offline()
    v3_uid = extensions.UniqueIdentifier.identifier(uid_text.decode("utf-8"))

    # GetAttributeList (0x0C) with Identifier (kind=4) in KMIP 3.0
    with req.get_attribute_list(v3_uid).build() as req_item:
        gal_payload = uid_v3_ident + _ttlv_test_item(0x0042013B, 0x05, _int_val(0x00420057))
        gal_res = decode_single_item_with_request(
            (3, 0), req_item, wrap_single_response(3, 0, 0x0C, gal_payload), "get_attribute_list_response"
        )
        assert gal_res.unique_identifier.kind == extensions.UniqueIdentifierKind.IDENTIFIER
        assert gal_res.unique_identifier.text == "v3-attr-uid"

    # GetAttributes (0x0B) with Identifier in KMIP 3.0
    with req.get_attributes(v3_uid).build() as req_item:
        ga_payload = uid_v3_ident + _ttlv_test_item(0x00420125, 0x01, b"")
        ga_res = decode_single_item_with_request(
            (3, 0), req_item, wrap_single_response(3, 0, 0x0B, ga_payload), "get_attributes_response"
        )
        assert ga_res.unique_identifier == "v3-attr-uid"

    # Sibling attribute operations (Add/Set/Modify/Delete/Adjust) with Identifier in KMIP 3.0
    with ttlv.codec_limits_defaults() as limits:
        with (
            ttlv.raw_tag_from_raw(0x0042014E) as raw_desc_tag,
            ttlv.raw_tag_try_checked(raw_desc_tag) as desc_tag,
            ttlv.ttlv_value_text_string(b"desc", limits) as desc_val,
            ttlv.ttlv_item_create(desc_tag, desc_val, limits) as attr_item,
        ):
            with extensions.client_batch_item_add_attribute(v3_uid, attr_item) as req_item:
                res = decode_single_item_with_request(
                    (3, 0), req_item, wrap_single_response(3, 0, 0x0D, uid_v3_ident), "add_attribute_response"
                )
                assert res.unique_identifier == "v3-attr-uid"
            with extensions.client_batch_item_set_attribute(v3_uid, attr_item) as req_item:
                res = decode_single_item_with_request(
                    (3, 0), req_item, wrap_single_response(3, 0, 0x31, uid_v3_ident), "set_attribute_response"
                )
                assert res.unique_identifier == "v3-attr-uid"
            with extensions.client_batch_item_modify_attribute(
                v3_uid, None, attr_item
            ) as req_item:
                res = decode_single_item_with_request(
                    (3, 0), req_item, wrap_single_response(3, 0, 0x0E, uid_v3_ident), "modify_attribute_response"
                )
                assert res.unique_identifier == "v3-attr-uid"
            ref_desc = extensions.AttributeReference.tag(0x0042014E)
            with extensions.client_batch_item_delete_attribute(
                v3_uid, attr_item, ref_desc
            ) as req_item:
                res = decode_single_item_with_request(
                    (3, 0), req_item, wrap_single_response(3, 0, 0x0F, uid_v3_ident), "delete_attribute_response"
                )
                assert res.unique_identifier == "v3-attr-uid"

    with ttlv.ttlv_value_integer(1) as adj_val:
        with extensions.client_batch_item_adjust_attribute(
            v3_uid, ref_desc, 1, adj_val
        ) as req_item:
            res = decode_single_item_with_request(
                (3, 0), req_item, wrap_single_response(3, 0, 0x30, uid_v3_ident), "adjust_attribute_response"
            )
            assert res.unique_identifier == "v3-attr-uid"

    # Negative: KMIP 2.1 rejects Identifier (0x0C), and KMIP 3.0 rejects Integer (0x02) UID
    v2_uid = extensions.UniqueIdentifier.text_string("v2-attr-uid")
    with req.get_attribute_list(v2_uid).build() as req_item:
        with pytest.raises(errors.KmipKitError):
            decode_single_item_with_request(
                (2, 1),
                req_item,
                wrap_single_response(2, 1, 0x0C, _ttlv_test_item(0x00420094, 0x0C, b"v2-attr-uid")),
                "get_attribute_list_response",
            )
    with req.get_attributes(v3_uid).build() as req_item:
        with pytest.raises(errors.KmipKitError):
            decode_single_item_with_request(
                (3, 0),
                req_item,
                wrap_single_response(3, 0, 0x0B, _ttlv_test_item(0x00420094, 0x02, _int_val(1))),
                "get_attributes_response",
            )


def test_pkcs11_fluent_opaque_bytes_roundtrip_without_ttlv() -> None:
    from kmipkit import fluent, ttlv
    from _test_support import mtls_transport_config

    captured: list[bytes] = []
    hdr_children = (
        _ttlv_test_item(
            0x00420069,
            0x01,
            _ttlv_test_item(0x0042006A, 0x02, struct.pack(">i", 2))
            + _ttlv_test_item(0x0042006B, 0x02, struct.pack(">i", 1)),
        )
        + _ttlv_test_item(0x00420092, 0x09, struct.pack(">q", 1))
        + _ttlv_test_item(0x0042000D, 0x02, struct.pack(">i", 1))
    )
    resp_payload = (
        _ttlv_test_item(0x00420159, 0x07, b"PKCS#11")
        + _ttlv_test_item(0x0042015A, 0x05, struct.pack(">I", 1))
        + _ttlv_test_item(0x0042015C, 0x08, b"\xDE\xAD\xBE\xEF")
        + _ttlv_test_item(0x0042015D, 0x05, struct.pack(">I", 0))
    )
    raw_resp = _ttlv_test_item(
        0x0042007B,
        0x01,
        _ttlv_test_item(0x0042007A, 0x01, hdr_children)
        + _ttlv_test_item(
            0x0042000F,
            0x01,
            _ttlv_test_item(0x0042005C, 0x05, struct.pack(">I", 0x33))
            + _ttlv_test_item(0x0042007F, 0x05, struct.pack(">I", 0))
            + _ttlv_test_item(0x0042007C, 0x01, resp_payload),
        ),
    )

    def handle(stream: ssl.SSLSocket) -> None:
        captured.append(read_ttlv_frame(stream))
        stream.sendall(raw_resp)

    port, failures, peer = start_tls13_mtls_peer(_FIXTURES, handle)
    try:
        with (
            extensions.create_client_extension_registry(
                (), extensions.default_extension_registry_limits()
            ) as reg,
            extensions.create_client_configuration(reg) as cfg,
            client.Client.create(cfg, mtls_transport_config(port, _FIXTURES)) as conn,
            ttlv.codec_limits_defaults() as limits,
        ):
            with (
                conn.request()
                .pkcs11_code(1)
                .interface_name("PKCS#11")
                .input_parameter_bytes(b"\x01")
                .execute(limits) as batch_resp,
                batch_resp.item_at(0) as item,
            ):
                p11 = item.pkcs11_response
                assert p11 is not None
                assert p11.function_code == 1
                assert p11.return_code == 0
                assert p11.interface_name == "PKCS#11"
                assert p11.output_parameter_bytes == b"\xDE\xAD\xBE\xEF"
                p11.close()
    finally:
        peer.join(timeout=5)
        assert failures.empty()

    # Verify flat ByteString (0x08) in captured wire request for 0x42015B (42 01 5B 08 00 00 00 01 01 ...)
    assert len(captured) == 1
    assert b"\x42\x01\x5b\x08\x00\x00\x00\x01\x01" in captured[0]


def test_role_reversed_session_s2c_initiator_all_operations_and_long_uids() -> None:
    import socket

    long_uid = "s2c-py-uid-" + ("x" * 300)
    v30 = _test_ttlv_structure(
        0x420069, _ttlv_test_item(0x42006A, 2, _int_val(3)), _ttlv_test_item(0x42006B, 2, _int_val(0)),
    )
    cfg = (
        ListenerTransportConfiguration.builder()
        .add_server_certificate((_FIXTURES / "server-cert.pem").read_bytes())
        .server_private_key(bytearray((_FIXTURES / "server-key.pem").read_bytes()))
        .add_trust_certificate((_FIXTURES / "client-cert.pem").read_bytes())
        .read_timeout_ms(5000)
        .write_timeout_ms(5000)
        .build()
    )
    with ClientListener.bind_raw_tls("127.0.0.1", 0, cfg, ListenerOptions()) as listener:
        port = listener.get_port()
        peer_errors: queue.Queue[Exception] = queue.Queue()

        def client_peer() -> None:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.load_verify_locations(cafile=str(_FIXTURES / "server-cert.pem"))
                ctx.load_cert_chain(
                    certfile=str(_FIXTURES / "client-cert.pem"),
                    keyfile=str(_FIXTURES / "client-key.pem"),
                )
                with socket.create_connection(("127.0.0.1", port), timeout=5) as raw_sock:
                    with ctx.wrap_socket(raw_sock, server_hostname="localhost") as stream:
                        for op in (0x1E, 0x1B, 0x1C, 0x18, 0x32):
                            frame = read_ttlv_frame(stream)
                            if _test_ttlv_enumeration(0x42005C, op) not in frame:
                                raise RuntimeError(f"request operation {op:#x} is missing")
                            if op in (0x1B, 0x1C):
                                if long_uid.encode("utf-8") not in frame:
                                    raise RuntimeError(f"request operation {op:#x} lost its UID")
                            if op == 0x1E:
                                payload = _test_ttlv_structure(0x42007C, v30)
                            elif op == 0x18:
                                payload = _test_ttlv_structure(0x42007C, _test_ttlv_enumeration(0x42005C, 1))
                            elif op == 0x32:
                                payload = _test_ttlv_structure(0x42007C, _test_ttlv_enumeration(0x420151, 1))
                            else:
                                payload = b""
                            stream.sendall(_test_ttlv_structure(0x42007B,
                                _test_ttlv_structure(0x42007A, v30, _ttlv_test_item(0x420092, 9, bytes(8))),
                                _test_ttlv_structure(0x42000F, _test_ttlv_enumeration(0x42005C, op),
                                    _test_ttlv_enumeration(0x42007F, 0), payload)))
            except Exception as exc:
                peer_errors.put(exc)

        peer = threading.Thread(target=client_peer, daemon=True)
        peer.start()
        sym_key_wire = _test_ttlv_structure(
            0x42008F,
            _test_ttlv_structure(
                0x420040,
                _test_ttlv_enumeration(0x420042, 1),
                _test_ttlv_structure(0x420045, _ttlv_test_item(0x420043, 8, bytes(16))),
                _test_ttlv_enumeration(0x420028, 3),
                _ttlv_test_item(0x42002A, 2, _int_val(128)),
            ),
        )
        with (_critical_extension_registry() as s2c_registry,
              ttlv.codec_limits_defaults() as limits,
              ttlv.ttlv_decode_with_limits(sym_key_wire, limits) as sym_item,
              listener.accept(timeout_ms=5000) as conn,
              conn.into_role_reversed() as session):
            session.set_extension_registry(s2c_registry)
            dv_res, dv_vers = session.send_discover_versions(
                ProtocolVersion(3, 0), [ProtocolVersion(3, 0), ProtocolVersion(2, 1)],
                timeout_ms=5000, limits=limits,
            )
            assert dv_res.result_status == 0
            assert dv_vers == (ProtocolVersion(3, 0),)

            notify_res = session.send_notify(
                ProtocolVersion(3, 0),
                extensions.UniqueIdentifier.identifier(long_uid),
                attribute_references=[extensions.AttributeReference.tag(0x420028)],
                timeout_ms=5000, limits=limits,
            )
            assert notify_res.result_status == 0

            put_res = session.send_put(
                ProtocolVersion(3, 0),
                1,
                extensions.UniqueIdentifier.identifier(long_uid),
                sym_item,
                timeout_ms=5000, limits=limits,
            )
            assert put_res.result_status == 0

            q_res, q_payload = session.send_query(
                ProtocolVersion(3, 0), [1], timeout_ms=5000, limits=limits,
            )
            assert q_res.result_status == 0
            assert q_payload is not None
            q_payload.close()

            ser_res, ser_payload = session.send_set_endpoint_role(
                ProtocolVersion(3, 0), 1, timeout_ms=5000, limits=limits,
            )
            assert ser_res.result_status == 0
            assert ser_payload is not None and ser_payload.endpoint_role == 1
        peer.join(timeout=5)
        if peer.is_alive():
            raise AssertionError("server-to-client peer did not finish")
        if not peer_errors.empty():
            raise AssertionError(f"server-to-client peer failed: {peer_errors.get()!r}")
