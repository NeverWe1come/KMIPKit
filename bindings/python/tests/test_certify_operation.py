from __future__ import annotations

import struct
import ssl
from types import SimpleNamespace
from pathlib import Path

import pytest
from _test_support import (
    batch_result_test_symbols,
    mtls_transport_config,
    read_ttlv_frame,
    start_tls13_mtls_peer,
    ttlv_enumeration,
    ttlv_item,
    ttlv_structure,
)
from kmipkit import client, errors, extensions, ttlv
from kmipkit._client_ffi import ffi

_TLS_FIXTURES = Path(__file__).resolve().parents[3] / "bindings" / "shared" / "fixtures" / "login-mtls"


def _certify_wire_response_message() -> bytes:
    version = ttlv_structure(
        0x420069,
        ttlv_item(0x42006A, 2, struct.pack(">i", 2)),
        ttlv_item(0x42006B, 2, struct.pack(">i", 1)),
    )
    header = ttlv_structure(
        0x42007A,
        version,
        ttlv_item(0x420092, 9, struct.pack(">q", 1)),
        ttlv_item(0x42000D, 2, struct.pack(">i", 4)),
    )
    items = tuple(
        ttlv_structure(
            0x42000F,
            ttlv_enumeration(0x42005C, 6),
            ttlv_item(0x420093, 8, item_id),
            ttlv_enumeration(0x42007F, 1),
            ttlv_enumeration(0x42007E, 5),
        )
        for item_id in (b"item-18", b"item-19", b"item-20", b"item-21")
    )
    return ttlv_structure(0x42007B, header, *items)


def _single_child_structure(
    child_tag: int, value: ttlv.Value, limits: ttlv.CodecLimits
) -> ttlv.Structure:
    with ttlv.raw_tag_from_raw(child_tag) as raw_tag:
        with ttlv.raw_tag_try_checked(raw_tag) as tag:
            with value:
                with ttlv.ttlv_item_create(tag, value, limits) as item:
                    with ttlv.ttlv_structure_create() as empty:
                        return ttlv.ttlv_structure_with_item(empty, item, limits)


def test_certify_builder_preserves_open_request_type_and_sensitive_bytes(monkeypatch) -> None:
    calls: list[tuple[str, tuple[object, ...]]] = []
    copied_request_values: list[bytes] = []
    secret = b"certificate-request-marker"

    def make_handle(handle_type: str, symbol: str, arguments: tuple[object, ...]) -> int:
        calls.append((symbol, arguments))
        span = arguments[3]
        copied_request_values.append(bytes(ffi.buffer(span.data, len(secret))))
        return 23

    monkeypatch.setattr(extensions, "_make_handle", make_handle)
    monkeypatch.setattr(extensions, "_wrap_owned_handle", lambda _kind, value: value)
    handle = extensions.client_batch_item_certify(
        extensions.UniqueIdentifier.text_string("public-key-7"),
        certificate_request_type=0xFEDC_BA98,
        certificate_request_value=secret,
    )

    assert handle == 23
    assert calls[0][0] == "kmipkit_client_batch_item_certify"
    assert calls[0][1][1:3] == (1, 0xFEDC_BA98)
    assert copied_request_values == [secret]


@pytest.mark.parametrize(("status", "fails"), ((0, False), (4, True)))
def test_certify_native_staging_bytes_are_zeroized_after_abi_call(
    monkeypatch: pytest.MonkeyPatch, status: int, fails: bool
) -> None:
    caller_input = bytearray(b"certificate-request-secret")
    staged_buffers: list[object] = []
    native_calls: list[bytes] = []
    original_owned_bytes = extensions._owned_bytes

    def track_staging_buffer(
        value: object, maximum: int = 4_096
    ) -> tuple[bytes, object]:
        raw, staging = original_owned_bytes(value, maximum)  # type: ignore[arg-type]
        staged_buffers.append(staging)
        return raw, staging

    handle_storage = extensions.ffi.new("uint8_t[]", 1)
    handle_pointer = extensions.ffi.cast(
        "kmipkit_client_batch_item_t *", handle_storage
    )

    def certify(
        _identifier: object,
        _has_request_type: int,
        _request_type: int,
        request_value: object,
        _attributes: object,
        _protection_masks: object,
        output: object,
    ) -> int:
        native_calls.append(
            bytes(
                extensions.ffi.buffer(
                    request_value.data, request_value.length  # type: ignore[attr-defined]
                )
            )
        )
        if status == 0:
            output[0] = handle_pointer  # type: ignore[index]
        return status

    monkeypatch.setattr(extensions, "_owned_bytes", track_staging_buffer)
    monkeypatch.setattr(
        extensions,
        "lib",
        SimpleNamespace(kmipkit_client_batch_item_certify=certify),
    )
    monkeypatch.setattr(extensions, "_wrap_owned_handle", lambda _kind, value: value)

    if fails:
        with pytest.raises(errors.InvalidInputError):
            extensions.client_batch_item_certify(
                certificate_request_value=caller_input
            )
    else:
        assert extensions.client_batch_item_certify(
            certificate_request_value=caller_input
        ) == handle_pointer

    assert native_calls == [b"certificate-request-secret"]
    assert len(staged_buffers) == 1
    zeroed = bytes(len(caller_input))
    assert bytes(
        extensions.ffi.buffer(staged_buffers[0], len(caller_input))  # type: ignore[arg-type]
    ) == zeroed
    assert caller_input == bytearray(b"certificate-request-secret")


def test_certify_builder_allows_identifier_only_request(monkeypatch) -> None:
    calls: list[tuple[str, tuple[object, ...]]] = []
    monkeypatch.setattr(
        extensions,
        "_make_handle",
        lambda _kind, symbol, arguments: calls.append((symbol, arguments)) or 23,
    )
    monkeypatch.setattr(extensions, "_wrap_owned_handle", lambda _kind, value: value)

    handle = extensions.client_batch_item_certify(extensions.UniqueIdentifier.integer(-17))

    assert handle == 23
    assert calls[0][0] == "kmipkit_client_batch_item_certify"
    assert calls[0][1][1:3] == (0, 0)
    assert calls[0][1][3] == ffi.NULL


def test_certify_builders_encode_table_179_fields_and_omissions_over_mtls() -> None:
    received: list[bytes] = []

    def handle(stream: ssl.SSLSocket) -> None:
        received.append(read_ttlv_frame(stream))
        stream.sendall(_certify_wire_response_message())

    port, failures, peer = start_tls13_mtls_peer(_TLS_FIXTURES, handle)
    registry = extensions.create_client_extension_registry(
        (), extensions.default_extension_registry_limits()
    )
    configuration = extensions.create_client_configuration(registry)
    result = None
    batch = None
    try:
        with configuration, client.Client.create(
            configuration, mtls_transport_config(port, _TLS_FIXTURES)
        ) as kmip_client:
            with ttlv.codec_limits_defaults() as limits:
                with (
                    _single_child_structure(
                        0x42001D, ttlv.ttlv_value_enumeration(1), limits
                    ) as attributes,
                    _single_child_structure(
                        0x42015E, ttlv.ttlv_value_integer(3), limits
                    ) as masks,
                ):
                    batch = client.Batch.create().set_ordered(True).add_error_continuation_value(1)
                    for item_id, identifier, request_type, item_attributes, item_masks in (
                        (
                            b"item-18",
                            "certify-public-key",
                            1,
                            attributes,
                            masks,
                        ),
                        (
                            b"item-19",
                            "certify-no-type",
                            None,
                            attributes,
                            None,
                        ),
                        (
                            b"item-20",
                            "certify-no-structures",
                            1,
                            None,
                            None,
                        ),
                        (
                            b"item-21",
                            "certify-type-only",
                            1,
                            None,
                            None,
                        ),
                    ):
                        item = extensions.client_batch_item_certify(
                            extensions.UniqueIdentifier.text_string(identifier),
                            certificate_request_type=request_type,
                            certificate_request_value=(
                                b"certify-request-sentinel"
                                if item_id in (b"item-18", b"item-20")
                                else None
                            ),
                            attributes=item_attributes,
                            protection_storage_masks=item_masks,
                        )
                        batch.add_item(extensions.with_unique_batch_item_id(item, item_id))
                    result = kmip_client.execute(batch, limits)

        assert failures.empty(), "the fake TLS 1.3 peer completes Certify request capture"
        assert len(received) == 1
        request = received[0]
        expected_items = (
            ttlv_structure(
                0x42000F,
                ttlv_enumeration(0x42005C, 6),
                ttlv_item(0x420093, 8, b"item-18"),
                ttlv_structure(
                    0x420079,
                    ttlv_item(0x420094, 7, b"certify-public-key"),
                    ttlv_enumeration(0x420019, 1),
                    ttlv_item(0x420140, 8, b"certify-request-sentinel"),
                    ttlv_structure(0x420125, ttlv_enumeration(0x42001D, 1)),
                    ttlv_structure(
                        0x42015F,
                        ttlv_item(0x42015E, 2, struct.pack(">i", 3)),
                    ),
                ),
            ),
            ttlv_structure(
                0x42000F,
                ttlv_enumeration(0x42005C, 6),
                ttlv_item(0x420093, 8, b"item-19"),
                ttlv_structure(
                    0x420079,
                    ttlv_item(0x420094, 7, b"certify-no-type"),
                    ttlv_structure(0x420125, ttlv_enumeration(0x42001D, 1)),
                ),
            ),
            ttlv_structure(
                0x42000F,
                ttlv_enumeration(0x42005C, 6),
                ttlv_item(0x420093, 8, b"item-20"),
                ttlv_structure(
                    0x420079,
                    ttlv_item(0x420094, 7, b"certify-no-structures"),
                    ttlv_enumeration(0x420019, 1),
                    ttlv_item(0x420140, 8, b"certify-request-sentinel"),
                ),
            ),
            ttlv_structure(
                0x42000F,
                ttlv_enumeration(0x42005C, 6),
                ttlv_item(0x420093, 8, b"item-21"),
                ttlv_structure(
                    0x420079,
                    ttlv_item(0x420094, 7, b"certify-type-only"),
                    ttlv_enumeration(0x420019, 1),
                ),
            ),
        )
        order_option = ttlv_item(
            0x420010, 6, b"\x00\x00\x00\x00\x00\x00\x00\x01"
        )
        if order_option not in request:
            raise AssertionError("Batch Order Option is encoded as true")
        assert all(
            request.count(expected) == 1 for expected in expected_items
        ), "all Certify items have the expected encoded fields"
        assert (
            request.index(expected_items[0])
            < request.index(expected_items[1])
            < request.index(expected_items[2])
            < request.index(expected_items[3])
        ), "Certify items retain batch order"
        assert result is not None and len(result.items) == 4
        assert [item.metadata_v2.operation for item in result.items] == [6, 6, 6, 6]
    finally:
        if batch is not None:
            batch.close()
        if result is not None:
            result.close()
        peer.join(timeout=4)
        if peer.is_alive():
            raise AssertionError("the Certify fake TLS 1.3 peer did not finish")
        if not failures.empty():
            raise failures.get()


def test_certify_response_maps_generated_identifier_and_keeps_it_redacted(monkeypatch) -> None:
    response_ttlv_pointer = ffi.cast("kmipkit_ttlv_structure_t *", 24)

    class OwnedStructure:
        closed = False

        def close(self) -> None:
            self.closed = True

    response_ttlv = OwnedStructure()

    def response_certify(_item, present, identifier) -> int:
        present[0] = 1
        identifier.kind = 3
        identifier.integer_value = -17
        return 0

    def response_certify_ttlv(_item, present, output) -> int:
        present[0] = 1
        output[0] = response_ttlv_pointer
        return 0

    monkeypatch.setattr(
        client,
        "lib",
        SimpleNamespace(
            kmipkit_client_batch_item_response_certify=response_certify,
            kmipkit_client_batch_item_response_certify_ttlv=response_certify_ttlv,
            kmipkit_ttlv_structure_release=lambda _pointer: None,
        ),
    )
    monkeypatch.setattr(
        client.ttlv,
        "_structure_from_native_address",
        lambda address: response_ttlv if address == 24 else None,
    )
    item = SimpleNamespace(_pointer=lambda: object())

    response = client._certify_response(item)

    assert isinstance(response, client.CertifyResponse)
    assert response.unique_identifier == extensions.UniqueIdentifier.integer(-17)
    assert response.response_ttlv is response_ttlv
    assert "-17" not in repr(response)
    response.close()
    assert response_ttlv.closed


def test_certify_response_preserves_absence_without_stale_identifier(monkeypatch) -> None:
    def response_certify(_item, present, identifier) -> int:
        present[0] = 0
        return 0

    monkeypatch.setattr(
        client,
        "lib",
        SimpleNamespace(kmipkit_client_batch_item_response_certify=response_certify),
    )
    item = SimpleNamespace(_pointer=lambda: object())

    assert client._certify_response(item) is None


def test_certify_response_releases_inconsistent_ttlv_handle(monkeypatch) -> None:
    response_ttlv_pointer = ffi.cast("kmipkit_ttlv_structure_t *", 24)
    released: list[object] = []

    def response(_item, present, identifier) -> int:
        present[0] = 1
        identifier.kind = 3
        identifier.integer_value = -17
        return 0

    def response_ttlv(_item, present, output) -> int:
        present[0] = 0
        output[0] = response_ttlv_pointer
        return 0

    monkeypatch.setattr(
        client,
        "lib",
        SimpleNamespace(
            kmipkit_client_batch_item_response_certify=response,
            kmipkit_client_batch_item_response_certify_ttlv=response_ttlv,
            kmipkit_ttlv_structure_release=lambda pointer: released.append(pointer),
        ),
    )

    with pytest.raises(errors.InvalidInputError):
        client._certify_response(SimpleNamespace(_pointer=lambda: object()))

    assert released == [response_ttlv_pointer]


def test_certify_response_releases_ttlv_when_conversion_fails(monkeypatch) -> None:
    response_ttlv_pointer = ffi.cast("kmipkit_ttlv_structure_t *", 24)
    released: list[object] = []

    def response(_item, present, identifier) -> int:
        present[0] = 1
        identifier.kind = 3
        identifier.integer_value = -17
        return 0

    def response_ttlv(_item, present, output) -> int:
        present[0] = 1
        output[0] = response_ttlv_pointer
        return 0

    def fail_conversion(_address: int) -> object:
        raise RuntimeError("conversion failed")

    monkeypatch.setattr(
        client,
        "lib",
        SimpleNamespace(
            kmipkit_client_batch_item_response_certify=response,
            kmipkit_client_batch_item_response_certify_ttlv=response_ttlv,
            kmipkit_ttlv_structure_release=lambda pointer: released.append(pointer),
        ),
    )
    monkeypatch.setattr(client.ttlv, "_structure_from_native_address", fail_conversion)

    with pytest.raises(RuntimeError, match="conversion failed"):
        client._certify_response(SimpleNamespace(_pointer=lambda: object()))

    assert released == [response_ttlv_pointer]


def test_batch_result_exposes_successful_certify_response(monkeypatch) -> None:
    response_pointer = ffi.cast("kmipkit_client_batch_response_t *", 1)
    item_pointer = ffi.cast("kmipkit_client_batch_item_response_t *", 2)
    response_ttlv_pointer = ffi.cast("kmipkit_ttlv_structure_t *", 24)
    released: list[str] = []

    class OwnedStructure:
        closed = False

        def close(self) -> None:
            self.closed = True

    response_ttlv = OwnedStructure()

    def metadata(_item, output) -> int:
        output.struct_size = ffi.sizeof("kmipkit_client_batch_item_metadata_v2_t")
        output.abi_version = 2
        output.reserved = 0
        output.operation = 0x06
        output.outcome_kind = int(client.BatchOutcome.COMPLETED)
        output.result_status = 0
        output.has_result_reason = 0
        output.result_reason = 0
        output.has_result_message = 0
        output.result_message_data = ffi.NULL
        output.result_message_length = 0
        return 0

    def certify_response(_item, present, identifier) -> int:
        present[0] = 1
        identifier.kind = int(extensions.UniqueIdentifierKind.INTEGER)
        identifier.integer_value = -17
        return 0

    def certify_response_ttlv(_item, present, output) -> int:
        present[0] = 1
        output[0] = response_ttlv_pointer
        return 0

    fake = SimpleNamespace(
        **batch_result_test_symbols(
            ffi,
            item_pointer,
            metadata,
            response_release=lambda _ptr: released.append("response"),
            item_release=lambda _ptr: released.append("item"),
        ),
        kmipkit_client_batch_item_response_certify=certify_response,
        kmipkit_client_batch_item_response_certify_ttlv=certify_response_ttlv,
        kmipkit_ttlv_structure_release=lambda _ptr: None,
    )
    monkeypatch.setattr(client, "lib", fake)
    monkeypatch.setattr(
        client.ttlv,
        "_structure_from_native_address",
        lambda address: response_ttlv if address == 24 else None,
    )

    result = client._batch_result(response_pointer)

    response = result.items[0].certify_response
    assert isinstance(response, client.CertifyResponse)
    assert response.unique_identifier == extensions.UniqueIdentifier.integer(-17)
    assert response.response_ttlv is response_ttlv
    assert "-17" not in repr(result.items[0])
    response.close()
    assert response_ttlv.closed
    result.close()
    assert released == ["item", "response"]
