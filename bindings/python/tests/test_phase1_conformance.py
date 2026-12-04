"""Phase 1 KMIP conformance, PQC, Query >32, and builder regression tests."""

from __future__ import annotations

import struct
import pytest

from _test_support import ttlv_item as _ttlv_item, ttlv_structure as _ttlv_structure

from kmipkit import errors, extensions, fluent, fluent_remaining, ttlv
from kmipkit.attribute_operations import AttributeSet
from kmipkit.protocol import ProtocolVersion
from kmipkit.server_to_client import (
    IncomingServerBatch,
    ItemView,
    PutIdentifierType,
    PutItemDetails,
    S2cCapabilities,
    S2cOperationResult,
    S2cUtilities,
    ServerRequestDispatcher,
    ServerRequestHandler,
)


def _u32_enum(tag: int, code: int) -> ttlv.TtlvItem:
    limits = ttlv.codec_limits_defaults()
    try:
        with ttlv.raw_tag_from_raw(tag) as raw_tag:
            with ttlv.raw_tag_try_checked(raw_tag) as checked:
                with ttlv.ttlv_value_enumeration(code) as val:
                    return ttlv.ttlv_item_create(checked, val, limits)
    finally:
        limits.close()


def _text_item(tag: int, text: bytes) -> ttlv.TtlvItem:
    limits = ttlv.codec_limits_defaults()
    try:
        with ttlv.raw_tag_from_raw(tag) as raw_tag:
            with ttlv.raw_tag_try_checked(raw_tag) as checked:
                with ttlv.ttlv_value_text_string(text, limits) as val:
                    return ttlv.ttlv_item_create(checked, val, limits)
    finally:
        limits.close()


def _i32_int(tag: int, num: int) -> ttlv.TtlvItem:
    limits = ttlv.codec_limits_defaults()
    try:
        with ttlv.raw_tag_from_raw(tag) as raw_tag:
            with ttlv.raw_tag_try_checked(raw_tag) as checked:
                with ttlv.ttlv_value_integer(num) as val:
                    return ttlv.ttlv_item_create(checked, val, limits)
    finally:
        limits.close()


def test_pqc_sign_and_signature_verify_fields_and_optional_create_key_pair_length() -> None:
    limits = ttlv.codec_limits_defaults()
    uid = extensions.UniqueIdentifier.text_string("pqc-key-1")
    with ttlv.ttlv_structure_create() as params, ttlv.ttlv_value_byte_string(
        b"msg", limits
    ) as data:
        with fluent.SignBuilder() as sb:
            sb.unique_identifier(uid).cryptographic_parameters_structure(params).data_value(
                data
            ).deterministic(True).context_string(b"ctx-1").external_mu(False).random(
                b"rnd-1"
            )
            with sb.to_batch_item() as item:
                assert item.operation == 0x21

        with fluent.SignatureVerifyBuilder() as svb:
            svb.unique_identifier(uid).cryptographic_parameters_structure(params).data_value(
                data
            ).signature_data(b"sig").deterministic(False).context_string(
                b"ctx-2"
            ).external_mu(True).random(b"rnd-2")
            with svb.to_batch_item() as item:
                assert item.operation == 0x22

        with extensions.client_batch_item_sign(
            uid,
            params,
            data,
            deterministic=True,
            context_string=b"ctx",
            external_mu=True,
            random=b"rnd",
        ) as item:
            assert item.operation == 0x21

        with extensions.client_batch_item_signature_verify(
            uid,
            params,
            data,
            None,
            b"sig",
            deterministic=False,
            context_string=b"ctx",
            external_mu=False,
            random=b"rnd",
        ) as item:
            assert item.operation == 0x22

    with fluent.CreateKeyPairBuilder() as kp:
        kp.algorithm(3).private_usage_mask(4).public_usage_mask(4)
        kp.validate()
        with kp.to_batch_item() as kp_item:
            assert kp_item.operation == 0x02
    limits.close()


def test_derive_key_with_id_placeholder_and_set_endpoint_role_strictness() -> None:
    limits = ttlv.codec_limits_defaults()
    with (
        ttlv.ttlv_structure_create() as params,
        ttlv.ttlv_structure_create() as empty_attrs,
        _u32_enum(0x0042_0028, 3) as alg_item,
        _i32_int(0x0042_002A, 128) as len_item,
        ttlv.ttlv_structure_with_item(empty_attrs, alg_item, limits) as attrs_1,
        ttlv.ttlv_structure_with_item(attrs_1, len_item, limits) as attrs,
    ):
        with fluent_remaining.DeriveKeyBuilder(None) as dk:
            dk.object_type(2).with_id_placeholder().derivation_method(
                3
            ).derivation_parameters(params).attributes(attrs)
            with dk.to_batch_item() as item:
                assert item.operation == 0x05

        with extensions.client_batch_item_derive_key_with_id_placeholder(
            2, 3, params, attrs
        ) as item:
            assert item.operation == 0x05

    with fluent_remaining.SetEndpointRoleBuilder(None, 2) as ser:
        assert not hasattr(ser, "vendor_identification")
        with ser.to_batch_item() as item:
            assert item.operation == 0x32

    with pytest.raises(errors.InvalidInputError):
        extensions.client_batch_item_set_endpoint_role(2, "non-normative-vendor")
    limits.close()


def test_query_functions_beyond_32_bits_and_vendor_codes() -> None:
    high_fn = 0x0C
    vendor_fn = 0x8000_0001
    query_payload = _ttlv_item(
        0x0042_0074, 0x05, struct.pack(">i", 1)
    ) + _ttlv_item(0x0042_0074, 0x05, struct.pack(">i", high_fn)) + _ttlv_item(
        0x0042_0074, 0x05, struct.pack(">i", vendor_fn - 0x1_0000_0000)
    )
    pv = _ttlv_structure(
        0x420069,
        _ttlv_item(0x42006A, 2, struct.pack(">i", 3)),
        _ttlv_item(0x42006B, 2, struct.pack(">i", 0)),
    )
    header = _ttlv_structure(0x420077, pv)
    batch_item = _ttlv_structure(
        0x42000F,
        _ttlv_item(0x42005C, 5, struct.pack(">i", 0x18)),
        _ttlv_item(0x420079, 1, query_payload),
    )
    wire = _ttlv_structure(0x420078, header, batch_item)

    seen_functions: list[tuple[int, ...]] = []

    class HighFnHandler(ServerRequestHandler):
        def handle_discover_versions(self, item_view: ItemView, client_versions):
            return (), S2cOperationResult.success()

        def handle_notify(self, item_view, unique_identifier, attributes_ttlv):
            return S2cOperationResult.success()

        def handle_put(self, item_view: ItemView, put_details: PutItemDetails):
            return S2cOperationResult.success()

        def handle_query(self, item_view: ItemView, query_function_flags: int):
            raise AssertionError("expected handle_query_functions to be invoked")

        def handle_query_functions(
            self, item_view: ItemView, query_functions: tuple[int, ...]
        ) -> tuple[S2cCapabilities, S2cOperationResult]:
            seen_functions.append(query_functions)
            return S2cCapabilities(operations=[0x18]), S2cOperationResult.success()

    with ttlv.codec_limits_defaults() as limits:
        with IncomingServerBatch.decode_ttlv(wire, limits) as batch:
            fns = batch.query_functions_item(0)
            assert fns == (1, high_fn, vendor_fn)
            with ServerRequestDispatcher.create() as dispatcher:
                with dispatcher.dispatch_v6(batch, HighFnHandler()) as resp:
                    with resp.batch_item_at(0) as bi:
                        assert bi.result_status == 0
        assert seen_functions == [(1, high_fn, vendor_fn)]

        with S2cUtilities.build_query_response_functions_ttlv(
            [1, high_fn, vendor_fn],
            S2cCapabilities(operations=[0x18]),
            ProtocolVersion(3, 0),
        ) as resp_payload:
            with ttlv.ttlv_structure_view(resp_payload) as rview:
                assert ttlv.ttlv_structure_view_item_count(rview) >= 1


def test_kmip30_put_and_notify_preserve_primary_discriminated_unique_identifiers() -> None:
    from kmipkit.server_to_client import PutIdentifierType

    pv = _ttlv_structure(
        0x420069,
        _ttlv_item(0x42006A, 2, struct.pack(">i", 3)),
        _ttlv_item(0x42006B, 2, struct.pack(">i", 0)),
    )
    header = _ttlv_structure(0x420077, pv)
    opaque_obj = _ttlv_structure(
        0x42005B,
        _ttlv_item(0x420059, 5, struct.pack(">i", 1)),
        _ttlv_item(0x42005A, 8, b"\x01"),
    )

    variants = [
        (12, PutIdentifierType.IDENTIFIER, extensions.UniqueIdentifier.identifier, b"uid-id"),
        (13, PutIdentifierType.REFERENCE, extensions.UniqueIdentifier.reference, b"uid-ref"),
        (14, PutIdentifierType.NAME_REFERENCE, extensions.UniqueIdentifier.name_reference, b"uid-name"),
    ]

    with ttlv.codec_limits_defaults() as limits:
        for code, expected_put_type, uid_ctor, text_bytes in variants:
            put_payload = (
                _ttlv_item(0x420070, 5, struct.pack(">i", 2))
                + _ttlv_item(0x420094, code, text_bytes)
                + _ttlv_item(0x420076, 13, b"rep-ref")
                + opaque_obj
            )
            put_wire = _ttlv_structure(
                0x420078,
                header,
                _ttlv_structure(
                    0x42000F,
                    _ttlv_item(0x42005C, 5, struct.pack(">i", 0x1C)),
                    _ttlv_item(0x420079, 1, put_payload),
                ),
            )
            notify_wire = _ttlv_structure(
                0x420078,
                header,
                _ttlv_structure(
                    0x42000F,
                    _ttlv_item(0x42005C, 5, struct.pack(">i", 0x1B)),
                    _ttlv_item(0x420079, 1, _ttlv_item(0x420094, code, text_bytes)),
                ),
            )

            seen_put: list[tuple[PutIdentifierType | None, bytes | None]] = []
            seen_notify: list[extensions.UniqueIdentifier] = []

            class UidHandler(ServerRequestHandler):
                def handle_discover_versions(self, item_view: ItemView, client_versions):
                    return (), S2cOperationResult.success()

                def handle_notify(self, item_view, unique_identifier, attributes_ttlv):
                    raise AssertionError("expected handle_notify_v2")

                def handle_notify_v2(
                    self,
                    item_view: ItemView,
                    unique_identifier: extensions.UniqueIdentifier,
                    attributes_ttlv,
                    deleted_attribute_references_ttlv,
                ):
                    seen_notify.append(unique_identifier)
                    return S2cOperationResult.success()

                def handle_put(self, item_view: ItemView, put_details: PutItemDetails):
                    seen_put.append((put_details.identifier_type, put_details.unique_identifier))
                    return S2cOperationResult.success()

                def handle_query(self, item_view: ItemView, query_function_flags: int):
                    return S2cCapabilities(), S2cOperationResult.success()

            with (
                IncomingServerBatch.decode_ttlv(put_wire, limits) as put_batch,
                IncomingServerBatch.decode_ttlv(notify_wire, limits) as notify_batch,
                ServerRequestDispatcher.create() as dispatcher,
            ):
                with put_batch.put_item(0) as put_details:
                    assert put_details.identifier_type == expected_put_type
                    assert put_details.unique_identifier == text_bytes
                notify_uid, attrs, del_refs = notify_batch.notify_item_v2(0)
                if attrs is not None:
                    attrs.close()
                if del_refs is not None:
                    del_refs.close()
                expected_uid = uid_ctor(text_bytes.decode("utf-8"))
                assert notify_uid == expected_uid

                with dispatcher.dispatch_v6(put_batch, UidHandler()):
                    pass
                with dispatcher.dispatch_v6(notify_batch, UidHandler()):
                    pass

            assert seen_put == [(expected_put_type, text_bytes)]
            assert seen_notify == [expected_uid]


def test_put_and_notify_large_and_numeric_uids_across_versions() -> None:
    opaque_obj = _ttlv_structure(
        0x42005B,
        _ttlv_item(0x420059, 5, struct.pack(">I", 0x80000001)),
        _ttlv_item(0x42005A, 8, b"\x01"),
    )

    with ttlv.codec_limits_defaults() as limits:
        for major, minor in [(2, 0), (2, 1), (3, 0)]:
            pv = _ttlv_structure(
                0x420069,
                _ttlv_item(0x42006A, 2, struct.pack(">i", major)),
                _ttlv_item(0x42006B, 2, struct.pack(">i", minor)),
            )
            header = (
                _ttlv_structure(0x420077, pv, _ttlv_item(0x42000D, 2, struct.pack(">i", 1)))
                if major < 3
                else _ttlv_structure(0x420077, pv)
            )

            # 1. Large (>256B: 257B and 1024B) UIDs & Batch Item IDs without truncation
            uid_code = 12 if major >= 3 else 7
            uid_ctor = (
                extensions.UniqueIdentifier.identifier
                if major >= 3
                else extensions.UniqueIdentifier.text_string
            )
            for length in [257, 1024]:
                large_uid = ("u" * length).encode("utf-8")
                large_rep = ("r" * length).encode("utf-8")
                large_batch_id = b"b" * length
                put_payload = (
                    _ttlv_item(0x420070, 5, struct.pack(">i", 2))
                    + _ttlv_item(0x420094, uid_code, large_uid)
                    + _ttlv_item(0x420076, uid_code, large_rep)
                    + opaque_obj
                )
                batch_id_part = _ttlv_item(0x420093, 8, large_batch_id) if major < 3 else b""
                put_wire = _ttlv_structure(
                    0x420078,
                    header,
                    _ttlv_structure(
                        0x42000F,
                        _ttlv_item(0x42005C, 5, struct.pack(">i", 0x1C)),
                        batch_id_part,
                        _ttlv_item(0x420079, 1, put_payload),
                    ),
                )
                notify_wire = _ttlv_structure(
                    0x420078,
                    header,
                    _ttlv_structure(
                        0x42000F,
                        _ttlv_item(0x42005C, 5, struct.pack(">i", 0x1B)),
                        batch_id_part,
                        _ttlv_item(0x420079, 1, _ttlv_item(0x420094, uid_code, large_uid)),
                    ),
                )
                with (
                    IncomingServerBatch.decode_ttlv(put_wire, limits) as put_batch,
                    IncomingServerBatch.decode_ttlv(notify_wire, limits) as notify_batch,
                ):
                    if major < 3:
                        assert put_batch.unique_batch_item_id_at(0) == large_batch_id
                    with put_batch.put_item(0) as put_details:
                        assert put_details.unique_identifier == large_uid
                        assert put_details.replaced_unique_identifier == large_rep
                        assert put_details.unique_identifier_value == uid_ctor(large_uid.decode("utf-8"))
                        assert put_details.replaced_unique_identifier_value == uid_ctor(large_rep.decode("utf-8"))
                    assert notify_batch.notify_item(0) == large_uid
                    notify_uid, attrs, del_refs = notify_batch.notify_item_v2(0)
                    if attrs is not None:
                        attrs.close()
                    if del_refs is not None:
                        del_refs.close()
                    assert notify_uid == uid_ctor(large_uid.decode("utf-8"))

            # 2. Numeric UIDs: Enumeration (1, 0x80000001) and signed Integer (-1, 2)
            numeric_cases = [
                (
                    5,
                    struct.pack(">I", 1),
                    extensions.UniqueIdentifier.enumeration(1),
                    2,
                    struct.pack(">i", -1),
                    extensions.UniqueIdentifier.integer(-1),
                ),
                (
                    2,
                    struct.pack(">i", -1),
                    extensions.UniqueIdentifier.integer(-1),
                    5,
                    struct.pack(">I", 0x80000001),
                    extensions.UniqueIdentifier.enumeration(0x80000001),
                ),
            ]
            for u_code, u_bytes, exp_uid, r_code, r_bytes, exp_rep in numeric_cases:
                put_payload = (
                    _ttlv_item(0x420070, 5, struct.pack(">i", 2))
                    + _ttlv_item(0x420094, u_code, u_bytes)
                    + _ttlv_item(0x420076, r_code, r_bytes)
                    + opaque_obj
                )
                put_wire = _ttlv_structure(
                    0x420078,
                    header,
                    _ttlv_structure(
                        0x42000F,
                        _ttlv_item(0x42005C, 5, struct.pack(">i", 0x1C)),
                        _ttlv_item(0x420079, 1, put_payload),
                    ),
                )
                seen_put: list[tuple[extensions.UniqueIdentifier | None, extensions.UniqueIdentifier | None]] = []

                class NumericHandler(ServerRequestHandler):
                    def handle_discover_versions(self, item_view: ItemView, client_versions):
                        return (), S2cOperationResult.success()

                    def handle_notify(self, item_view, unique_identifier, attributes_ttlv):
                        raise AssertionError("expected handle_notify_v2")

                    def handle_notify_v2(self, item_view, unique_identifier, attributes_ttlv, deleted_refs):
                        return S2cOperationResult.success()

                    def handle_put(self, item_view: ItemView, put_details: PutItemDetails):
                        seen_put.append((
                            put_details.unique_identifier_value,
                            put_details.replaced_unique_identifier_value,
                        ))
                        return S2cOperationResult.success()

                    def handle_query(self, item_view: ItemView, query_function_flags: int):
                        return S2cCapabilities(), S2cOperationResult.success()

                with (
                    IncomingServerBatch.decode_ttlv(put_wire, limits) as put_batch,
                    ServerRequestDispatcher.create() as dispatcher,
                ):
                    with put_batch.put_item(0) as put_details:
                        assert put_details.unique_identifier_value == exp_uid
                        assert put_details.replaced_unique_identifier_value == exp_rep
                    with dispatcher.dispatch_v6(put_batch, NumericHandler()):
                        pass
                assert seen_put == [(exp_uid, exp_rep)]


def test_python_client_rejects_unassigned_cryptographic_parameters_before_send() -> None:
    import kmipkit

    for major, minor in [(2, 0), (2, 1), (3, 0)]:
        invalid_algs = [0, 0x5E] + ([0x39] if major < 3 else [])
        for alg in invalid_algs:
            with pytest.raises(Exception):
                kmipkit.EncryptBuilder() \
                    .with_unique_identifier("obj-1") \
                    .with_cryptographic_parameters({"cryptographic_algorithm": alg}) \
                    .with_data(b"pt") \
                    .build_batch_item() \
                    .encode_request((major, minor))


def test_python_client_rejects_unassigned_key_compression_type_before_send() -> None:
    import kmipkit

    for major, minor in [(2, 0), (2, 1), (3, 0)]:
        for bad_compression in (0, 5, 0x7FFF_FFFF, 0x9000_0000):
            with pytest.raises(Exception):
                kmipkit.GetBuilder() \
                    .with_unique_identifier("k-1") \
                    .with_key_compression_type(bad_compression) \
                    .build_batch_item() \
                    .encode_request((major, minor))


def test_python_client_rejects_unassigned_wrapping_method_and_encoding_option() -> None:
    import kmipkit
    from kmipkit import ttlv

    with ttlv.codec_limits_defaults() as limits:
        for major, minor in [(2, 0), (2, 1), (3, 0)]:
            for wm, eo in ((0, 1), (6, 1), (1, 0), (1, 3)):
                with pytest.raises(Exception):
                    uid_tag = ttlv.ttlv_raw_tag_create(0x0042_0094)
                    with uid_tag:
                        pass
                    kmipkit.GetBuilder() \
                        .with_unique_identifier("k-1") \
                        .with_key_wrapping_specification({
                            "wrapping_method": wm,
                            "encryption_key_information": {"unique_identifier": "kek-1"},
                            "encoding_option": eo,
                        }) \
                        .build_batch_item() \
                        .encode_request((major, minor))
