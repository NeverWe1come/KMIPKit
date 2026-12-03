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
