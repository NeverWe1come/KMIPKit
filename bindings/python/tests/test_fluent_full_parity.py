"""Tests for full Python fluent API parity (64 operations + ProtectionStorageMasks + F-07/F-08)."""

from __future__ import annotations

from contextlib import ExitStack

import pytest

from kmipkit import attribute_operations, client, errors, extensions, fluent, protocol_values, ttlv


def test_operation_class_exposes_kmip30_constants() -> None:
    assert protocol_values.Operation.SET_ATTRIBUTE == 0x31
    assert protocol_values.Operation.CREATE_GROUP == 0x3C
    assert protocol_values.Operation.OBLITERATE == 0x3D
    assert protocol_values.Operation.CREATE_USER == 0x3E
    assert protocol_values.Operation.CREATE_CREDENTIAL == 0x3F
    assert protocol_values.Operation.DEACTIVATE == 0x40
    assert protocol_values.Operation.ENCAPSULATE == 0x41
    assert protocol_values.Operation.DECAPSULATE == 0x42


def test_protection_storage_masks_and_psm_setters() -> None:
    masks = fluent.ProtectionStorageMasks().mask(1).mask(2)
    assert masks.masks == (1, 2)
    with masks.to_ttlv() as encoded:
        view = ttlv.ttlv_structure_view(encoded)
        assert ttlv.ttlv_structure_view_item_count(view) == 2
        decoded = fluent.ProtectionStorageMasks.from_ttlv(encoded)
        assert decoded.masks == (1, 2)

    req = fluent.Request(None)
    with (
        ttlv.ttlv_structure_create() as empty,
        attribute_operations.AttributeSet.try_new(empty) as attr_set,
        req.create_key_pair()
        .algorithm(3)
        .length(2048)
        .common_protection_storage_masks(masks)
        .private_protection_storage_masks(masks)
        .public_protection_storage_masks(masks) as ckp,
        req.rekey(unique_identifier="k1")
        .attribute_set(attr_set)
        .protection_storage_masks(masks) as rk,
        req.recertify(unique_identifier="k1")
        .attribute_set(attr_set)
        .protection_storage_masks(masks) as rc,
    ):
        ckp.validate()
        rk.validate()
        rc.validate()


def test_batch_item_result_exposes_poll_and_qar_helpers() -> None:
    assert hasattr(client.BatchItemResult, "poll_response")
    assert hasattr(client.BatchItemResult, "query_async_requests_response")


def test_all_thirty_remaining_fluent_builders_validate_and_build() -> None:
    req = fluent.Request(None)
    uid = extensions.UniqueIdentifier.text_string("parity-key")
    with ExitStack() as stack:
        enter = stack.enter_context
        limits = enter(ttlv.codec_limits_defaults())
        empty_struct = enter(ttlv.ttlv_structure_create())
        empty_attrs = enter(attribute_operations.AttributeSet.try_new(empty_struct))

        def make_item(raw_tag: int, value: ttlv.Value) -> ttlv.TtlvItem:
            with (
                ttlv.raw_tag_from_raw(raw_tag) as rt,
                ttlv.raw_tag_try_checked(rt) as tag,
                value,
            ):
                return ttlv.ttlv_item_create(tag, value, limits)

        def make_struct(items: list[ttlv.TtlvItem]) -> ttlv.Structure:
            s = ttlv.ttlv_structure_create()
            for item in items:
                s = ttlv.ttlv_structure_with_item(s, item, limits)
            return enter(s)

        desc_item = enter(make_item(0x004200E8, ttlv.ttlv_value_text_string(b"hello", limits)))
        ticket_struct = make_struct(
            [
                make_item(0x0042014A, ttlv.ttlv_value_enumeration(1)),
                make_item(0x0042014B, ttlv.ttlv_value_byte_string(b"\x01\x02", limits)),
            ]
        )
        deriv_params = make_struct(
            [make_item(0x00420030, ttlv.ttlv_value_byte_string(b"\x01\x02\x03\x04", limits))]
        )
        dk_attr_struct = make_struct([make_item(0x0042002A, ttlv.ttlv_value_integer(128))])
        dk_attrs = enter(attribute_operations.AttributeSet.try_new(dk_attr_struct))

        kb_struct = ttlv.ttlv_structure_create()
        kb_struct = ttlv.ttlv_structure_with_item(
            kb_struct, make_item(0x00420042, ttlv.ttlv_value_enumeration(1)), limits
        )
        kb_struct = ttlv.ttlv_structure_with_item(
            kb_struct,
            make_item(0x00420045, ttlv.ttlv_value_byte_string(b"\x01\x02\x03\x04", limits)),
            limits,
        )
        with ttlv.ttlv_value_structure(kb_struct, limits) as kb_val:
            with ttlv.raw_tag_from_raw(0x00420040) as kb_rt, ttlv.raw_tag_try_checked(kb_rt) as kb_tag:
                kb_item = ttlv.ttlv_item_create(kb_tag, kb_val, limits)
        key_inner = ttlv.ttlv_structure_with_item(ttlv.ttlv_structure_create(), kb_item, limits)
        with ttlv.ttlv_value_structure(key_inner, limits) as obj_val:
            with ttlv.raw_tag_from_raw(0x0042008F) as obj_rt, ttlv.raw_tag_try_checked(obj_rt) as obj_tag:
                obj_item = ttlv.ttlv_item_create(obj_tag, obj_val, limits)
        any_object_struct = enter(
            ttlv.ttlv_structure_with_item(ttlv.ttlv_structure_create(), obj_item, limits)
        )

        pkcs_func = make_struct([make_item(0x0042015A, ttlv.ttlv_value_enumeration(1))])
        split_ref = enter(extensions.SplitKeyReference(uid, 1))

        builders = [
            req.adjust_attribute()
            .unique_identifier(uid)
            .attribute_reference(extensions.AttributeReference.tag(0x0042009C))
            .adjustment_type(1),
            req.cancel(b"\x01\x02"),
            req.certify()
            .unique_identifier(uid)
            .certificate_request_type(1)
            .certificate_request_value(b"\x01\x02"),
            req.check().unique_identifier(uid),
            req.delegated_login(empty_struct),
            req.derive_key()
            .object_type(7)
            .unique_identifier(uid)
            .derivation_method(3)
            .derivation_parameters(deriv_params)
            .attribute_set(dk_attrs),
            req.discover_versions(),
            req.export().unique_identifier(uid),
            req.get_constraints(),
            req.get_usage_allocation().unique_identifier(uid).usage_limits_count(5),
            req.import_object(uid, 2, empty_attrs, any_object_struct),
            req.interop(1, "interop-1"),
            req.join_split_key(2, [split_ref]),
            req.log("log-msg"),
            req.login(),
            req.logout(ticket_struct),
            req.modify_attribute().unique_identifier(uid).new_attribute(desc_item),
            req.obtain_lease().unique_identifier(uid),
            req.pkcs11(pkcs_func),
            req.poll(b"\x01\x02"),
            req.process(b"\x01\x02"),
            req.query().function(1),
            req.query_async_requests(),
            req.reprovision(),
            req.rng_retrieve(16),
            req.rng_seed(b"\x01\x02\x03\x04"),
            req.set_constraints(empty_struct),
            req.set_defaults(),
            req.set_endpoint_role(1),
            req.validate().unique_identifier(uid),
        ]
        assert len(builders) == 30
        for builder in builders:
            with builder:
                builder.validate()
                with builder.build() as item:
                    assert isinstance(item, extensions.ClientBatchItem)
                    assert item.operation > 0


def _ttlv_wire_item(tag: int, item_type: int, value: bytes) -> bytes:
    pad = (-len(value)) % 8
    return tag.to_bytes(4, "big")[1:] + bytes([item_type]) + len(value).to_bytes(4, "big") + value + (b"\x00" * pad)


def test_parse_notify_attribute_references_decodes_tag_and_name_forms() -> None:
    from kmipkit.server_to_client import parse_notify_attribute_references

    with ttlv.codec_limits_defaults() as limits:
        assert parse_notify_attribute_references(None) == []
        assert parse_notify_attribute_references(b"") == []
        s = ttlv.ttlv_structure_create()
        try:
            with (
                ttlv.raw_tag_from_raw(0x0042_009D) as other_rt,
                ttlv.raw_tag_try_checked(other_rt) as other_tag,
                ttlv.ttlv_value_text_string(b"ignored", limits) as other_val,
                ttlv.ttlv_item_create(other_tag, other_val, limits) as other_item,
            ):
                s = ttlv.ttlv_structure_with_item(s, other_item, limits)
            with (
                ttlv.raw_tag_from_raw(0x0042_013B) as rt,
                ttlv.raw_tag_try_checked(rt) as ref_tag,
                ttlv.ttlv_value_enumeration(0x0042_0001) as enum_val,
                ttlv.ttlv_item_create(ref_tag, enum_val, limits) as item1,
            ):
                s = ttlv.ttlv_structure_with_item(s, item1, limits)
            nested = ttlv.ttlv_structure_create()
            try:
                with (
                    ttlv.raw_tag_from_raw(0x0042_009D) as v_rt,
                    ttlv.raw_tag_try_checked(v_rt) as v_tag,
                    ttlv.ttlv_value_text_string(b"acme", limits) as v_val,
                    ttlv.ttlv_item_create(v_tag, v_val, limits) as v_item,
                ):
                    nested = ttlv.ttlv_structure_with_item(nested, v_item, limits)
                with (
                    ttlv.raw_tag_from_raw(0x0042_000A) as a_rt,
                    ttlv.raw_tag_try_checked(a_rt) as a_tag,
                    ttlv.ttlv_value_text_string(b"custom", limits) as a_val,
                    ttlv.ttlv_item_create(a_tag, a_val, limits) as a_item,
                ):
                    nested = ttlv.ttlv_structure_with_item(nested, a_item, limits)
                with (
                    ttlv.raw_tag_from_raw(0x0042_013B) as rt2,
                    ttlv.raw_tag_try_checked(rt2) as ref_tag2,
                    ttlv.ttlv_value_structure(nested, limits) as struct_val,
                    ttlv.ttlv_item_create(ref_tag2, struct_val, limits) as item2,
                ):
                    s = ttlv.ttlv_structure_with_item(s, item2, limits)
            except BaseException:
                nested.close()
                raise
            refs = parse_notify_attribute_references(s)
            assert len(refs) == 2
            assert refs[0].tag_value == 0x0042_0001
            assert refs[1].vendor_identification == "acme"
            assert refs[1].attribute_name == "custom"
            name_inner = (
                _ttlv_wire_item(0x0042_009D, 0x07, b"acme")
                + _ttlv_wire_item(0x0042_000A, 0x07, b"custom")
            )
            wire = _ttlv_wire_item(
                0x0042_0125,
                0x01,
                _ttlv_wire_item(0x0042_013B, 0x05, (0x0042_0001).to_bytes(4, "big"))
                + _ttlv_wire_item(0x0042_013B, 0x01, name_inner),
            )
            refs_from_bytes = parse_notify_attribute_references(wire)
            assert len(refs_from_bytes) == 2
            assert refs_from_bytes[0].tag_value == 0x0042_0001
            assert refs_from_bytes[1].attribute_name == "custom"

            incomplete = _ttlv_wire_item(
                0x0042_0125,
                0x01,
                _ttlv_wire_item(
                    0x0042_013B,
                    0x01,
                    _ttlv_wire_item(0x0042_009D, 0x07, b"acme"),
                ),
            )
            with pytest.raises(errors.KmipKitError):
                parse_notify_attribute_references(incomplete)

            invalid_type = _ttlv_wire_item(
                0x0042_0125,
                0x01,
                _ttlv_wire_item(0x0042_013B, 0x07, b"not-an-enum-or-structure"),
            )
            with pytest.raises(errors.KmipKitError):
                parse_notify_attribute_references(invalid_type)

            not_a_structure = _ttlv_wire_item(0x0042_0125, 0x07, b"wrong")
            with pytest.raises(errors.KmipKitError):
                parse_notify_attribute_references(not_a_structure)
        finally:
            s.close()


def test_conformance_fluent_variants_build() -> None:
    request = fluent.Request(None)
    with ExitStack() as stack:
        enter = stack.enter_context
        empty = enter(ttlv.ttlv_structure_create())
        attributes = enter(attribute_operations.AttributeSet.try_new(empty))
        locate = enter(request.locate(attributes))
        pair = enter(request.create_key_pair().algorithm(3).length(2048).seed(b"seed"))
        standard_function = enter(request.pkcs11_code(1))
        vendor_function = enter(request.pkcs11_vendor(-42))
        constraints = enter(request.set_constraints().add_constraint(
            object_types=(2, 3), object_groups=("group",), attributes=attributes,
        ))
        with pytest.raises(errors.InvalidInputError):
            constraints.validate()
        constraints.allow_legacy_object_groups(True)
        delegated = enter(request.delegated_login().add_right(
            operations=(0x0A, 0x12), objects=(extensions.UniqueIdentifier.reference("object"),),
            object_groups=("group",), usage_limits=(5, 3, 1),
        ))
        with pytest.raises(errors.InvalidInputError):
            delegated.validate()
        delegated.allow_legacy_object_groups(True)
        for builder, opcode in (
            (locate.object_class_mask(1), 0x08),
            (pair, 0x02),
            (request.revoke(extensions.UniqueIdentifier.identifier("object")), 0x13),
            (request.destroy(), 0x14),
            (standard_function, 0x33),
            (vendor_function, 0x33),
            (constraints, 0x37),
            (delegated, 0x2F),
        ):
            with builder.build() as item:
                assert item.operation == opcode
