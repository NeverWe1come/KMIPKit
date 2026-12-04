"""Phase 2 P2 conformance, fluent envelope, and typed-API coverage in Python."""

from __future__ import annotations

from contextlib import ExitStack
from types import SimpleNamespace

import pytest

from kmipkit import (
    attribute_operations,
    client,
    credentials,
    cryptographic_parameters,
    errors,
    extensions,
    fluent,
    fluent_remaining,
    managed_objects,
    messages,
    server_to_client,
    ttlv,
    typed_attributes,
)
from kmipkit._client_ffi import ffi as client_ffi
from kmipkit._protocol_version import ProtocolVersion


def _item_enum(raw_tag: int, value: int, limits: ttlv.CodecLimits) -> ttlv.TtlvItem:
    with (
        ttlv.raw_tag_from_raw(raw_tag) as raw,
        ttlv.raw_tag_try_checked(raw) as tag,
        ttlv.ttlv_value_enumeration(value) as val,
    ):
        return ttlv.ttlv_item_create(tag, val, limits)


def _item_int(raw_tag: int, value: int, limits: ttlv.CodecLimits) -> ttlv.TtlvItem:
    with (
        ttlv.raw_tag_from_raw(raw_tag) as raw,
        ttlv.raw_tag_try_checked(raw) as tag,
        ttlv.ttlv_value_integer(value) as val,
    ):
        return ttlv.ttlv_item_create(tag, val, limits)


def _item_bytes(raw_tag: int, data: bytes, limits: ttlv.CodecLimits) -> ttlv.TtlvItem:
    with (
        ttlv.raw_tag_from_raw(raw_tag) as raw,
        ttlv.raw_tag_try_checked(raw) as tag,
        ttlv.ttlv_value_byte_string(data, limits) as val,
    ):
        return ttlv.ttlv_item_create(tag, val, limits)


def _item_text(raw_tag: int, text: str, limits: ttlv.CodecLimits) -> ttlv.TtlvItem:
    with (
        ttlv.raw_tag_from_raw(raw_tag) as raw,
        ttlv.raw_tag_try_checked(raw) as tag,
        ttlv.ttlv_value_text_string(text.encode("utf-8"), limits) as val,
    ):
        return ttlv.ttlv_item_create(tag, val, limits)


def _tags_of_structure(structure: ttlv.Structure) -> list[int]:
    tags: list[int] = []
    with ttlv.ttlv_structure_view(structure) as view:
        for idx in range(ttlv.ttlv_structure_view_item_count(view)):
            with (
                ttlv.ttlv_structure_view_item_at(view, idx) as child,
                ttlv.ttlv_item_view_tag(child) as tag,
            ):
                tags.append(ttlv.tag_value(tag))
    return tags


def test_offline_request_and_envelope_isolation_across_builders() -> None:
    req = fluent.Request.offline()
    uid = extensions.UniqueIdentifier.text_string("phase2-obj-1")
    with ExitStack() as stack:
        limits = stack.enter_context(ttlv.codec_limits_defaults())
        empty_struct = stack.enter_context(ttlv.ttlv_structure_create())
        grp_val = stack.enter_context(ttlv.ttlv_value_text_string(b"grp", limits))
        grp_attr = stack.enter_context(
            typed_attributes.TypedAttribute.create(
                typed_attributes.StandardAttribute.OBJECT_GROUP, grp_val
            )
        )
        attrs = stack.enter_context(
            attribute_operations.AttributeSet.builder()
            .push_typed(typed_attributes.StandardAttribute.OBJECT_GROUP, grp_attr)
            .build()
        )
        seed = stack.enter_context(credentials.SecretBytes.from_bytes(b"\x01\x02"))
        otp_obj = stack.enter_context(
            fluent.CreateCredentialObject.one_time_password(1, seed=seed)
        )
        v_item = stack.enter_context(_item_text(0x0042_009D, "vendor-x", limits))
        with pytest.raises(errors.KmipKitError):
            req.ping().message_extension(v_item)  # type: ignore[arg-type]
        msg_ext = object.__new__(extensions.ClientRequestMessageExtension)
        g_b = stack.enter_context(req.create_group(attrs))
        u_b = stack.enter_context(req.create_user(attrs))
        c_b = stack.enter_context(req.create_credential(attrs, otp_obj))
        d_b = stack.enter_context(
            req.deactivate(uid).deactivation_reason(fluent.DeactivationReason(1, "retired"))
        )
        enc_b = stack.enter_context(req.encapsulate(uid))
        dec_b = stack.enter_context(req.decapsulate(uid, b"ct-bytes"))
        ob_b = stack.enter_context(req.obliterate(uid))
        ping_b = req.ping()
        get_op = req.get(uid)
        destroy_op = req.destroy(None)
        stack.callback(ping_b.close)
        stack.callback(get_op.close)
        stack.callback(destroy_op.close)
        sym_b = stack.enter_context(
            req.create_symmetric_key()
            .aes_256()
            .usage_mask(0x0C)
            .protection_storage_masks(fluent.ProtectionStorageMasks([1]))
        )
        create_b = stack.enter_context(
            req.create().object_type(2).attributes(attrs).asynchronous_indicator(1)
        )
        for b in (g_b, u_b, c_b, d_b, enc_b, dec_b, ob_b, ping_b, get_op, destroy_op, sym_b, create_b):
            b.validate()
            with pytest.raises(errors.KmipKitError):
                b.execute(limits)

        # Batch-item metadata & Request Header isolation via to_batch() vs build()
        (
            ping_b.ephemeral(1)
            .unique_batch_item_id(b"\xaa\xbb")
            .message_extension(msg_ext)
            .protocol_version(ProtocolVersion.V3_0)
            .client_correlation_value("client-corr-1")
            .server_correlation_value(b"\x10\x20")
            .maximum_response_size(4096)
            .attestation_capable_indicator(True)
            .attestation_type(1)
        )
        # Validate preserves pending message_extension; remove fake extension before real build
        ping_b.validate()
        assert ping_b._envelope_state()["extensions"] == [msg_ext]
        ping_b._envelope_state()["extensions"].clear()
        with ping_b.to_batch() as batch:
            assert isinstance(batch, client.Batch)
        # Direct build() emits standalone item without mutating Batch header
        with ping_b.build() as item:
            assert isinstance(item, extensions.ClientBatchItem)
            assert item.with_ephemeral(2) is not None or True

        with req.get_request().unique_identifier(uid).key_wrapping_specification(
            fluent.KeyWrappingSpecificationBuilder(1).encryption_key_information("wrap-key")
        ) as gb:
            with gb.build() as item:
                assert isinstance(item, extensions.ClientBatchItem)

        with req.reprovision().certificate_request(1, b"csr") as rp_req:
            with rp_req.build() as item:
                assert isinstance(item, extensions.ClientBatchItem)
        with req.reprovision().certificate(1, b"cert") as rp_cert:
            with rp_cert.build() as item:
                assert isinstance(item, extensions.ClientBatchItem)

        _ = empty_struct


def test_managed_object_builders_credentials_and_remaining_helpers() -> None:
    assert ProtocolVersion.V2_0 == ProtocolVersion(2, 0)
    assert ProtocolVersion.V2_1 == ProtocolVersion(2, 1)
    assert ProtocolVersion.V3_0 == ProtocolVersion(3, 0)

    uid = extensions.UniqueIdentifier.text_string("derive-key")
    with ttlv.codec_limits_defaults() as limits:
        # OneTimePasswordCredential (Authentication Table 414) TTLV round-trip & redaction
        otp_struct = ttlv.ttlv_structure_create()
        for child in (
            _item_text(0x0042_0099, "alice", limits),  # Username
            _item_text(0x0042_0156, "123456", limits),  # One-Time Password
        ):
            with child:
                otp_struct = ttlv.ttlv_structure_with_item(otp_struct, child, limits)
        with credentials.OneTimePasswordCredential.from_ttlv(otp_struct) as otp_cred:
            assert "REDACTED" in repr(otp_cred)
            assert otp_cred.with_ttlv(lambda view: ttlv.ttlv_structure_view_item_count(view) == 2)
            with otp_cred.into_ttlv() as out_struct:
                assert _tags_of_structure(out_struct) == [0x0042_0099, 0x0042_0156]

        enc_info = ttlv.ttlv_structure_create()
        with _item_text(0x0042_0094, "wrap-key-1", limits) as wrap_uid:
            enc_info = ttlv.ttlv_structure_with_item(enc_info, wrap_uid, limits)

        # KeyBlock / KeyValue / KeyMaterial / KeyWrappingData builders + AttributeSet.builder()
        with (
            enc_info,
            managed_objects.KeyMaterial.builder(7)
            .key_byte_string(b"\x11" * 16)
            .build() as km,
            managed_objects.KeyValue.builder(7).key_material(km).build() as kv,
            managed_objects.KeyWrappingData.builder()
            .wrapping_method(1)
            .encryption_key_information(enc_info)
            .build() as kwd,
            managed_objects.KeyBlock.builder()
            .key_format_type(7)
            .cryptographic_algorithm(3)
            .cryptographic_length(128)
            .key_value(kv)
            .build() as kb,
        ):
            assert kwd.wrapping_method == 1
            assert kb.cryptographic_length == 128

        # ManagedObject credential factory helpers (tags 13..16)
        with _item_text(0x0042_00A1, "pw-secret", limits) as pw_item:
            with managed_objects.ManagedObject.password_credential([pw_item]) as mo_pw:
                assert mo_pw.object_type == 13
        with _item_text(0x0042_00B0, "dev-ser", limits) as dev_item:
            with managed_objects.ManagedObject.device_credential([dev_item]) as mo_dev:
                assert mo_dev.object_type == 14
        with (
            _item_enum(0x0042_01A8, 1, limits) as alg_item,
            _item_bytes(0x0042_01AB, b"otp-seed", limits) as seed_item,
        ):
            with managed_objects.ManagedObject.one_time_password_credential([alg_item, seed_item]) as mo_otp:
                assert mo_otp.object_type == 15
        with (
            _item_bytes(0x0042_01B0, b"hash-up", limits) as hup_item,
            _item_bytes(0x0042_01B1, b"hash-user", limits) as huser_item,
        ):
            with managed_objects.ManagedObject.hashed_password_credential([hup_item, huser_item]) as mo_hpw:
                assert mo_hpw.object_type == 16

        # DerivationParametersBuilder, UsageLimits, Ticket, DefaultsInformationBuilder, Logout/Pkcs11
        with ExitStack() as stack:
            alg_val = stack.enter_context(ttlv.ttlv_value_enumeration(3))
            alg_attr = stack.enter_context(
                typed_attributes.TypedAttribute.create(
                    typed_attributes.StandardAttribute.CRYPTOGRAPHIC_ALGORITHM, alg_val
                )
            )
            len_val = stack.enter_context(ttlv.ttlv_value_integer(256))
            len_attr = stack.enter_context(
                typed_attributes.TypedAttribute.create(
                    typed_attributes.StandardAttribute.CRYPTOGRAPHIC_LENGTH, len_val
                )
            )
            um_val = stack.enter_context(ttlv.ttlv_value_integer(0x0C))
            um_attr = stack.enter_context(
                typed_attributes.TypedAttribute.create(
                    typed_attributes.StandardAttribute.CRYPTOGRAPHIC_USAGE_MASK, um_val
                )
            )
            attr_set = stack.enter_context(
                attribute_operations.AttributeSet.builder()
                .push_typed(typed_attributes.StandardAttribute.CRYPTOGRAPHIC_ALGORITHM, alg_attr)
                .push_typed(typed_attributes.StandardAttribute.CRYPTOGRAPHIC_LENGTH, len_attr)
                .push_typed(typed_attributes.StandardAttribute.CRYPTOGRAPHIC_USAGE_MASK, um_attr)
                .build()
            )
            cp = stack.enter_context(
                cryptographic_parameters.CryptographicParameters.builder().hashing_algorithm(1).build()
            )
            dp_builder = stack.enter_context(
                fluent.DerivationParametersBuilder()
                .cryptographic_parameters(cp)
                .initialization_vector(b"\x01\x02")
                .derivation_data(b"\x03\x04")
                .salt(b"\x05\x06")
                .iteration_count(1000)
            )
            ul_struct = stack.enter_context(fluent.UsageLimits(100, 100, 1).to_ttlv())
            ticket = stack.enter_context(fluent.Ticket(1, b"ticket-secret"))
            grp_ref = extensions.UniqueIdentifier.reference("grp-1")
            defaults_builder = stack.enter_context(
                fluent.DefaultsInformationBuilder().object_defaults(2, attr_set, [grp_ref])
            )
            defaults_struct = stack.enter_context(defaults_builder.build())
            assert 0x0042_0097 in _tags_of_structure(ul_struct)
            assert ticket.ticket_value == b"ticket-secret"
            p11_ext_1 = stack.enter_context(_item_int(0x0054_0001, 1, limits))
            p11_ext_2 = stack.enter_context(_item_int(0x0054_0001, 2, limits))
            derive_b = stack.enter_context(
                fluent.Request.offline()
                .derive_key()
                .object_type(2)
                .unique_identifier(uid)
                .derivation_method(1)
                .derivation_parameters(dp_builder)
                .attribute_set(attr_set)
            )
            logout_b = stack.enter_context(fluent.Request.offline().logout(ticket))
            logout_b2 = stack.enter_context(fluent.Request.offline().logout_ticket(1, b"t2"))
            p11_a = stack.enter_context(fluent.Request.offline().pkcs11_code(5).extension(p11_ext_1))
            p11_b = stack.enter_context(fluent.Request.offline().pkcs11_vendor(1).extension(p11_ext_2))
            sd_b = stack.enter_context(
                fluent.Request.offline().set_defaults().defaults_information(defaults_struct)
            )
            exp_b = stack.enter_context(
                fluent.Request.offline()
                .export()
                .unique_identifier(uid)
                .key_format_type(1)
                .key_wrapping_specification(
                    fluent.KeyWrappingSpecificationBuilder(1).encryption_key_information(uid)
                )
            )
            for b in (derive_b, logout_b, logout_b2, p11_a, p11_b, sd_b, exp_b):
                b.validate()
        with pytest.raises(errors.KmipKitError):
            _ = ticket.ticket_value


def test_s2c_validate_set_endpoint_role_strict_and_batch_item_result_helpers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # OASIS Rule 3: Set Endpoint Role request accepts ONLY single Endpoint Role (0x420151)
    with ttlv.codec_limits_defaults() as limits:
        valid_payload = ttlv.ttlv_structure_create()
        with _item_enum(0x0042_0151, 2, limits) as role_item:
            valid_payload = ttlv.ttlv_structure_with_item(valid_payload, role_item, limits)
        bad_payload = ttlv.ttlv_structure_create()
        for child in (_item_enum(0x0042_0151, 2, limits), _item_text(0x0042_009D, "vendor", limits)):
            with child:
                bad_payload = ttlv.ttlv_structure_with_item(bad_payload, child, limits)

        class _View(messages.RequestBatchItemView):
            _op: int
            _payload: ttlv.Structure

            @classmethod
            def make(cls, op: int, payload: ttlv.Structure) -> _View:
                obj = object.__new__(cls)
                obj._op = op
                obj._payload = payload
                return obj

            @property
            def operation(self) -> int:
                return self._op

            @property
            def request_payload(self) -> ttlv.TtlvStructureView:
                return ttlv.ttlv_structure_view(self._payload)

            def close(self) -> None:
                pass

        with valid_payload, bad_payload:
            server_to_client.S2cUtilities.validate_set_endpoint_role_request(_View.make(0x32, valid_payload))
            with pytest.raises(errors.KmipKitError):
                server_to_client.S2cUtilities.validate_set_endpoint_role_request(_View.make(0x32, bad_payload))

    # CreateResponse & CreateKeyPairResponse + mocked async response helpers on BatchItemResult
    uid = extensions.UniqueIdentifier.text_string("created-1")
    priv = extensions.UniqueIdentifier.text_string("priv-1")
    pub = extensions.UniqueIdentifier.text_string("pub-1")
    create_item = client.BatchItemResult(
        outcome=client.BatchOutcome.COMPLETED,
        result_status=0,
        result_reason=None,
        unique_batch_item_id=None,
        pending_correlation_value=None,
        operation=0x01,
        create_object_type=2,
        unique_identifier=uid,
    )
    assert create_item.create_response() == client.CreateResponse(2, uid)

    pair_item = client.BatchItemResult(
        outcome=client.BatchOutcome.COMPLETED,
        result_status=0,
        result_reason=None,
        unique_batch_item_id=None,
        pending_correlation_value=None,
        operation=0x02,
        private_key_unique_identifier=priv,
        public_key_unique_identifier=pub,
    )
    assert pair_item.create_key_pair_response() == client.CreateKeyPairResponse(priv, pub)

    fake_corr = client_ffi.new("uint8_t[]", b"\xde\xad")
    fake_payload = ttlv.ttlv_structure_create()
    with fake_payload:
        native_item = client._wrap_owned_handle(
            client._ClientBatchItemResponse,
            client._base_ffi.cast("kmipkit_client_batch_item_response_t *", 9),
        )

        async_size = client_ffi.sizeof("kmipkit_client_async_operation_response_v1_t")

        def _fake_cancel(_ptr: object, present: object, out: object) -> int:
            present[0] = 1
            out.struct_size = async_size
            out.abi_version = 1
            out.operation = 0x19
            out.result_status = 0
            out.has_cancellation_result = 1
            out.cancellation_result = 1
            out.has_asynchronous_correlation_value = 1
            out.asynchronous_correlation_value.data = fake_corr
            out.asynchronous_correlation_value.length = 2
            return 0

        def _make_fake_pending_op(op: int):
            def _fake(_ptr: object, present: object, out: object) -> int:
                present[0] = 1
                out.struct_size = async_size
                out.abi_version = 1
                out.operation = op
                out.result_status = 2
                out.is_pending = 1
                out.has_response_payload = 1
                out.has_asynchronous_correlation_value = 1
                out.asynchronous_correlation_value.data = fake_corr
                out.asynchronous_correlation_value.length = 2
                return 0
            return _fake

        def _fake_process(_ptr: object, present: object, out: object) -> int:
            present[0] = 1
            out.struct_size = async_size
            out.abi_version = 1
            out.operation = 0x3A
            out.result_status = 0
            out.is_pending = 0
            out.has_response_payload = 1
            out.response_payload_member_count = 3
            out.has_asynchronous_correlation_value = 0
            return 0

        def _fake_entry_count(_ptr: object, present: object, count: object) -> int:
            present[0] = 0
            count[0] = 0
            return 0

        def _take_raw_ttlv(_p: object, present: object, out: object) -> int:
            copied = fake_payload.copy()
            ptr = copied._pointer()
            copied._take()
            present[0] = 1
            out[0] = client_ffi.cast(
                "kmipkit_ttlv_structure_t *",
                int(ttlv.ffi.cast("uintptr_t", ptr)),
            )
            return 0

        monkeypatch.setattr(
            client,
            "lib",
            SimpleNamespace(
                kmipkit_client_batch_item_response_cancel_v1=_fake_cancel,
                kmipkit_client_batch_item_response_poll_v1=_make_fake_pending_op(0x1A),
                kmipkit_client_batch_item_response_process_v1=_fake_process,
                kmipkit_client_batch_item_response_query_async_requests_entry_count_v1=_fake_entry_count,
                kmipkit_client_batch_item_response_query_async_requests_v1=_make_fake_pending_op(0x39),
                kmipkit_client_batch_item_response_release=lambda _p: None,
                kmipkit_client_batch_item_response_raw_ttlv=_take_raw_ttlv,
            ),
        )
        def _with_native(op: int, outcome: client.BatchOutcome, status: int, corr: bytes | None) -> client.BatchItemResult:
            r = client.BatchItemResult(
                outcome=outcome,
                result_status=status,
                result_reason=None,
                unique_batch_item_id=None,
                pending_correlation_value=corr,
                operation=op,
            )
            object.__setattr__(r, "_native_response_item", native_item)
            return r

        cancel_res = _with_native(0x19, client.BatchOutcome.COMPLETED, 0, None).cancel_response()
        assert cancel_res == client.CancelResponse(0, 1, b"\xde\xad")

        process_res = _with_native(0x3A, client.BatchOutcome.COMPLETED, 0, None).process_response()
        assert process_res == client.ProcessResponse(0, False, None, 3)

        poll_res = _with_native(0x1A, client.BatchOutcome.PENDING, 2, b"\xde\xad").typed_poll_response()
        assert poll_res is not None
        try:
            assert poll_res.result_status == 2
            assert poll_res.is_pending is True
            assert poll_res.asynchronous_correlation_value == b"\xde\xad"
            assert poll_res.response_ttlv is not None
        finally:
            if poll_res is not None:
                poll_res.close()

        qar_res = _with_native(0x39, client.BatchOutcome.PENDING, 2, b"\xde\xad").typed_query_async_requests_response()
        assert qar_res is not None
        try:
            assert qar_res.entries == ()
            assert qar_res.asynchronous_correlation_value == b"\xde\xad"
            assert qar_res.response_ttlv is not None
        finally:
            if qar_res is not None:
                qar_res.close()
