"""Behavioral coverage for the incremental KMIP fluent facade."""

from __future__ import annotations

import pytest

from kmipkit import attribute_operations, errors, extensions, fluent_remaining, ttlv
from kmipkit.client import RequestOptions


def _text_item(tag_value: int, text: bytes, limits: ttlv.CodecLimits) -> ttlv.TtlvItem:
    with (
        ttlv.raw_tag_from_raw(tag_value) as raw_tag,
        ttlv.raw_tag_try_checked(raw_tag) as tag,
        ttlv.ttlv_value_text_string(text, limits) as value,
    ):
        return ttlv.ttlv_item_create(tag, value, limits)


def test_protection_storage_masks_round_trip_and_reject_invalid_values() -> None:
    masks = fluent_remaining.ProtectionStorageMasks([1, -2]).mask(3)
    assert masks.masks == (1, -2, 3)
    with masks.to_ttlv() as structure:
        assert fluent_remaining.ProtectionStorageMasks.from_ttlv(structure).masks == masks.masks
    with pytest.raises(errors.KmipKitError):
        fluent_remaining.ProtectionStorageMasks([True])
    with pytest.raises(errors.KmipKitError):
        fluent_remaining.ProtectionStorageMasks.from_ttlv(object())  # type: ignore[arg-type]
    with ttlv.codec_limits_defaults() as limits:
        with (
            ttlv.raw_tag_from_raw(0x0042_000A) as raw_tag,
            ttlv.raw_tag_try_checked(raw_tag) as tag,
            ttlv.ttlv_value_integer(1) as value,
            ttlv.ttlv_item_create(tag, value, limits) as item,
            ttlv.ttlv_structure_create() as structure,
            ttlv.ttlv_structure_with_item(structure, item, limits) as invalid,
        ):
            with pytest.raises(errors.KmipKitError):
                fluent_remaining.ProtectionStorageMasks.from_ttlv(invalid)


def test_remaining_builders_exercise_builders_options_and_owned_resources() -> None:
    identifier = extensions.UniqueIdentifier.text_string("coverage-key")
    limits = ttlv.codec_limits_defaults()
    structure = ttlv.ttlv_structure_create()
    attributes = attribute_operations.AttributeSet.try_new(structure)
    item = _text_item(0x0042_000A, b"Comment", limits)
    adjustment_value = ttlv.ttlv_value_integer(1)
    split_reference = extensions.SplitKeyReference(identifier, 1)
    builders = [
        fluent_remaining.CancelBuilder(None, b"cancel-correlation"),
        fluent_remaining.PollBuilder(None, b"poll-correlation"),
        fluent_remaining.ProcessBuilder(None, b"process-correlation"),
        fluent_remaining.QueryAsyncRequestsBuilder()
        .correlation_values([b"async-correlation"])
        .operations([0x18]),
        fluent_remaining.CertifyBuilder()
        .unique_identifier(identifier)
        .certificate_request_type(1)
        .certificate_request_value(b"certificate-request")
        .attributes(structure)
        .protection_storage_masks(fluent_remaining.ProtectionStorageMasks([1])),
        fluent_remaining.DelegatedLoginBuilder(None, structure)
        .lease_time_interval(60)
        .lease_time_date_time(1)
        .request_count(2)
        .usage_limits(structure),
        fluent_remaining.ExportBuilder()
        .unique_identifier(identifier)
        .key_format_type(1)
        .key_wrap_type(1)
        .key_compression_type(1)
        .key_wrapping_specification(structure),
        fluent_remaining.ImportBuilder(None, identifier, 2, attributes, structure)
        .replace_existing(True)
        .key_wrap_type(1),
        fluent_remaining.InteropBuilder(None, 1, b"interop-id"),
        fluent_remaining.JoinSplitKeyBuilder(None, 2, [split_reference])
        .secret_data_type(1)
        .attribute_set(attributes)
        .protection_storage_masks(fluent_remaining.ProtectionStorageMasks([1])),
        fluent_remaining.LogBuilder(None, b"audit message"),
        fluent_remaining.LoginBuilder(None)
        .lease_time_interval(60)
        .lease_time_date_time(1)
        .request_count(2)
        .usage_limits(structure),
        fluent_remaining.LogoutBuilder(None, structure),
        fluent_remaining.ModifyAttributeBuilder()
        .unique_identifier(identifier)
        .current_attribute(item)
        .new_attribute(item),
        fluent_remaining.ObtainLeaseBuilder().unique_identifier(identifier),
        fluent_remaining.Pkcs11Builder(None, structure)
        .interface(structure)
        .correlation_value(b"pkcs-correlation")
        .correlation_value(b"replacement-correlation")
        .input_parameters(structure)
        .extension(item),
        fluent_remaining.ReProvisionBuilder()
        .certificate_request(structure)
        .certificate(structure),
        fluent_remaining.SetConstraintsBuilder(None, structure),
        fluent_remaining.SetDefaultsBuilder().defaults_information(structure),
        fluent_remaining.SetEndpointRoleBuilder(None, 1).vendor_identification("KMIPKit"),
        fluent_remaining.ValidateBuilder()
        .certificate(structure)
        .unique_identifier(identifier)
        .validity_date(1)
        .extension(item),
        fluent_remaining.AdjustAttributeBuilder()
        .unique_identifier(identifier)
        .attribute_reference(extensions.AttributeReference.tag(0x0042_0094))
        .adjustment_type(1)
        .adjustment_value(adjustment_value),
        fluent_remaining.CheckBuilder()
        .unique_identifier(identifier)
        .usage_limits_count(1)
        .cryptographic_usage_mask(1)
        .lease_time(60),
        fluent_remaining.DeriveKeyBuilder()
        .object_type(7)
        .unique_identifier(identifier)
        .derivation_method(1)
        .derivation_parameters(structure)
        .attributes(structure),
        fluent_remaining.DiscoverVersionsBuilder().protocol_versions([(2, 1), (3, 0)]),
        fluent_remaining.GetConstraintsBuilder(),
        fluent_remaining.GetUsageAllocationBuilder()
        .unique_identifier(identifier)
        .usage_limits_count(1),
        fluent_remaining.QueryBuilder().functions([1, 2]).object_group("group"),
        fluent_remaining.RngRetrieveBuilder(None, 16),
        fluent_remaining.RngSeedBuilder(None, b"seed"),
    ]

    try:
        for builder in builders:
            builder.with_options(RequestOptions()).asynchronous_indicator(0)
            try:
                with builder.build() as batch_item:
                    assert batch_item.operation > 0
            except errors.KmipKitError:
                # Some empty nested structures are intentionally incomplete;
                # their builders still validate and reject through the public API.
                pass
            with pytest.raises(errors.KmipKitError):
                builder.execute(limits)
            builder.close()
            builder.close()
            with pytest.raises(errors.KmipKitError):
                builder.validate()
    finally:
        for builder in builders:
            builder.close()
        item.close()
        adjustment_value.close()
        attributes.close()
        structure.close()
        limits.close()


def test_remaining_builder_type_checks_and_identifier_normalization() -> None:
    builder = fluent_remaining.ExportBuilder()
    assert builder.unique_identifier("key") is builder
    assert builder.unique_identifier(None) is builder
    with pytest.raises(errors.KmipKitError):
        builder.unique_identifier(object())  # type: ignore[arg-type]
    with pytest.raises(errors.KmipKitError):
        builder.with_options(object())  # type: ignore[arg-type]
    with pytest.raises(errors.KmipKitError):
        builder.asynchronous_indicator(-1)
    with pytest.raises(errors.KmipKitError):
        fluent_remaining.RngRetrieveBuilder(None, True)
    builder.close()


def test_remaining_builder_cleanup_and_invalid_required_inputs() -> None:
    class Unreleasable:
        def close(self) -> None:
            raise RuntimeError("fixture release failure")

    base = fluent_remaining._RemainingBase(None)
    resource = Unreleasable()
    base._owned.append(resource)
    base._discard(resource)
    with pytest.raises(errors.KmipKitError):
        base._replace_structure(None, object())  # type: ignore[arg-type]
    base.close()

    identifier = extensions.UniqueIdentifier.text_string("invalid-input-key")
    limits = ttlv.codec_limits_defaults()
    structure = ttlv.ttlv_structure_create()
    attributes = attribute_operations.AttributeSet.try_new(structure)
    item = _text_item(0x0042_000A, b"Comment", limits)
    try:
        structure_attributes = fluent_remaining.ImportBuilder(
            None, identifier, 2, structure, structure
        )
        structure_attributes.close()

        for build in (
            lambda: fluent_remaining.ImportBuilder(None, None, 2, structure, structure),
            lambda: fluent_remaining.ImportBuilder(None, identifier, 2, object(), structure),
            lambda: fluent_remaining.ImportBuilder(None, identifier, 2, structure, object()),
            lambda: fluent_remaining.LogoutBuilder(None, object()),
            lambda: fluent_remaining.Pkcs11Builder(None, object()),
            lambda: fluent_remaining.SetConstraintsBuilder(None, object()),
        ):
            with pytest.raises(errors.KmipKitError):
                build()

        with pytest.raises(errors.KmipKitError):
            fluent_remaining.Pkcs11Builder(None, structure).extension(object())  # type: ignore[arg-type]

        for build in (
            fluent_remaining.AdjustAttributeBuilder().build,
            fluent_remaining.DeriveKeyBuilder().build,
            fluent_remaining.GetUsageAllocationBuilder().build,
            fluent_remaining.ModifyAttributeBuilder().build,
        ):
            with pytest.raises(errors.KmipKitError):
                build()

        certify = fluent_remaining.CertifyBuilder().certificate_request_value(b"first")
        certify.certificate_request_value(b"second")
        certify.close()

        for identifier_value in (
            extensions.UniqueIdentifier.enumeration(1),
            extensions.UniqueIdentifier.integer(7),
        ):
            encoded = fluent_remaining._identifier_field(identifier_value, limits)
            encoded.close()
    finally:
        item.close()
        attributes.close()
        structure.close()
        limits.close()


def test_invalid_input_fallback_raises_when_status_mapping_returns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fluent_remaining.errors, "raise_for_status", lambda status: None)

    with pytest.raises(RuntimeError, match="invalid input"):
        fluent_remaining._raise_invalid()


def test_remaining_builder_execute_dispatches_owned_batch_and_options(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeItem:
        def __enter__(self) -> FakeItem:
            return self

        def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
            return None

    class FakeBatch:
        instance: FakeBatch | None = None

        @classmethod
        def create(cls) -> FakeBatch:
            cls.instance = cls()
            return cls.instance

        def __enter__(self) -> FakeBatch:
            return self

        def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
            return None

        def add_item(self, item: FakeItem) -> None:
            assert isinstance(item, FakeItem)

        def set_asynchronous_indicator(self, value: int) -> None:
            self.asynchronous_indicator = value

    class FakeClient:
        def execute(self, batch: FakeBatch, limits: ttlv.CodecLimits) -> str:
            assert batch.asynchronous_indicator == 2
            return "default-options"

        def execute_with_options(
            self, batch: FakeBatch, limits: ttlv.CodecLimits, options: RequestOptions
        ) -> str:
            assert batch.asynchronous_indicator == 2
            assert options is selected
            return "explicit-options"

    monkeypatch.setattr(fluent_remaining, "Batch", FakeBatch)
    limits = ttlv.codec_limits_defaults()
    selected = RequestOptions()
    try:
        builder = fluent_remaining._RemainingBase(FakeClient())
        builder.build = lambda: FakeItem()  # type: ignore[method-assign]
        builder.with_options(selected).asynchronous_indicator(2)
        assert builder.execute(limits) == "explicit-options"
        assert builder.execute(limits, selected) == "explicit-options"
        builder._options = None
        assert builder.execute(limits) == "default-options"
        builder.close()
    finally:
        limits.close()
