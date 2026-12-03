"""Remaining fluent KMIP 2.1 / 3.0 builders and ProtectionStorageMasks."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from typing import TYPE_CHECKING, Any, NoReturn, Self

from . import (
    async_operations,
    attribute_operations,
    cryptographic_parameters,
    errors,
    extensions,
    ttlv,
)
from ._client_ffi import ffi as _client_ffi, lib as _client_lib
from ._fluent_envelope import _FluentEnvelopeMixin
from ._handles import _NATIVE_CALL_LOCK
from .client import Batch, BatchResult, RequestOptions, _raise_client_status, _unsigned

if TYPE_CHECKING:
    from .client import Client

_PROTECTION_STORAGE_MASK_TAG = 0x0042_015E


def _raise_invalid() -> NoReturn:
    errors.raise_for_status(4)
    raise RuntimeError("invalid input")


def _integer_range(value: int, minimum: int, maximum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (minimum <= value <= maximum):
        _raise_invalid()
    return value


class ProtectionStorageMasks:
    """Typed builder for KMIP Protection Storage Masks (0x0042_015F)."""

    __slots__ = ("_masks",)

    def __init__(self, masks: Iterable[int] = ()) -> None:
        self._masks: list[int] = []
        for mask in masks:
            self.mask(mask)

    def mask(self, value: int) -> Self:
        self._masks.append(_integer_range(value, -(1 << 31), (1 << 31) - 1))
        return self

    @property
    def masks(self) -> tuple[int, ...]:
        return tuple(self._masks)

    def to_ttlv(self) -> ttlv.Structure:
        with ttlv.codec_limits_defaults() as limits:
            structure = ttlv.ttlv_structure_create()
            try:
                with (
                    ttlv.raw_tag_from_raw(_PROTECTION_STORAGE_MASK_TAG) as raw_tag,
                    ttlv.raw_tag_try_checked(raw_tag) as tag,
                ):
                    for mask in self._masks:
                        with (
                            ttlv.ttlv_value_integer(mask) as val,
                            ttlv.ttlv_item_create(tag, val, limits) as item,
                        ):
                            structure = ttlv.ttlv_structure_with_item(structure, item, limits)
                return structure
            except BaseException:
                structure.close()
                raise

    @classmethod
    def from_ttlv(cls, structure: ttlv.Structure) -> ProtectionStorageMasks:
        if not isinstance(structure, ttlv.Structure):
            _raise_invalid()
        result = cls()
        with ttlv.ttlv_structure_view(structure) as view:
            for index in range(ttlv.ttlv_structure_view_item_count(view)):
                with (
                    ttlv.ttlv_structure_view_item_at(view, index) as item,
                    ttlv.ttlv_item_view_tag(item) as tag,
                ):
                    raw_tag = ttlv.tag_value(tag)
                    if 0x0054_0000 <= raw_tag <= 0x0054_FFFF:
                        continue
                    if raw_tag != _PROTECTION_STORAGE_MASK_TAG:
                        _raise_invalid()
                    with ttlv.ttlv_item_view_value(item) as val:
                        result.mask(ttlv.ttlv_value_view_integer(val))
        return result


def _normalize_identifier(
    value: extensions.UniqueIdentifier | str | None,
) -> extensions.UniqueIdentifier | None:
    if value is None:
        return None
    if isinstance(value, str):
        return extensions.UniqueIdentifier.text_string(value)
    if isinstance(value, extensions.UniqueIdentifier):
        return value
    _raise_invalid()


def _validated_item(
    item: extensions.ClientBatchItem,
    *,
    allow_legacy_object_groups: bool = False,
    protocol_version: tuple[int, int] | None = None,
) -> extensions.ClientBatchItem:
    if allow_legacy_object_groups:
        item = item.with_kmip30_group_compatibility(True)
    try:
        report = (
            item.validation_report_for_version(protocol_version[0], protocol_version[1])
            if protocol_version is not None
            else item.validation_report()
        )
        try:
            if not report.is_valid:
                _raise_invalid()
            return item
        finally:
            report.close()
    except BaseException:
        item.close()
        raise


class _Kmip30GroupCompatibilityMixin:
    """Opt-in KMIP 3.0 legacy ``Object Group`` (0x420056) compatibility control."""

    _allow_legacy_object_groups: bool = False

    def allow_legacy_object_groups(self, allow: bool = True) -> Self:
        """Allow legacy KMIP 2.x ``Object Group`` text values on KMIP 3.0 group builders."""
        self._ensure_open()  # type: ignore[attr-defined]
        if not isinstance(allow, bool):
            _raise_invalid()
        self._allow_legacy_object_groups = allow
        return self  # type: ignore[return-value]

    def _validated_kmip30_group_item(
        self, item: extensions.ClientBatchItem
    ) -> extensions.ClientBatchItem:
        state = getattr(self, "__envelope_state", None)
        pv = state["protocol_version"] if state is not None else None
        if pv is None:
            client_obj = getattr(self, "_client", None)
            pv = getattr(client_obj, "_protocol_version", None)
        version = (pv.major, pv.minor) if pv is not None else (3, 0)
        return _validated_item(
            item,
            allow_legacy_object_groups=self._allow_legacy_object_groups,
            protocol_version=version,
        )


class _RemainingBase(_FluentEnvelopeMixin):
    """Base lifecycle implementation matching _TypedOperationBuilder."""

    def __init__(self, client: Client | None = None) -> None:
        self._client = client
        self._options: RequestOptions | None = None
        self._asynchronous_indicator: int | None = None
        self._closed = False
        self._owned: list[Any] = []

    def _ensure_open(self) -> None:
        if self._closed:
            _raise_invalid()

    def _own(self, resource: Any) -> Any:
        self._ensure_open()
        if resource is not None:
            self._owned.append(resource)
        return resource

    def _discard(self, resource: Any) -> None:
        if resource is None:
            return
        if resource in self._owned:
            self._owned.remove(resource)
        try:
            resource.close()
        except Exception:
            pass

    def _replace_structure(
        self, previous: ttlv.Structure | None, value: ttlv.Structure | None
    ) -> ttlv.Structure | None:
        self._ensure_open()
        if value is not None and not isinstance(value, ttlv.Structure):
            _raise_invalid()
        copy = value.copy() if value is not None else None
        self._discard(previous)
        return self._own(copy) if copy is not None else None

    def with_options(self, options: RequestOptions) -> Self:
        self._ensure_open()
        if not isinstance(options, RequestOptions):
            _raise_invalid()
        self._options = options
        return self

    def asynchronous_indicator(self, value: int) -> Self:
        self._ensure_open()
        self._asynchronous_indicator = _unsigned(value, 32)
        return self

    def build(self) -> extensions.ClientBatchItem:
        raise NotImplementedError

    def validate(self) -> None:
        self._ensure_open()
        self._validate_envelope_item()

    def to_batch_item(self) -> extensions.ClientBatchItem:
        return self.build()

    def execute(
        self,
        limits: ttlv.CodecLimits,
        options: RequestOptions | None = None,
    ) -> BatchResult:
        if self._client is None or not isinstance(limits, ttlv.CodecLimits):
            _raise_invalid()
        if options is not None and not isinstance(options, RequestOptions):
            _raise_invalid()
        with Batch.create() as batch:
            with self.build() as item:
                batch.add_item(item)
            if self._asynchronous_indicator is not None:
                batch.set_asynchronous_indicator(self._asynchronous_indicator)
            selected_options = options if options is not None else self._options
            if selected_options is not None:
                return self._client.execute_with_options(batch, limits, selected_options)
            return self._client.execute(batch, limits)

    def execute_with_options(
        self, limits: ttlv.CodecLimits, options: RequestOptions
    ) -> BatchResult:
        return self.execute(limits, options)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for resource in reversed(self._owned):
            try:
                resource.close()
            except Exception:
                pass
        self._owned.clear()

    def __enter__(self) -> Self:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001 - finalizers must not raise during shutdown.
            pass


class _AttributeSetBuilder(_RemainingBase):
    def attributes(self, value: ttlv.Structure | None) -> Self:
        self._attributes = self._replace_structure(self._attributes, value)
        return self

    def attribute_set(self, value: attribute_operations.AttributeSet) -> Self:
        self._ensure_open()
        if not isinstance(value, attribute_operations.AttributeSet):
            _raise_invalid()
        with value.as_items() as structure:
            return self.attributes(structure)


class _LoginOptionsBuilder(_RemainingBase):
    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._lease_time_interval: int | None = None
        self._lease_time_date_time: int | None = None
        self._request_count: int | None = None
        self._usage_limits: ttlv.Structure | None = None

    def lease_time_interval(self, seconds: int | None) -> Self:
        self._ensure_open()
        self._lease_time_interval = None if seconds is None else _unsigned(seconds, 32)
        return self

    def lease_time_date_time(self, unix_seconds: int | None) -> Self:
        self._ensure_open()
        self._lease_time_date_time = unix_seconds
        return self

    def request_count(self, count: int | None) -> Self:
        self._ensure_open()
        self._request_count = count
        return self

    def usage_limits(self, value: ttlv.Structure | UsageLimits | None) -> Self:
        if isinstance(value, UsageLimits):
            with value.to_ttlv() as structure:
                self._usage_limits = self._replace_structure(
                    self._usage_limits, structure
                )
            return self
        self._usage_limits = self._replace_structure(self._usage_limits, value)
        return self


class CancelBuilder(_RemainingBase):
    """Fluent typed Cancel (0x19) request builder."""

    def __init__(
        self, client: Client | None, correlation_value: bytes | bytearray | memoryview
    ) -> None:
        super().__init__(client)
        self._correlation_value = bytes(correlation_value)

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        with async_operations.CancelRequest.create(self._correlation_value) as req:
            return _validated_item(extensions.client_batch_item_cancel_from_request(req))


class PollBuilder(_RemainingBase):
    """Fluent typed Poll (0x1A) request builder."""

    def __init__(
        self, client: Client | None, correlation_value: bytes | bytearray | memoryview
    ) -> None:
        super().__init__(client)
        self._correlation_value = bytes(correlation_value)
        self._original_operation: int | None = None

    def original_operation(self, operation: int) -> Self:
        self._ensure_open()
        if (
            not isinstance(operation, int)
            or isinstance(operation, bool)
            or not (0 <= operation <= 0xFFFF_FFFF)
        ):
            errors.raise_for_status(4)
        self._original_operation = operation
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        with async_operations.PollRequest.create(
            self._correlation_value,
            original_operation=self._original_operation,
        ) as req:
            return _validated_item(extensions.client_batch_item_poll_from_request(req))


class ProcessBuilder(_RemainingBase):
    """Fluent typed Process (0x3A) request builder."""

    def __init__(
        self, client: Client | None, correlation_value: bytes | bytearray | memoryview
    ) -> None:
        super().__init__(client)
        self._correlation_value = bytes(correlation_value)

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        with async_operations.ProcessRequest.create(self._correlation_value) as req:
            return _validated_item(extensions.client_batch_item_process_from_request(req))


class QueryAsyncRequestsBuilder(_RemainingBase):
    """Fluent typed Query Asynchronous Requests (0x39) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._correlation_values: list[bytes] | None = None
        self._operations: list[int] | None = None

    def correlation_values(
        self, values: Sequence[bytes | bytearray | memoryview]
    ) -> Self:
        self._ensure_open()
        self._correlation_values = [bytes(v) for v in values]
        return self

    def operations(self, values: Sequence[int]) -> Self:
        self._ensure_open()
        self._operations = [_unsigned(v, 32) for v in values]
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        req = async_operations.QueryAsyncRequestsRequest.create()
        try:
            if self._correlation_values is not None:
                nxt = req.with_correlation_values(self._correlation_values)
                req.close()
                req = nxt
            if self._operations is not None:
                nxt = req.with_operations(self._operations)
                req.close()
                req = nxt
            return _validated_item(
                extensions.client_batch_item_query_async_requests_from_request(req)
            )
        finally:
            req.close()


class CertifyBuilder(_AttributeSetBuilder):
    """Fluent typed Certify (0x06) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._unique_identifier: extensions.UniqueIdentifier | None = None
        self._certificate_request_type: int | None = None
        self._certificate_request_value: bytearray | None = None
        self._attributes: ttlv.Structure | None = None
        self._protection_storage_masks: ttlv.Structure | None = None

    def unique_identifier(
        self, value: extensions.UniqueIdentifier | str | None
    ) -> Self:
        self._ensure_open()
        self._unique_identifier = _normalize_identifier(value)
        return self

    def certificate_request_type(self, value: int | None) -> Self:
        self._ensure_open()
        self._certificate_request_type = None if value is None else _unsigned(value, 32)
        return self

    def certificate_request_value(
        self, value: bytes | bytearray | memoryview | None
    ) -> Self:
        self._ensure_open()
        if self._certificate_request_value is not None:
            self._certificate_request_value[:] = bytes(len(self._certificate_request_value))
            self._certificate_request_value = None
        if value is not None:
            self._certificate_request_value = bytearray(value)
        return self

    def protection_storage_masks(
        self, value: ttlv.Structure | ProtectionStorageMasks | None
    ) -> Self:
        if isinstance(value, ProtectionStorageMasks):
            with value.to_ttlv() as structure:
                return self.protection_storage_masks(structure)
        self._protection_storage_masks = self._replace_structure(
            self._protection_storage_masks, value
        )
        return self

    def close(self) -> None:
        if self._certificate_request_value is not None:
            self._certificate_request_value[:] = bytes(len(self._certificate_request_value))
            self._certificate_request_value = None
        super().close()

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_certify(
                self._unique_identifier,
                certificate_request_type=self._certificate_request_type,
                certificate_request_value=self._certificate_request_value,
                attributes=self._attributes,
                protection_storage_masks=self._protection_storage_masks,
            )
        )


def _append_field(
    target: ttlv.Structure, raw_tag: int, value: ttlv.Value, limits: ttlv.CodecLimits,
) -> ttlv.Structure:
    with ttlv.raw_tag_from_raw(raw_tag) as raw, ttlv.raw_tag_try_checked(raw) as tag:
        with ttlv.ttlv_item_create(tag, value, limits) as item:
            return ttlv.ttlv_structure_with_item(target, item, limits)


def _append_structure(
    target: ttlv.Structure, tag: int, source: ttlv.Structure, limits: ttlv.CodecLimits,
) -> ttlv.Structure:
    with ttlv.ttlv_value_structure(source, limits) as value:
        return _append_field(target, tag, value, limits)


def _append_group(
    target: ttlv.Structure, group: int, entry: int, values: Sequence[Any],
    convert: Callable[[Any], ttlv.Value], limits: ttlv.CodecLimits,
) -> ttlv.Structure:
    if not values:
        return target
    members = ttlv.ttlv_structure_create()
    try:
        for value in values:
            with convert(value) as field:
                members = _append_field(members, entry, field, limits)
        return _append_structure(target, group, members, limits)
    finally:
        members.close()


def _identifier_field(identifier: extensions.UniqueIdentifier, limits: ttlv.CodecLimits) -> ttlv.Value:
    kind = extensions.UniqueIdentifierKind
    if identifier.kind is kind.INTEGER:
        return ttlv.ttlv_value_integer(identifier.number)
    if identifier.kind is kind.ENUMERATION:
        return ttlv.ttlv_value_enumeration(identifier.number)
    encoder = {
        kind.TEXT_STRING: ttlv.ttlv_value_text_string,
        kind.IDENTIFIER: ttlv.ttlv_value_identifier,
        kind.REFERENCE: ttlv.ttlv_value_reference,
        kind.NAME_REFERENCE: ttlv.ttlv_value_name_reference,
    }[identifier.kind]
    return encoder(identifier.text.encode("utf-8"), limits)


def _group_link_field(identifier: extensions.UniqueIdentifier, limits: ttlv.CodecLimits) -> ttlv.Value:
    if not isinstance(identifier, extensions.UniqueIdentifier):
        _raise_invalid()
    kind = extensions.UniqueIdentifierKind
    if identifier.kind is kind.REFERENCE:
        return ttlv.ttlv_value_reference(identifier.text.encode("utf-8"), limits)
    if identifier.kind is kind.NAME_REFERENCE:
        return ttlv.ttlv_value_name_reference(identifier.text.encode("utf-8"), limits)
    _raise_invalid()


def _append_groups_and_links(
    target: ttlv.Structure,
    object_groups: Sequence[str],
    group_links: Sequence[extensions.UniqueIdentifier],
    limits: ttlv.CodecLimits,
) -> ttlv.Structure:
    if not object_groups and not group_links:
        return target
    members = ttlv.ttlv_structure_create()
    try:
        for group_name in object_groups:
            with ttlv.ttlv_value_text_string(group_name.encode("utf-8"), limits) as field:
                members = _append_field(members, 0x420056, field, limits)
        for group_link in group_links:
            with _group_link_field(group_link, limits) as field:
                members = _append_field(members, 0x4201B3, field, limits)
        return _append_structure(target, 0x420166, members, limits)
    finally:
        members.close()


class DelegatedLoginBuilder(_Kmip30GroupCompatibilityMixin, _LoginOptionsBuilder):
    """Fluent typed Delegated Login (0x2F) request builder."""

    def __init__(self, client: Client | None, rights: ttlv.Structure) -> None:
        super().__init__(client)
        if not isinstance(rights, ttlv.Structure):
            _raise_invalid()
        self._rights = self._own(rights.copy())
        self._allow_legacy_object_groups = False
    def add_operation_right(self, *codes: int) -> Self:
        return self.add_right(operations=codes)

    def add_group_link_right(
        self,
        *,
        operations: Sequence[int] = (),
        objects: Sequence[extensions.UniqueIdentifier] = (),
        group_links: Sequence[extensions.UniqueIdentifier] = (),
        usage_limits: tuple[int, int, int] | None = None,
    ) -> Self:
        """Add one KMIP 3.0 Right with typed Group Link (Reference/NameReference) selectors."""
        return self.add_right(
            operations=operations,
            objects=objects,
            group_links=group_links,
            usage_limits=usage_limits,
        )

    def add_right(
        self, *, operations: Sequence[int] = (), objects: Sequence[extensions.UniqueIdentifier] = (),
        object_groups: Sequence[str] = (),
        group_links: Sequence[extensions.UniqueIdentifier] = (),
        usage_limits: tuple[int, int, int] | None = None,
    ) -> Self:
        """Add one Right with optional (total, count, unit), object selectors, and group links."""
        self._ensure_open()
        fields = ttlv.ttlv_structure_create()
        try:
            with ttlv.codec_limits_defaults() as limits, self._rights.copy() as staged:
                if usage_limits is not None:
                    total, count, unit = usage_limits
                    usage = ttlv.ttlv_structure_create()
                    try:
                        for tag, convert, value in (
                            (0x420097, ttlv.ttlv_value_long_integer, total),
                            (0x420096, ttlv.ttlv_value_long_integer, count),
                            (0x420098, ttlv.ttlv_value_enumeration, unit),
                        ):
                            with convert(value) as encoded:
                                usage = _append_field(usage, tag, encoded, limits)
                        fields = _append_structure(fields, 0x420095, usage, limits)
                    finally:
                        usage.close()
                fields = _append_group(fields, 0x42014F, 0x42005C, operations, ttlv.ttlv_value_enumeration, limits)
                fields = _append_group(fields, 0x42014E, 0x420094, objects,
                                       lambda value: _identifier_field(value, limits), limits)
                fields = _append_groups_and_links(fields, object_groups, group_links, limits)
                updated = _append_structure(staged, 0x420150, fields, limits)
            self._discard(self._rights)
            self._rights = self._own(updated)
            return self
        finally:
            fields.close()

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return self._validated_kmip30_group_item(
            extensions.client_batch_item_delegated_login(
                self._rights,
                lease_time_interval=self._lease_time_interval,
                lease_time_date_time=self._lease_time_date_time,
                request_count=self._request_count,
                usage_limits=self._usage_limits,
            )
        )


class ExportBuilder(_RemainingBase):
    """Fluent typed Export (0x2B) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._unique_identifier: extensions.UniqueIdentifier | None = None
        self._key_format_type: int | None = None
        self._key_wrap_type: int | None = None
        self._key_compression_type: int | None = None
        self._key_wrapping_specification: ttlv.Structure | None = None

    def unique_identifier(
        self, value: extensions.UniqueIdentifier | str | None
    ) -> Self:
        self._ensure_open()
        self._unique_identifier = _normalize_identifier(value)
        return self

    def key_format_type(self, value: int | None) -> Self:
        self._ensure_open()
        self._key_format_type = None if value is None else _unsigned(value, 32)
        return self

    def key_wrap_type(self, value: int | None) -> Self:
        self._ensure_open()
        self._key_wrap_type = None if value is None else _unsigned(value, 32)
        return self

    def key_compression_type(self, value: int | None) -> Self:
        self._ensure_open()
        self._key_compression_type = None if value is None else _unsigned(value, 32)
        return self

    def key_wrapping_specification(
        self, value: ttlv.Structure | KeyWrappingSpecificationBuilder | None
    ) -> Self:
        if isinstance(value, KeyWrappingSpecificationBuilder):
            with value.build() as built:
                self._key_wrapping_specification = self._replace_structure(
                    self._key_wrapping_specification, built
                )
            return self
        self._key_wrapping_specification = self._replace_structure(
            self._key_wrapping_specification, value
        )
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_export(
                self._unique_identifier,
                key_format_type=self._key_format_type,
                key_wrap_type=self._key_wrap_type,
                key_compression_type=self._key_compression_type,
                key_wrapping_specification=self._key_wrapping_specification,
            )
        )


class ImportBuilder(_RemainingBase):
    """Fluent typed Import (0x2A) request builder."""

    def __init__(
        self,
        client: Client | None,
        unique_identifier: extensions.UniqueIdentifier | str,
        object_type: int,
        attributes: ttlv.Structure | attribute_operations.AttributeSet,
        any_object: ttlv.Structure,
    ) -> None:
        super().__init__(client)
        uid = _normalize_identifier(unique_identifier)
        if uid is None or not isinstance(any_object, ttlv.Structure):
            _raise_invalid()
        self._unique_identifier = uid
        self._object_type = _unsigned(object_type, 32)
        if isinstance(attributes, attribute_operations.AttributeSet):
            self._attributes = self._own(attributes.as_items())
        elif isinstance(attributes, ttlv.Structure):
            self._attributes = self._own(attributes.copy())
        else:
            _raise_invalid()
        self._any_object = self._own(any_object.copy())
        self._replace_existing: bool | None = None
        self._key_wrap_type: int | None = None

    def replace_existing(self, value: bool | None) -> Self:
        self._ensure_open()
        self._replace_existing = value
        return self

    def key_wrap_type(self, value: int | None) -> Self:
        self._ensure_open()
        self._key_wrap_type = None if value is None else _unsigned(value, 32)
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_import(
                self._unique_identifier,
                self._object_type,
                self._attributes,
                self._any_object,
                replace_existing=self._replace_existing,
                key_wrap_type=self._key_wrap_type,
            )
        )


class InteropBuilder(_RemainingBase):
    """Fluent typed Interop (0x34) request builder."""

    def __init__(
        self,
        client: Client | None,
        interop_function: int,
        interop_identifier: str | bytes | bytearray | memoryview,
    ) -> None:
        super().__init__(client)
        self._interop_function = _unsigned(interop_function, 32)
        self._interop_identifier = (
            interop_identifier
            if isinstance(interop_identifier, str)
            else bytes(interop_identifier)
        )

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_interop(
                self._interop_function, self._interop_identifier
            )
        )


class JoinSplitKeyBuilder(_AttributeSetBuilder):
    """Fluent typed Join Split Key (0x29) request builder."""

    def __init__(
        self,
        client: Client | None,
        object_type: int,
        references: Sequence[extensions.SplitKeyReference],
    ) -> None:
        super().__init__(client)
        self._object_type = _unsigned(object_type, 32)
        self._references = list(references)
        self._secret_data_type: int | None = None
        self._attributes: ttlv.Structure | None = None
        self._protection_storage_masks: ttlv.Structure | None = None

    def secret_data_type(self, value: int | None) -> Self:
        self._ensure_open()
        self._secret_data_type = None if value is None else _unsigned(value, 32)
        return self

    def protection_storage_masks(
        self, value: ttlv.Structure | ProtectionStorageMasks | None
    ) -> Self:
        if isinstance(value, ProtectionStorageMasks):
            with value.to_ttlv() as structure:
                return self.protection_storage_masks(structure)
        self._protection_storage_masks = self._replace_structure(
            self._protection_storage_masks, value
        )
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_join_split_key(
                self._object_type,
                self._references,
                secret_data_type=self._secret_data_type,
                attributes=self._attributes,
                protection_storage_masks=self._protection_storage_masks,
            )
        )


class LogBuilder(_RemainingBase):
    """Fluent typed Log (0x2C) request builder."""

    def __init__(
        self,
        client: Client | None,
        log_message: str | bytes | bytearray | memoryview,
    ) -> None:
        super().__init__(client)
        self._log_message = (
            log_message if isinstance(log_message, str) else bytes(log_message)
        )

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(extensions.client_batch_item_log(self._log_message))


class LoginBuilder(_LoginOptionsBuilder):
    """Fluent typed Login (0x2D) request builder."""

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_login(
                lease_time_interval=self._lease_time_interval,
                lease_time_date_time=self._lease_time_date_time,
                request_count=self._request_count,
                usage_limits=self._usage_limits,
            )
        )


class LogoutBuilder(_RemainingBase):
    """Fluent typed Logout (0x2E) request builder."""

    def __init__(self, client: Client | None, ticket: ttlv.Structure | Ticket) -> None:
        super().__init__(client)
        if isinstance(ticket, Ticket):
            with ticket.to_ttlv() as built:
                self._ticket = self._own(built.copy())
            return
        if not isinstance(ticket, ttlv.Structure):
            _raise_invalid()
        self._ticket = self._own(ticket.copy())

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(extensions.client_batch_item_logout(self._ticket))


class Pkcs11Builder(_RemainingBase):
    """Fluent typed PKCS#11 (0x33) request builder."""

    def __init__(self, client: Client | None, function: ttlv.Structure) -> None:
        super().__init__(client)
        if not isinstance(function, ttlv.Structure):
            _raise_invalid()
        self._function = self._own(function.copy())
        self._interface: ttlv.Structure | None = None
        self._correlation_value: bytearray | None = None
        self._input_parameters: ttlv.Structure | None = None
        self._payload_extensions: list[ttlv.TtlvItem] = []

    @classmethod
    def from_function(cls, client: Client | None, code: int, *, vendor: bool = False) -> Self:
        """Use an Enumeration code or a vendor Integer as the PKCS#11 function."""
        with ttlv.codec_limits_defaults() as limits, ttlv.ttlv_structure_create() as empty:
            value = ttlv.ttlv_value_integer(code) if vendor else ttlv.ttlv_value_enumeration(_unsigned(code, 32))
            with value, _append_field(empty, 0x42015A, value, limits) as function:
                return cls(client, function)

    def interface(self, value: ttlv.Structure | None) -> Self:
        self._interface = self._replace_structure(self._interface, value)
        return self

    def interface_name(self, value: str | None) -> Self:
        """Set PKCS#11 Interface from a UTF-8 name without building TTLV."""
        self._ensure_open()
        if value is None:
            self._interface = self._replace_structure(self._interface, None)
            return self
        if not isinstance(value, str):
            _raise_invalid()
        with ttlv.codec_limits_defaults() as limits, ttlv.ttlv_structure_create() as empty:
            with (
                ttlv.ttlv_value_text_string(value.encode("utf-8"), limits) as tv,
                _append_field(empty, 0x420159, tv, limits) as wrapped_iface,
            ):
                self._interface = self._replace_structure(self._interface, wrapped_iface)
        return self

    def correlation_value(
        self, value: bytes | bytearray | memoryview | None
    ) -> Self:
        self._ensure_open()
        if self._correlation_value is not None:
            self._correlation_value[:] = bytes(len(self._correlation_value))
            self._correlation_value = None
        if value is not None:
            self._correlation_value = bytearray(value)
        return self

    def input_parameters(self, value: ttlv.Structure | None) -> Self:
        self._input_parameters = self._replace_structure(self._input_parameters, value)
        return self

    def input_parameter_bytes(self, value: bytes | bytearray | memoryview | None) -> Self:
        """Set PKCS#11 Input Parameters from opaque bytes without building TTLV."""
        self._ensure_open()
        if value is None:
            self._input_parameters = self._replace_structure(self._input_parameters, None)
            return self
        raw = bytes(value)
        with ttlv.codec_limits_defaults() as limits, ttlv.ttlv_structure_create() as empty:
            with (
                ttlv.ttlv_value_byte_string(raw, limits) as bv,
                _append_field(empty, 0x42015B, bv, limits) as wrapped_input,
            ):
                self._input_parameters = self._replace_structure(
                    self._input_parameters, wrapped_input
                )
        return self

    def extension(self, item: ttlv.TtlvItem) -> Self:
        self._ensure_open()
        if not isinstance(item, ttlv.TtlvItem):
            _raise_invalid()
        self._payload_extensions.append(self._own(item.copy()))
        return self

    def close(self) -> None:
        if self._correlation_value is not None:
            self._correlation_value[:] = bytes(len(self._correlation_value))
            self._correlation_value = None
        super().close()

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_pkcs11(
                self._function,
                self._interface,
                self._correlation_value,
                self._input_parameters,
                payload_extensions=self._payload_extensions,
            )
        )


class ReProvisionBuilder(_RemainingBase):
    """Fluent typed Re-Provision (0x35) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._certificate_request: ttlv.Structure | None = None
        self._certificate: ttlv.Structure | None = None

    def certificate_request(
        self,
        value: ttlv.Structure | int | None,
        request_value: bytes | bytearray | memoryview | None = None,
    ) -> Self:
        if request_value is not None:
            if isinstance(value, bool) or not isinstance(value, int):
                _raise_invalid()
            with _build_cert_request_structure(_unsigned(value, 32), request_value) as built:
                self._certificate_request = self._replace_structure(
                    self._certificate_request, built
                )
            return self
        if value is not None and not isinstance(value, ttlv.Structure):
            _raise_invalid()
        self._certificate_request = self._replace_structure(
            self._certificate_request, value
        )
        return self

    def certificate(
        self,
        value: ttlv.Structure | int | None,
        certificate_value: bytes | bytearray | memoryview | None = None,
    ) -> Self:
        if certificate_value is not None:
            if isinstance(value, bool) or not isinstance(value, int):
                _raise_invalid()
            with _build_certificate_structure(_unsigned(value, 32), certificate_value) as built:
                self._certificate = self._replace_structure(self._certificate, built)
            return self
        if value is not None and not isinstance(value, ttlv.Structure):
            _raise_invalid()
        self._certificate = self._replace_structure(self._certificate, value)
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_reprovision(
                certificate_request=self._certificate_request,
                certificate=self._certificate,
            )
        )


class SetConstraintsBuilder(_Kmip30GroupCompatibilityMixin, _RemainingBase):
    """Fluent typed Set Constraints (0x37) request builder."""

    def __init__(self, client: Client | None, constraints: ttlv.Structure) -> None:
        super().__init__(client)
        if not isinstance(constraints, ttlv.Structure):
            _raise_invalid()
        self._constraints = self._own(constraints.copy())
        self._allow_legacy_object_groups = False

    def add_object_type_constraint(self, *codes: int) -> Self:
        return self.add_constraint(object_types=codes)

    def add_group_link_constraint(
        self,
        *,
        object_types: Sequence[int] = (),
        group_links: Sequence[extensions.UniqueIdentifier] = (),
        attributes: attribute_operations.AttributeSet | None = None,
    ) -> Self:
        """Add one KMIP 3.0 Constraint with typed Group Link (Reference/NameReference) selectors."""
        return self.add_constraint(
            object_types=object_types,
            group_links=group_links,
            attributes=attributes,
        )

    def add_constraint(
        self, *, object_types: Sequence[int] = (), object_groups: Sequence[str] = (),
        group_links: Sequence[extensions.UniqueIdentifier] = (),
        attributes: attribute_operations.AttributeSet | None = None,
    ) -> Self:
        """Add one Constraint with object types, group names, group links and typed attributes."""
        self._ensure_open()
        fields = ttlv.ttlv_structure_create()
        try:
            with ttlv.codec_limits_defaults() as limits, self._constraints.copy() as staged:
                fields = _append_group(fields, 0x420167, 0x420057, object_types, ttlv.ttlv_value_enumeration, limits)
                fields = _append_groups_and_links(fields, object_groups, group_links, limits)
                if attributes is not None:
                    with attributes.as_items() as items:
                        fields = _append_structure(fields, 0x420125, items, limits)
                updated = _append_structure(staged, 0x420169, fields, limits)
            self._discard(self._constraints)
            self._constraints = self._own(updated)
            return self
        finally:
            fields.close()

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return self._validated_kmip30_group_item(
            extensions.client_batch_item_set_constraints(self._constraints)
        )


class SetDefaultsBuilder(_Kmip30GroupCompatibilityMixin, _RemainingBase):
    """Fluent typed Set Defaults (0x36) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._defaults_information: ttlv.Structure | None = None
        self._allow_legacy_object_groups = False

    def defaults_information(
        self, value: ttlv.Structure | DefaultsInformationBuilder | None
    ) -> Self:
        if isinstance(value, DefaultsInformationBuilder):
            with value.build() as built:
                self._defaults_information = self._replace_structure(
                    self._defaults_information, built
                )
            return self
        self._defaults_information = self._replace_structure(
            self._defaults_information, value
        )
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return self._validated_kmip30_group_item(
            extensions.client_batch_item_set_defaults(self._defaults_information)
        )


class SetEndpointRoleBuilder(_RemainingBase):
    """Fluent typed Set Endpoint Role (0x32) request builder."""

    def __init__(self, client: Client | None, endpoint_role: int) -> None:
        super().__init__(client)
        self._endpoint_role = _unsigned(endpoint_role, 32)

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_set_endpoint_role(self._endpoint_role)
        )


class ValidateBuilder(_RemainingBase):
    """Fluent typed Validate (0x17) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._certificates: list[ttlv.Structure] = []
        self._unique_identifiers: list[extensions.UniqueIdentifier] = []
        self._validity_date: int | None = None
        self._payload_extensions: list[ttlv.TtlvItem] = []

    def certificate(self, value: ttlv.Structure) -> Self:
        self._ensure_open()
        if not isinstance(value, ttlv.Structure):
            _raise_invalid()
        self._certificates.append(self._own(value.copy()))
        return self

    def unique_identifier(self, value: extensions.UniqueIdentifier | str) -> Self:
        self._ensure_open()
        uid = _normalize_identifier(value)
        if uid is None:
            _raise_invalid()
        self._unique_identifiers.append(uid)
        return self

    def validity_date(self, unix_seconds: int | None) -> Self:
        self._ensure_open()
        self._validity_date = unix_seconds
        return self

    def extension(self, item: ttlv.TtlvItem) -> Self:
        self._ensure_open()
        if not isinstance(item, ttlv.TtlvItem):
            _raise_invalid()
        self._payload_extensions.append(self._own(item.copy()))
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_validate(
                self._certificates,
                self._unique_identifiers,
                validity_date=self._validity_date,
                payload_extensions=self._payload_extensions,
            )
        )


class AdjustAttributeBuilder(_RemainingBase):
    """Fluent typed Adjust Attribute (0x30) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._unique_identifier: extensions.UniqueIdentifier | None = None
        self._attribute_reference: extensions.AttributeReference | None = None
        self._adjustment_type: int | None = None
        self._adjustment_value: ttlv.Value | None = None

    def unique_identifier(
        self, value: extensions.UniqueIdentifier | str | None
    ) -> Self:
        self._ensure_open()
        self._unique_identifier = _normalize_identifier(value)
        return self

    def attribute_reference(self, value: extensions.AttributeReference) -> Self:
        self._ensure_open()
        if not isinstance(value, extensions.AttributeReference):
            _raise_invalid()
        self._attribute_reference = value
        return self

    def adjustment_type(self, value: int) -> Self:
        self._ensure_open()
        self._adjustment_type = _unsigned(value, 32)
        return self

    def adjustment_value(self, value: ttlv.Value | None) -> Self:
        self._ensure_open()
        if value is not None and not isinstance(value, ttlv.Value):
            _raise_invalid()
        self._adjustment_value = value
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        if self._attribute_reference is None or self._adjustment_type is None:
            _raise_invalid()
        return _validated_item(
            extensions.client_batch_item_adjust_attribute(
                self._unique_identifier,
                self._attribute_reference,
                self._adjustment_type,
                self._adjustment_value,
            )
        )


class CheckBuilder(_RemainingBase):
    """Fluent typed Check (0x09) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._unique_identifier: extensions.UniqueIdentifier | None = None
        self._usage_limits_count: int | None = None
        self._cryptographic_usage_mask: int | None = None
        self._lease_time: int | None = None

    def unique_identifier(
        self, value: extensions.UniqueIdentifier | str | None
    ) -> Self:
        self._ensure_open()
        self._unique_identifier = _normalize_identifier(value)
        return self

    def usage_limits_count(self, count: int | None) -> Self:
        self._ensure_open()
        self._usage_limits_count = count
        return self

    def cryptographic_usage_mask(self, mask: int | None) -> Self:
        self._ensure_open()
        self._cryptographic_usage_mask = mask
        return self

    def lease_time(self, seconds: int | None) -> Self:
        self._ensure_open()
        self._lease_time = None if seconds is None else _unsigned(seconds, 32)
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_check(
                self._unique_identifier,
                usage_limits_count=self._usage_limits_count,
                cryptographic_usage_mask=self._cryptographic_usage_mask,
                lease_time=self._lease_time,
            )
        )


class DeriveKeyBuilder(_RemainingBase):
    """Fluent typed Derive Key (0x05) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._object_type: int | None = None
        self._unique_identifiers: list[extensions.UniqueIdentifier] = []
        self._id_placeholder: bool = False
        self._derivation_method: int | None = None
        self._derivation_parameters: ttlv.Structure | None = None
        self._attributes: ttlv.Structure | None = None

    def object_type(self, value: int) -> Self:
        self._ensure_open()
        self._object_type = _unsigned(value, 32)
        return self

    def unique_identifier(self, value: extensions.UniqueIdentifier | str) -> Self:
        self._ensure_open()
        uid = _normalize_identifier(value)
        if uid is None:
            _raise_invalid()
        self._id_placeholder = False
        self._unique_identifiers.append(uid)
        return self

    def with_id_placeholder(self) -> Self:
        """Select KMIP 3.0 ID Placeholder instead of explicit source Unique Identifiers."""
        self._ensure_open()
        self._unique_identifiers.clear()
        self._id_placeholder = True
        return self

    def derivation_method(self, value: int) -> Self:
        self._ensure_open()
        self._derivation_method = _unsigned(value, 32)
        return self

    def derivation_parameters(
        self, value: ttlv.Structure | DerivationParametersBuilder
    ) -> Self:
        if isinstance(value, DerivationParametersBuilder):
            with value.build() as built:
                self._derivation_parameters = self._replace_structure(
                    self._derivation_parameters, built
                )
            return self
        self._derivation_parameters = self._replace_structure(
            self._derivation_parameters, value
        )
        return self

    def attributes(self, value: ttlv.Structure) -> Self:
        self._attributes = self._replace_structure(self._attributes, value)
        return self

    def attribute_set(self, value: attribute_operations.AttributeSet) -> Self:
        self._ensure_open()
        if not isinstance(value, attribute_operations.AttributeSet):
            _raise_invalid()
        with value.as_items() as structure:
            return self.attributes(structure)

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        if (
            self._object_type is None
            or self._derivation_method is None
            or self._derivation_parameters is None
            or self._attributes is None
            or (not self._id_placeholder and not self._unique_identifiers)
        ):
            _raise_invalid()
        if self._id_placeholder:
            return _validated_item(
                extensions.client_batch_item_derive_key_with_id_placeholder(
                    self._object_type,
                    self._derivation_method,
                    self._derivation_parameters,
                    self._attributes,
                )
            )
        return _validated_item(
            extensions.client_batch_item_derive_key(
                self._object_type,
                self._unique_identifiers,
                self._derivation_method,
                self._derivation_parameters,
                self._attributes,
            )
        )


class DiscoverVersionsBuilder(_RemainingBase):
    """Fluent typed Discover Versions (0x1E) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._versions: list[tuple[int, int]] | None = None

    def protocol_versions(self, versions: Sequence[tuple[int, int]]) -> Self:
        self._ensure_open()
        self._versions = [(int(m), int(n)) for m, n in versions]
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        if self._versions is None:
            return _validated_item(extensions.client_batch_item_discover_versions())
        return _validated_item(
            extensions.client_batch_item_discover_versions_with_versions(
                self._versions
            )
        )


class GetConstraintsBuilder(_RemainingBase):
    """Fluent typed Get Constraints (0x38) request builder."""

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(extensions.client_batch_item_get_constraints())


class GetUsageAllocationBuilder(_RemainingBase):
    """Fluent typed Get Usage Allocation (0x11) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._unique_identifier: extensions.UniqueIdentifier | None = None
        self._usage_limits_count: int | None = None

    def unique_identifier(
        self, value: extensions.UniqueIdentifier | str | None
    ) -> Self:
        self._ensure_open()
        self._unique_identifier = _normalize_identifier(value)
        return self

    def usage_limits_count(self, count: int) -> Self:
        self._ensure_open()
        self._usage_limits_count = count
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        if self._usage_limits_count is None:
            _raise_invalid()
        return _validated_item(
            extensions.client_batch_item_get_usage_allocation(
                self._unique_identifier, self._usage_limits_count
            )
        )


class ModifyAttributeBuilder(_RemainingBase):
    """Fluent typed Modify Attribute (0x0E) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._unique_identifier: extensions.UniqueIdentifier | None = None
        self._current_attribute: ttlv.TtlvItem | None = None
        self._new_attribute: ttlv.TtlvItem | None = None

    def unique_identifier(
        self, value: extensions.UniqueIdentifier | str | None
    ) -> Self:
        self._ensure_open()
        self._unique_identifier = _normalize_identifier(value)
        return self

    def current_attribute(self, item: ttlv.TtlvItem | None) -> Self:
        self._ensure_open()
        if item is not None and not isinstance(item, ttlv.TtlvItem):
            _raise_invalid()
        copy = item.copy() if item is not None else None
        self._discard(self._current_attribute)
        self._current_attribute = self._own(copy) if copy is not None else None
        return self

    def new_attribute(self, item: ttlv.TtlvItem) -> Self:
        self._ensure_open()
        if not isinstance(item, ttlv.TtlvItem):
            _raise_invalid()
        copy = item.copy()
        self._discard(self._new_attribute)
        self._new_attribute = self._own(copy)
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        if self._new_attribute is None:
            _raise_invalid()
        return _validated_item(
            extensions.client_batch_item_modify_attribute(
                self._unique_identifier, self._current_attribute, self._new_attribute
            )
        )


class ObtainLeaseBuilder(_RemainingBase):
    """Fluent typed Obtain Lease (0x10) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._unique_identifier: extensions.UniqueIdentifier | None = None

    def unique_identifier(
        self, value: extensions.UniqueIdentifier | str | None
    ) -> Self:
        self._ensure_open()
        self._unique_identifier = _normalize_identifier(value)
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_obtain_lease(self._unique_identifier)
        )


class QueryBuilder(_RemainingBase):
    """Fluent typed Query (0x18) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._functions: list[int] = []
        self._object_groups: list[str] = []

    def function(self, query_function: int) -> Self:
        self._ensure_open()
        self._functions.append(_unsigned(query_function, 32))
        return self

    def functions(self, values: Sequence[int]) -> Self:
        self._ensure_open()
        self._functions.extend(_unsigned(v, 32) for v in values)
        return self

    def object_group(self, group: str) -> Self:
        self._ensure_open()
        if not isinstance(group, str):
            _raise_invalid()
        self._object_groups.append(group)
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_query(
                self._functions,
                self._object_groups if self._object_groups else None,
            )
        )


class RngRetrieveBuilder(_RemainingBase):
    """Fluent typed RNG Retrieve (0x25) request builder."""

    def __init__(self, client: Client | None, data_length: int) -> None:
        super().__init__(client)
        self._data_length = _integer_range(data_length, -(1 << 31), (1 << 31) - 1)

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(extensions.client_batch_item_rng_retrieve(self._data_length))


class RngSeedBuilder(_RemainingBase):
    """Fluent typed RNG Seed (0x26) request builder."""

    def __init__(
        self, client: Client | None, data: bytes | bytearray | memoryview
    ) -> None:
        super().__init__(client)
        self._data = bytearray(data)

    def close(self) -> None:
        self._data[:] = bytes(len(self._data))
        super().close()

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(extensions.client_batch_item_rng_seed(self._data))


def _append_enum_and_bytes(
    enum_tag: int, enum_val: int, bytes_tag: int, raw_bytes: bytes | bytearray | memoryview
) -> ttlv.Structure:
    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)) or len(raw_bytes) == 0:
        _raise_invalid()
    staged = bytearray(raw_bytes)
    try:
        with ttlv.codec_limits_defaults() as limits:
            struct = ttlv.ttlv_structure_create()
            try:
                struct = _append_structure_value(
                    struct, enum_tag, ttlv.ttlv_value_enumeration(enum_val), limits
                )
                struct = _append_structure_value(
                    struct, bytes_tag, ttlv.ttlv_value_byte_string(bytes(staged), limits), limits
                )
                return struct
            except BaseException:
                struct.close()
                raise
    finally:
        staged[:] = b"\x00" * len(staged)


def _append_structure_value(
    structure: ttlv.Structure,
    raw_tag: int,
    value: ttlv.Value,
    limits: ttlv.CodecLimits,
) -> ttlv.Structure:
    try:
        with ttlv.raw_tag_from_raw(raw_tag) as rt, ttlv.raw_tag_try_checked(rt) as tag:
            item = ttlv.ttlv_item_create(tag, value, limits)
            try:
                return ttlv.ttlv_structure_with_item(structure, item, limits)
            except BaseException:
                item.close()
                raise
    finally:
        value.close()


def _build_certificate_structure(
    certificate_type: int, certificate_value: bytes | bytearray | memoryview
) -> ttlv.Structure:
    return _append_enum_and_bytes(0x0042_001D, certificate_type, 0x0042_001E, certificate_value)


def _build_cert_request_structure(
    request_type: int, request_value: bytes | bytearray | memoryview
) -> ttlv.Structure:
    return _append_enum_and_bytes(0x0042_0019, request_type, 0x0042_0140, request_value)


def _append_unique_id_item(
    structure: ttlv.Structure,
    uid: extensions.UniqueIdentifier,
    limits: ttlv.CodecLimits,
) -> ttlv.Structure:
    if not isinstance(uid, extensions.UniqueIdentifier):
        _raise_invalid()
    kind = uid.kind
    if kind == extensions.UniqueIdentifierKind.TEXT_STRING:
        if uid.text is None:
            _raise_invalid()
        val = ttlv.ttlv_value_text_string(uid.text.encode("utf-8"), limits)
    elif kind == extensions.UniqueIdentifierKind.ENUMERATION:
        if uid.number is None:
            _raise_invalid()
        val = ttlv.ttlv_value_enumeration(uid.number)
    elif kind == extensions.UniqueIdentifierKind.INTEGER:
        if uid.number is None:
            _raise_invalid()
        val = ttlv.ttlv_value_integer(uid.number)
    elif kind == extensions.UniqueIdentifierKind.REFERENCE:
        if uid.text is None:
            _raise_invalid()
        val = ttlv.ttlv_value_reference(uid.text.encode("utf-8"), limits)
    elif kind == extensions.UniqueIdentifierKind.NAME_REFERENCE:
        if uid.text is None:
            _raise_invalid()
        val = ttlv.ttlv_value_name_reference(uid.text.encode("utf-8"), limits)
    else:
        _raise_invalid()
    return _append_structure_value(structure, 0x0042_0094, val, limits)


class KeyWrappingSpecificationBuilder:
    """Typed fluent builder for KMIP Key Wrapping Specification (§7.18)."""

    __slots__ = (
        "_wrapping_method",
        "_enc_key_id",
        "_enc_key_params",
        "_mac_key_id",
        "_mac_key_params",
        "_attribute_names",
        "_encoding_option",
        "_closed",
    )

    def __init__(self, wrapping_method: int) -> None:
        self._wrapping_method = _unsigned(wrapping_method, 32)
        self._enc_key_id: extensions.UniqueIdentifier | None = None
        self._enc_key_params: ttlv.Structure | None = None
        self._mac_key_id: extensions.UniqueIdentifier | None = None
        self._mac_key_params: ttlv.Structure | None = None
        self._attribute_names: list[str] = []
        self._encoding_option: int | None = None
        self._closed = False

    def _ensure_open(self) -> None:
        if self._closed:
            _raise_invalid()

    def encryption_key_information(
        self,
        unique_identifier: extensions.UniqueIdentifier | str,
        cryptographic_parameters: ttlv.Structure | None = None,
    ) -> Self:
        self._ensure_open()
        uid = _normalize_identifier(unique_identifier)
        if uid is None or uid.kind == extensions.UniqueIdentifierKind.IDENTIFIER:
            _raise_invalid()
        if cryptographic_parameters is not None and not isinstance(cryptographic_parameters, ttlv.Structure):
            _raise_invalid()
        if self._enc_key_params is not None:
            self._enc_key_params.close()
            self._enc_key_params = None
        self._enc_key_id = uid
        self._enc_key_params = None if cryptographic_parameters is None else cryptographic_parameters.copy()
        return self

    def mac_signature_key_information(
        self,
        unique_identifier: extensions.UniqueIdentifier | str,
        cryptographic_parameters: ttlv.Structure | None = None,
    ) -> Self:
        self._ensure_open()
        uid = _normalize_identifier(unique_identifier)
        if uid is None or uid.kind == extensions.UniqueIdentifierKind.IDENTIFIER:
            _raise_invalid()
        if cryptographic_parameters is not None and not isinstance(cryptographic_parameters, ttlv.Structure):
            _raise_invalid()
        if self._mac_key_params is not None:
            self._mac_key_params.close()
            self._mac_key_params = None
        self._mac_key_id = uid
        self._mac_key_params = None if cryptographic_parameters is None else cryptographic_parameters.copy()
        return self

    def attribute_name(self, name: str) -> Self:
        self._ensure_open()
        if not isinstance(name, str):
            _raise_invalid()
        self._attribute_names.append(name)
        return self

    def encoding_option(self, option: int) -> Self:
        self._ensure_open()
        self._encoding_option = _unsigned(option, 32)
        return self

    def build(self) -> ttlv.Structure:
        self._ensure_open()
        if self._enc_key_id is None and self._mac_key_id is None:
            _raise_invalid()
        with ttlv.codec_limits_defaults() as limits:
            spec = ttlv.ttlv_structure_create()
            try:
                spec = _append_structure_value(
                    spec, 0x0042_009E, ttlv.ttlv_value_enumeration(self._wrapping_method), limits
                )
                for info_tag, uid, params in (
                    (0x0042_0036, self._enc_key_id, self._enc_key_params),
                    (0x0042_004E, self._mac_key_id, self._mac_key_params),
                ):
                    if uid is not None:
                        info = ttlv.ttlv_structure_create()
                        try:
                            info = _append_unique_id_item(info, uid, limits)
                            if params is not None:
                                info = _append_structure(info, 0x0042_002B, params.copy(), limits)
                            spec = _append_structure(spec, info_tag, info, limits)
                        except BaseException:
                            info.close()
                            raise
                for name in self._attribute_names:
                    spec = _append_structure_value(
                        spec, 0x0042_000A, ttlv.ttlv_value_text_string(name.encode("utf-8"), limits), limits
                    )
                if self._encoding_option is not None:
                    spec = _append_structure_value(
                        spec, 0x0042_00A3, ttlv.ttlv_value_enumeration(self._encoding_option), limits
                    )
                return spec
            except BaseException:
                spec.close()
                raise

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            for res in (self._enc_key_params, self._mac_key_params):
                if res is not None:
                    try:
                        res.close()
                    except Exception:
                        pass
            self._enc_key_params = None
            self._mac_key_params = None

    def __enter__(self) -> Self:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class DerivationParametersBuilder:
    """Rust-backed fluent builder for KMIP Derivation Parameters."""

    __slots__ = ("_handle",)

    def __init__(self) -> None:
        output = _client_ffi.new("kmipkit_derivation_parameters_builder_t **")
        with _NATIVE_CALL_LOCK:
            _raise_client_status(_client_lib.kmipkit_derivation_parameters_builder_create(output))
        if output[0] == _client_ffi.NULL:
            errors.raise_for_status(7)
        self._handle = output[0]

    def _ensure_open(self) -> None:
        if self._handle == _client_ffi.NULL:
            _raise_invalid()

    def cryptographic_parameters(
        self, parameters: cryptographic_parameters.CryptographicParameters | ttlv.Structure
    ) -> Self:
        self._ensure_open()
        if isinstance(parameters, ttlv.Structure):
            with cryptographic_parameters.CryptographicParameters.from_ttlv(parameters) as typed:
                return self.cryptographic_parameters(typed)
        if not isinstance(parameters, cryptographic_parameters.CryptographicParameters):
            _raise_invalid()
        ptr = _client_ffi.cast(
            "kmipkit_cryptographic_parameters_t *",
            int(_client_ffi.cast("uintptr_t", parameters._pointer())),
        )
        with _NATIVE_CALL_LOCK:
            _raise_client_status(
                _client_lib.kmipkit_derivation_parameters_builder_set_cryptographic_parameters(
                    self._handle, ptr
                )
            )
        return self

    def _set_bytes(self, setter: Any, data: bytes | bytearray | memoryview) -> Self:
        self._ensure_open()
        if not isinstance(data, (bytes, bytearray, memoryview)):
            _raise_invalid()
        raw = bytes(data)
        buf = _client_ffi.new("uint8_t[]", raw) if raw else _client_ffi.NULL
        span = _client_ffi.new("kmipkit_byte_span_v1_t *", {"data": buf, "length": len(raw)})
        try:
            with _NATIVE_CALL_LOCK:
                _raise_client_status(setter(self._handle, span))
        finally:
            if raw:
                _client_ffi.buffer(buf, len(raw))[:] = bytes(len(raw))
        return self

    def initialization_vector(self, iv: bytes | bytearray | memoryview) -> Self:
        return self._set_bytes(
            _client_lib.kmipkit_derivation_parameters_builder_set_initialization_vector, iv
        )

    def derivation_data(self, data: bytes | bytearray | memoryview) -> Self:
        return self._set_bytes(
            _client_lib.kmipkit_derivation_parameters_builder_set_derivation_data, data
        )

    def salt(self, salt: bytes | bytearray | memoryview) -> Self:
        return self._set_bytes(
            _client_lib.kmipkit_derivation_parameters_builder_set_salt, salt
        )

    def iteration_count(self, count: int) -> Self:
        self._ensure_open()
        checked = _integer_range(count, -(1 << 31), (1 << 31) - 1)
        with _NATIVE_CALL_LOCK:
            _raise_client_status(
                _client_lib.kmipkit_derivation_parameters_builder_set_iteration_count(
                    self._handle, checked
                )
            )
        return self

    def extension_item(self, item: ttlv.TtlvItem) -> Self:
        self._ensure_open()
        if not isinstance(item, ttlv.TtlvItem):
            _raise_invalid()
        ptr = _client_ffi.cast(
            "kmipkit_ttlv_item_t *", int(_client_ffi.cast("uintptr_t", item._pointer()))
        )
        with _NATIVE_CALL_LOCK:
            _raise_client_status(
                _client_lib.kmipkit_derivation_parameters_builder_add_extension_item(
                    self._handle, ptr
                )
            )
        return self

    def build(self) -> ttlv.Structure:
        self._ensure_open()
        output = _client_ffi.new("kmipkit_ttlv_structure_t **")
        with _NATIVE_CALL_LOCK:
            _raise_client_status(
                _client_lib.kmipkit_derivation_parameters_builder_build(self._handle, output)
            )
        if output[0] == _client_ffi.NULL:
            errors.raise_for_status(7)
        return ttlv._structure_from_native_address(int(_client_ffi.cast("uintptr_t", output[0])))

    def close(self) -> None:
        if self._handle != _client_ffi.NULL:
            with _NATIVE_CALL_LOCK:
                _client_lib.kmipkit_derivation_parameters_builder_release(self._handle)
            self._handle = _client_ffi.NULL

    def __enter__(self) -> Self:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class DeactivationReason:
    """Typed KMIP 3.0 Deactivation Reason structure value."""

    __slots__ = ("code", "message")

    def __init__(self, code: int, message: str | None = None) -> None:
        self.code = _unsigned(code, 32)
        if message is not None and not isinstance(message, str):
            _raise_invalid()
        self.message = message

    def to_ttlv(self) -> ttlv.Structure:
        with ttlv.codec_limits_defaults() as limits:
            struct = ttlv.ttlv_structure_create()
            try:
                struct = _append_structure_value(
                    struct, 0x0042_01B9, ttlv.ttlv_value_enumeration(self.code), limits
                )
                if self.message is not None:
                    raw = self.message.encode("utf-8")
                    struct = _append_structure_value(
                        struct, 0x0042_01B7, ttlv.ttlv_value_text_string(raw, limits), limits
                    )
                return struct
            except BaseException:
                struct.close()
                raise


class UsageLimits:
    """Typed KMIP Usage Limits structure value."""

    __slots__ = ("total", "count", "unit")

    def __init__(self, total: int, count: int, unit: int) -> None:
        self.total = _integer_range(total, -(1 << 63), (1 << 63) - 1)
        self.count = _integer_range(count, -(1 << 63), (1 << 63) - 1)
        self.unit = _unsigned(unit, 32)

    def to_ttlv(self) -> ttlv.Structure:
        with ttlv.codec_limits_defaults() as limits:
            struct = ttlv.ttlv_structure_create()
            try:
                struct = _append_structure_value(
                    struct, 0x0042_0097, ttlv.ttlv_value_long_integer(self.total), limits
                )
                struct = _append_structure_value(
                    struct, 0x0042_0096, ttlv.ttlv_value_long_integer(self.count), limits
                )
                struct = _append_structure_value(
                    struct, 0x0042_0098, ttlv.ttlv_value_enumeration(self.unit), limits
                )
                return struct
            except BaseException:
                struct.close()
                raise


class Ticket:
    """Typed KMIP Ticket value that zeroizes its buffered bytes on :meth:`close`."""

    __slots__ = ("ticket_type", "_ticket_value", "_closed")

    def __init__(self, ticket_type: int, ticket_value: bytes | bytearray | memoryview) -> None:
        self.ticket_type = _unsigned(ticket_type, 32)
        if not isinstance(ticket_value, (bytes, bytearray, memoryview)) or len(ticket_value) == 0:
            _raise_invalid()
        self._ticket_value = bytearray(ticket_value)
        self._closed = False

    def _ensure_open(self) -> None:
        if self._closed:
            _raise_invalid()

    @property
    def ticket_value(self) -> bytes:
        self._ensure_open()
        return bytes(self._ticket_value)

    def to_ttlv(self) -> ttlv.Structure:
        self._ensure_open()
        return _append_enum_and_bytes(0x0042_014A, self.ticket_type, 0x0042_014B, self._ticket_value)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._ticket_value[:] = b"\x00" * len(self._ticket_value)

    def __enter__(self) -> Self:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class DefaultsInformationBuilder:
    """Rust-backed fluent builder for KMIP 3.0 Defaults Information payloads."""

    __slots__ = ("_handle",)

    def __init__(self) -> None:
        output = _client_ffi.new("kmipkit_defaults_information_builder_t **")
        with _NATIVE_CALL_LOCK:
            _raise_client_status(_client_lib.kmipkit_defaults_information_builder_create(output))
        if output[0] == _client_ffi.NULL:
            errors.raise_for_status(7)
        self._handle = output[0]

    def _ensure_open(self) -> None:
        if self._handle == _client_ffi.NULL:
            _raise_invalid()

    def object_defaults(
        self,
        object_types: int | Sequence[int],
        attributes: attribute_operations.AttributeSet,
        group_links: Sequence[extensions.UniqueIdentifier | str] | None = None,
    ) -> Self:
        self._ensure_open()
        if not isinstance(attributes, attribute_operations.AttributeSet):
            _raise_invalid()
        if isinstance(object_types, bool):
            _raise_invalid()
        if isinstance(object_types, int):
            single = 1
            raw_types = [_unsigned(object_types, 32)]
        else:
            single = 0
            raw_types = [_unsigned(t, 32) for t in object_types]
        type_arr = (
            _client_ffi.new("uint32_t[]", raw_types) if raw_types else _client_ffi.NULL
        )
        norm_links: list[extensions.UniqueIdentifier] = []
        if group_links is not None:
            for item in group_links:
                uid = _normalize_identifier(item)
                if uid is None:
                    _raise_invalid()
                norm_links.append(uid)
        attr_ptr = _client_ffi.cast(
            "kmipkit_attribute_set_t *",
            int(_client_ffi.cast("uintptr_t", attributes._pointer())),
        )
        with extensions._staging_buffer_scope() as staging_buffers:
            if norm_links:
                link_arr = _client_ffi.new("kmipkit_unique_identifier_v1_t[]", len(norm_links))
                for idx, uid in enumerate(norm_links):
                    link_arr[idx] = extensions._client_native_unique_identifier(
                        uid, staging_buffers
                    )[0]
            else:
                link_arr = _client_ffi.NULL
            with _NATIVE_CALL_LOCK:
                _raise_client_status(
                    _client_lib.kmipkit_defaults_information_builder_add_object_defaults_v1(
                        self._handle,
                        type_arr,
                        len(raw_types),
                        single,
                        attr_ptr,
                        link_arr,
                        len(norm_links),
                    )
                )
        return self

    def build(self) -> ttlv.Structure:
        self._ensure_open()
        output = _client_ffi.new("kmipkit_ttlv_structure_t **")
        with _NATIVE_CALL_LOCK:
            _raise_client_status(
                _client_lib.kmipkit_defaults_information_builder_build(self._handle, output)
            )
        if output[0] == _client_ffi.NULL:
            errors.raise_for_status(7)
        return ttlv._structure_from_native_address(int(_client_ffi.cast("uintptr_t", output[0])))

    def close(self) -> None:
        if self._handle != _client_ffi.NULL:
            with _NATIVE_CALL_LOCK:
                _client_lib.kmipkit_defaults_information_builder_release(self._handle)
            self._handle = _client_ffi.NULL

    def __enter__(self) -> Self:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
