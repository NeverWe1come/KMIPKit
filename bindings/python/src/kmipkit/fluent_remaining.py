"""Remaining fluent KMIP 2.1 / 3.0 builders and ProtectionStorageMasks."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any, NoReturn, Self

from . import async_operations, attribute_operations, errors, extensions, ttlv
from .client import Batch, BatchResult, RequestOptions, _unsigned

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


def _validated_item(item: extensions.ClientBatchItem) -> extensions.ClientBatchItem:
    try:
        report = item.validation_report()
        try:
            if not report.is_valid:
                _raise_invalid()
            return item
        finally:
            report.close()
    except BaseException:
        item.close()
        raise


class _RemainingBase:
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
        with self.build():
            pass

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

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        with async_operations.PollRequest.create(self._correlation_value) as req:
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


class CertifyBuilder(_RemainingBase):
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

    def attributes(self, value: ttlv.Structure | None) -> Self:
        self._attributes = self._replace_structure(self._attributes, value)
        return self

    def attribute_set(self, value: attribute_operations.AttributeSet) -> Self:
        self._ensure_open()
        if not isinstance(value, attribute_operations.AttributeSet):
            _raise_invalid()
        with value.as_items() as structure:
            return self.attributes(structure)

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


class DelegatedLoginBuilder(_RemainingBase):
    """Fluent typed Delegated Login (0x2F) request builder."""

    def __init__(self, client: Client | None, rights: ttlv.Structure) -> None:
        super().__init__(client)
        if not isinstance(rights, ttlv.Structure):
            _raise_invalid()
        self._rights = self._own(rights.copy())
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

    def usage_limits(self, value: ttlv.Structure | None) -> Self:
        self._usage_limits = self._replace_structure(self._usage_limits, value)
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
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

    def key_wrapping_specification(self, value: ttlv.Structure | None) -> Self:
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


class JoinSplitKeyBuilder(_RemainingBase):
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

    def attributes(self, value: ttlv.Structure | None) -> Self:
        self._attributes = self._replace_structure(self._attributes, value)
        return self

    def attribute_set(self, value: attribute_operations.AttributeSet) -> Self:
        self._ensure_open()
        if not isinstance(value, attribute_operations.AttributeSet):
            _raise_invalid()
        with value.as_items() as structure:
            return self.attributes(structure)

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


class LoginBuilder(_RemainingBase):
    """Fluent typed Login (0x2D) request builder."""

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

    def usage_limits(self, value: ttlv.Structure | None) -> Self:
        self._usage_limits = self._replace_structure(self._usage_limits, value)
        return self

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

    def __init__(self, client: Client | None, ticket: ttlv.Structure) -> None:
        super().__init__(client)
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

    def interface(self, value: ttlv.Structure | None) -> Self:
        self._interface = self._replace_structure(self._interface, value)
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

    def certificate_request(self, value: ttlv.Structure | None) -> Self:
        self._certificate_request = self._replace_structure(
            self._certificate_request, value
        )
        return self

    def certificate(self, value: ttlv.Structure | None) -> Self:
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


class SetConstraintsBuilder(_RemainingBase):
    """Fluent typed Set Constraints (0x37) request builder."""

    def __init__(self, client: Client | None, constraints: ttlv.Structure) -> None:
        super().__init__(client)
        if not isinstance(constraints, ttlv.Structure):
            _raise_invalid()
        self._constraints = self._own(constraints.copy())

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_set_constraints(self._constraints)
        )


class SetDefaultsBuilder(_RemainingBase):
    """Fluent typed Set Defaults (0x36) request builder."""

    def __init__(self, client: Client | None = None) -> None:
        super().__init__(client)
        self._defaults_information: ttlv.Structure | None = None

    def defaults_information(self, value: ttlv.Structure | None) -> Self:
        self._defaults_information = self._replace_structure(
            self._defaults_information, value
        )
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_set_defaults(self._defaults_information)
        )


class SetEndpointRoleBuilder(_RemainingBase):
    """Fluent typed Set Endpoint Role (0x32) request builder."""

    def __init__(self, client: Client | None, endpoint_role: int) -> None:
        super().__init__(client)
        self._endpoint_role = _unsigned(endpoint_role, 32)
        self._vendor_identification: str | None = None

    def vendor_identification(self, value: str | None) -> Self:
        self._ensure_open()
        self._vendor_identification = value
        return self

    def build(self) -> extensions.ClientBatchItem:
        self._ensure_open()
        return _validated_item(
            extensions.client_batch_item_set_endpoint_role(
                self._endpoint_role, self._vendor_identification
            )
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
        self._unique_identifiers.append(uid)
        return self

    def derivation_method(self, value: int) -> Self:
        self._ensure_open()
        self._derivation_method = _unsigned(value, 32)
        return self

    def derivation_parameters(self, value: ttlv.Structure) -> Self:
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
        ):
            _raise_invalid()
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
