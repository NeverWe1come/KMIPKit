"""Owned, typed views for KMIP managed objects and key structures."""

from __future__ import annotations

from typing import Any, Self, Sequence

from . import errors, extensions, ttlv
from ._client_ffi import ffi as _client_ffi, lib as _client_lib
from ._handles import _wrap_owned_handle, synchronized_native_call


def _from_item(
    wrapper: type["ManagedTtlvItem"],
    function: Any,
    item: ttlv.TtlvItem,
    *arguments: int,
    metadata: int | None = None,
    owner_kind: int,
    context_raw: int = 0,
) -> "ManagedTtlvItem":
    if not isinstance(item, ttlv.TtlvItem):
        errors.raise_for_status(4)
    output = _client_ffi.new("kmipkit_ttlv_item_t **")
    status = int(function(*arguments, extensions._client_native_item(item), output))
    errors.raise_for_status(status)
    address = int(_client_ffi.cast("uintptr_t", output[0]))
    handle = ttlv.ffi.cast("kmipkit_ttlv_item_t *", address)
    return _wrap_owned_handle(
        wrapper, handle, metadata=metadata, owner_kind=owner_kind, context_raw=context_raw
    )


def _from_fields(
    wrapper: type["ManagedTtlvItem"],
    function: Any,
    fields: Sequence[ttlv.TtlvItem],
    *arguments: int,
    metadata: int | None = None,
    owner_kind: int,
    context_raw: int = 0,
) -> "ManagedTtlvItem":
    if not isinstance(fields, (list, tuple)) or any(
        not isinstance(field, ttlv.TtlvItem) for field in fields
    ):
        errors.raise_for_status(4)
    field_handles = [extensions._client_native_item(field) for field in fields]
    native_fields = (
        _client_ffi.new("kmipkit_ttlv_item_t *[]", field_handles)
        if field_handles
        else _client_ffi.NULL
    )
    output = _client_ffi.new("kmipkit_ttlv_item_t **")
    status = int(function(*arguments, native_fields, len(fields), output))
    errors.raise_for_status(status)
    address = int(_client_ffi.cast("uintptr_t", output[0]))
    handle = ttlv.ffi.cast("kmipkit_ttlv_item_t *", address)
    return _wrap_owned_handle(
        wrapper, handle, metadata=metadata, owner_kind=owner_kind, context_raw=context_raw
    )


def _read_enumeration(item: ttlv.TtlvItem, raw_tag: int) -> int:
    return item.field_enumeration(raw_tag)  # type: ignore[attr-defined,no-any-return]


def _read_integer(item: ttlv.TtlvItem, raw_tag: int) -> int:
    return item.field_integer(raw_tag)  # type: ignore[attr-defined,no-any-return]


def _read_bytes(item: ttlv.TtlvItem, raw_tag: int) -> bytes:
    return item.field_bytes(raw_tag)  # type: ignore[attr-defined,no-any-return]


def _has_field(item: ttlv.TtlvItem, raw_tag: int) -> bool:
    return item.has_field(raw_tag)  # type: ignore[attr-defined,no-any-return]


def _read_type(item: ttlv.TtlvItem, raw_tag: int) -> ttlv.ItemType:
    return item.field_type(raw_tag)  # type: ignore[attr-defined,no-any-return]


class ManagedTtlvItem(ttlv.TtlvItem):
    """Typed wrapper around an independently owned generic TTLV Item."""

    __slots__ = ("_metadata", "_owner_kind", "_context_raw")

    def __init__(
        self,
        handle: Any,
        *,
        _token: object,
        metadata: int | None = None,
        owner_kind: int,
        context_raw: int = 0,
    ) -> None:
        super().__init__(handle, _token=_token)
        self._metadata = metadata
        self._owner_kind = owner_kind
        self._context_raw = context_raw

    def _metadata_value(self) -> int:
        self._pointer()
        metadata = self._metadata
        if metadata is None:
            errors.raise_for_status(4)
        return metadata

    def has_field(self, raw_tag: int) -> bool:
        """Report whether a direct child with this raw tag is present."""
        return self._native_field_read(raw_tag, 1)[0]

    @synchronized_native_call
    def field_item(self, raw_tag: int) -> ttlv.TtlvItem | None:
        """Return an independently owned raw Item for a direct child, if present."""
        self._pointer()
        output = _client_ffi.new("kmipkit_ttlv_item_t **")
        present = _client_ffi.new("uint8_t *")
        status = int(
            _client_lib.kmipkit_managed_value_field_item_read(
                self._owner_kind,
                self._context_raw,
                extensions._client_native_item(self),
                raw_tag,
                present,
                output,
            )
        )
        errors.raise_for_status(status)
        if not present[0]:
            return None
        if output[0] == _client_ffi.NULL:
            errors.raise_for_status(4)
        address = int(_client_ffi.cast("uintptr_t", output[0]))
        handle = ttlv.ffi.cast("kmipkit_ttlv_item_t *", address)
        return _wrap_owned_handle(ttlv.TtlvItem, handle)

    def _native_field_read(
        self,
        raw_tag: int,
        read_kind: int,
        output: Any = None,
        byte_capacity: int = 0,
    ) -> tuple[bool, ttlv.ItemType | None, int, int, int]:
        self._pointer()
        item_handle = extensions._client_native_item(self)
        present = _client_ffi.new("uint8_t *")
        item_type = _client_ffi.new("uint8_t *")
        enumeration = _client_ffi.new("uint32_t *")
        integer = _client_ffi.new("int32_t *")
        byte_length = _client_ffi.new("uint64_t *")
        output_bytes = _client_ffi.NULL if output is None else output
        status = int(
            _client_lib.kmipkit_managed_value_field_read(
                self._owner_kind,
                self._context_raw,
                item_handle,
                raw_tag,
                read_kind,
                present,
                item_type,
                enumeration,
                integer,
                output_bytes,
                byte_capacity,
                byte_length,
            )
        )
        errors.raise_for_status(status)
        is_present = bool(present[0])
        return (
            is_present,
            ttlv.ItemType(item_type[0]) if is_present else None,
            int(enumeration[0]),
            int(integer[0]),
            int(byte_length[0]),
        )

    def field_type(self, raw_tag: int) -> ttlv.ItemType:
        """Return the first direct child's TTLV type for this raw tag."""
        _, item_type, _, _, _ = self._native_field_read(raw_tag, 2)
        if item_type is None:
            errors.raise_for_status(4)
        return item_type

    def field_enumeration(self, raw_tag: int) -> int:
        """Read a direct child's raw Enumeration value."""
        return self._native_field_read(raw_tag, 3)[2]

    def field_integer(self, raw_tag: int) -> int:
        """Read a direct child's Integer value."""
        return self._native_field_read(raw_tag, 4)[3]

    def field_bytes(self, raw_tag: int) -> bytes:
        """Copy a direct Byte String or Big Integer field into Python-owned bytes."""
        length = self._native_field_read(raw_tag, 5)[4]
        if length > 0x7FFF_FFFF:
            errors.raise_for_status(6)
        output = _client_ffi.new("uint8_t[]", length) if length else _client_ffi.NULL
        try:
            copied_length = self._native_field_read(raw_tag, 5, output, length)[4]
            if copied_length != length:
                errors.raise_for_status(4)
            return bytes(_client_ffi.buffer(output, length)) if length else b""
        finally:
            if length:
                _client_ffi.buffer(output, length)[:] = bytes(length)

    def field_read(self, raw_tag: int, read_kind: int) -> bool | ttlv.ItemType | int | bytes:
        """Read a direct child by tag: 1=presence, 2=type, 3=Enumeration, 4=Integer, 5=bytes."""
        if read_kind == 1:
            return self.has_field(raw_tag)
        if read_kind == 2:
            return self.field_type(raw_tag)
        if read_kind == 3:
            return self.field_enumeration(raw_tag)
        if read_kind == 4:
            return self.field_integer(raw_tag)
        if read_kind == 5:
            return self.field_bytes(raw_tag)
        errors.raise_for_status(4)

    def __repr__(self) -> str:
        state = "closed" if self.closed else "open"
        return f"{type(self).__name__}({state}, value=[REDACTED])"


class ManagedObject(ManagedTtlvItem):
    """Known or future KMIP managed object with lossless generic TTLV access."""

    @classmethod
    @synchronized_native_call
    def from_item(cls, object_type: int, item: ttlv.TtlvItem) -> Self:
        """Copy and validate a managed object; unknown object values stay generic."""
        if (
            not isinstance(object_type, int)
            or isinstance(object_type, bool)
            or not 0 <= object_type <= 0xFFFF_FFFF
        ):
            errors.raise_for_status(4)
        return _from_item(
            cls,
            _client_lib.kmipkit_managed_object_from_item,
            item,
            object_type,
            metadata=object_type,
            owner_kind=1,
            context_raw=object_type,
        )  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def from_fields(cls, object_type: int, fields: Sequence[ttlv.TtlvItem]) -> Self:
        """Copy fields into a typed managed object in KMIP table order."""
        if not isinstance(object_type, int) or isinstance(object_type, bool) or not 0 <= object_type <= 0xFFFF_FFFF:
            errors.raise_for_status(4)
        return _from_fields(
            cls, _client_lib.kmipkit_managed_object_from_fields, fields,
            object_type, metadata=object_type, owner_kind=1, context_raw=object_type,
        )  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def certificate(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_certificate_from_fields, fields, metadata=1, owner_kind=1, context_raw=1)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def symmetric_key(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_symmetric_key_from_fields, fields, metadata=2, owner_kind=1, context_raw=2)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def public_key(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_public_key_from_fields, fields, metadata=3, owner_kind=1, context_raw=3)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def private_key(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_private_key_from_fields, fields, metadata=4, owner_kind=1, context_raw=4)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def split_key(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_split_key_from_fields, fields, metadata=5, owner_kind=1, context_raw=5)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def secret_data(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_secret_data_from_fields, fields, metadata=7, owner_kind=1, context_raw=7)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def opaque_object(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_opaque_object_from_fields, fields, metadata=8, owner_kind=1, context_raw=8)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def pgp_key(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_pgp_key_from_fields, fields, metadata=9, owner_kind=1, context_raw=9)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def certificate_request(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_certificate_request_from_fields, fields, metadata=10, owner_kind=1, context_raw=10)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def password_credential(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_password_credential_from_fields, fields, metadata=13, owner_kind=1, context_raw=13)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def device_credential(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_device_credential_from_fields, fields, metadata=14, owner_kind=1, context_raw=14)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def one_time_password_credential(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_one_time_password_credential_from_fields, fields, metadata=15, owner_kind=1, context_raw=15)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def hashed_password_credential(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_hashed_password_credential_from_fields, fields, metadata=16, owner_kind=1, context_raw=16)  # type: ignore[return-value]

    @property
    def object_type(self) -> int:
        return self._metadata_value()

    @property
    def certificate_type(self) -> int:
        return _read_enumeration(self, 0x0042_001D)

    @property
    def certificate_value(self) -> bytes:
        return _read_bytes(self, 0x0042_001E)

    @property
    def certificate_request_type(self) -> int:
        return _read_enumeration(self, 0x0042_0019)

    @property
    def certificate_request_value(self) -> bytes:
        return _read_bytes(self, 0x0042_0140)

    @property
    def opaque_data_type(self) -> int:
        return _read_enumeration(self, 0x0042_0059)

    @property
    def opaque_data_value(self) -> bytes:
        return _read_bytes(self, 0x0042_005A)

    @property
    def pgp_key_version(self) -> int:
        return _read_integer(self, 0x0042_00BE)

    @property
    def secret_data_type(self) -> int:
        return _read_enumeration(self, 0x0042_0086)

    @property
    def key_part_identifier(self) -> int:
        return _read_integer(self, 0x0042_0044)

    @property
    def split_key_method(self) -> int:
        return _read_enumeration(self, 0x0042_008A)

    @property
    def split_key_parts(self) -> int:
        return _read_integer(self, 0x0042_008B)

    @property
    def split_key_threshold(self) -> int:
        return _read_integer(self, 0x0042_008C)

    @property
    def has_key_block(self) -> bool:
        return self.has_field(0x0042_0040)

    @property
    def prime_field_size(self) -> bytes:
        return self.field_bytes(0x0042_0062)


class KeyBlock(ManagedTtlvItem):
    """Validated KMIP Key Block retaining child order and unknown Items."""

    @classmethod
    @synchronized_native_call
    def from_item(cls, item: ttlv.TtlvItem) -> Self:
        return _from_item(cls, _client_lib.kmipkit_key_block_from_item, item, owner_kind=2)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def from_fields(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        """Copy caller-owned Key Block fields in KMIP table order."""
        return _from_fields(cls, _client_lib.kmipkit_key_block_from_fields, fields, owner_kind=2)  # type: ignore[return-value]

    @property
    def key_format_type(self) -> int:
        return self.field_enumeration(0x0042_0042)

    @property
    def key_compression_type(self) -> int:
        return self.field_enumeration(0x0042_0041)

    @property
    def key_value_type(self) -> ttlv.ItemType:
        return self.field_type(0x0042_0045)

    def key_value_item(self) -> ttlv.TtlvItem | None:
        """Return an owned raw Key Value node, retaining wrapped values as ByteString."""
        return self.field_item(0x0042_0045)

    @property
    def cryptographic_algorithm(self) -> int:
        return self.field_enumeration(0x0042_0028)

    @property
    def cryptographic_length(self) -> int:
        return self.field_integer(0x0042_002A)

    @property
    def has_key_wrapping_data(self) -> bool:
        return self.has_field(0x0042_0046)

    def key_wrapping_data_item(self) -> ttlv.TtlvItem | None:
        """Return an owned raw Key Wrapping Data Structure when present."""
        return self.field_item(0x0042_0046)

    @classmethod
    def builder(cls) -> KeyBlockBuilder:
        """Start an ordered typed Key Block builder."""
        return KeyBlockBuilder()


class KeyValue(ManagedTtlvItem):
    """Validated plaintext KMIP Key Value for one explicit key format."""

    @classmethod
    @synchronized_native_call
    def from_item(cls, format_raw: int, item: ttlv.TtlvItem) -> Self:
        if not isinstance(format_raw, int) or isinstance(format_raw, bool) or not 0 <= format_raw <= 0xFFFF_FFFF:
            errors.raise_for_status(4)
        return _from_item(cls, _client_lib.kmipkit_key_value_from_item, item, format_raw, metadata=format_raw, owner_kind=3, context_raw=format_raw)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def from_fields(cls, format_raw: int, fields: Sequence[ttlv.TtlvItem]) -> Self:
        if not isinstance(format_raw, int) or isinstance(format_raw, bool) or not 0 <= format_raw <= 0xFFFF_FFFF:
            errors.raise_for_status(4)
        return _from_fields(cls, _client_lib.kmipkit_key_value_from_fields, fields, format_raw, metadata=format_raw, owner_kind=3, context_raw=format_raw)  # type: ignore[return-value]

    @property
    def format_raw(self) -> int:
        return self._metadata_value()

    @property
    def key_material_type(self) -> ttlv.ItemType:
        return self.field_type(0x0042_0043)

    def key_material_item(self) -> ttlv.TtlvItem | None:
        """Return an owned raw Key Material node when present."""
        return self.field_item(0x0042_0043)

    @property
    def has_attributes(self) -> bool:
        return self.has_field(0x0042_0125)

    def attributes_item(self) -> ttlv.TtlvItem | None:
        """Return an owned raw Attributes Structure when present."""
        return self.field_item(0x0042_0125)

    @classmethod
    def builder(cls, format_raw: int) -> KeyValueBuilder:
        """Start an ordered typed Key Value builder for an explicit key format."""
        return KeyValueBuilder(format_raw)


class KeyMaterial(ManagedTtlvItem):
    """Validated KMIP Key Material with caller-selected open Key Format Type."""

    @classmethod
    @synchronized_native_call
    def from_item(cls, format_raw: int, item: ttlv.TtlvItem) -> Self:
        if not isinstance(format_raw, int) or isinstance(format_raw, bool) or not 0 <= format_raw <= 0xFFFF_FFFF:
            errors.raise_for_status(4)
        return _from_item(cls, _client_lib.kmipkit_key_material_from_item, item, format_raw, metadata=format_raw, owner_kind=4, context_raw=format_raw)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def from_fields(cls, format_raw: int, fields: Sequence[ttlv.TtlvItem]) -> Self:
        if not isinstance(format_raw, int) or isinstance(format_raw, bool) or not 0 <= format_raw <= 0xFFFF_FFFF:
            errors.raise_for_status(4)
        return _from_fields(cls, _client_lib.kmipkit_key_material_from_fields, fields, format_raw, metadata=format_raw, owner_kind=4, context_raw=format_raw)  # type: ignore[return-value]

    @property
    def format_raw(self) -> int:
        return self._metadata_value()

    @property
    def modulus(self) -> bytes:
        return _read_bytes(self, 0x0042_0052)

    @property
    def public_exponent(self) -> bytes:
        return _read_bytes(self, 0x0042_006C)

    @property
    def key_byte_string(self) -> bytes:
        return self.field_bytes(0x0042_003F)

    @property
    def p(self) -> bytes:
        return self.field_bytes(0x0042_005E)

    @property
    def q(self) -> bytes:
        return self.field_bytes(0x0042_0071)

    @property
    def g(self) -> bytes:
        return self.field_bytes(0x0042_0037)

    @property
    def x(self) -> bytes:
        return self.field_bytes(0x0042_009F)

    @property
    def y(self) -> bytes:
        return self.field_bytes(0x0042_00A0)

    @property
    def j(self) -> bytes:
        return self.field_bytes(0x0042_003E)

    @property
    def d(self) -> bytes:
        return self.field_bytes(0x0042_002E)

    @property
    def q_string(self) -> bytes:
        return self.field_bytes(0x0042_0072)

    @property
    def recommended_curve(self) -> int:
        return self.field_enumeration(0x0042_0075)

    @property
    def private_exponent(self) -> bytes:
        return self.field_bytes(0x0042_0063)

    @property
    def prime_exponent_p(self) -> bytes:
        return self.field_bytes(0x0042_0060)

    @property
    def prime_exponent_q(self) -> bytes:
        return self.field_bytes(0x0042_0061)

    @property
    def crt_coefficient(self) -> bytes:
        return self.field_bytes(0x0042_0027)

    @classmethod
    def builder(cls, format_raw: int) -> KeyMaterialBuilder:
        """Start an ordered typed Key Material builder for an explicit key format."""
        return KeyMaterialBuilder(format_raw)


class KeyWrappingData(ManagedTtlvItem):
    """Validated KMIP Key Wrapping Data with lossless nested TTLV access."""

    @classmethod
    @synchronized_native_call
    def from_item(cls, item: ttlv.TtlvItem) -> Self:
        return _from_item(cls, _client_lib.kmipkit_key_wrapping_data_from_item, item, owner_kind=5)  # type: ignore[return-value]

    @classmethod
    @synchronized_native_call
    def from_fields(cls, fields: Sequence[ttlv.TtlvItem]) -> Self:
        return _from_fields(cls, _client_lib.kmipkit_key_wrapping_data_from_fields, fields, owner_kind=5)  # type: ignore[return-value]

    @property
    def wrapping_method(self) -> int:
        return _read_enumeration(self, 0x0042_009E)

    @property
    def has_encryption_key_information(self) -> bool:
        return self.has_field(0x0042_0036)

    def encryption_key_information_item(self) -> ttlv.TtlvItem | None:
        """Return an owned raw Encryption Key Information Structure when present."""
        return self.field_item(0x0042_0036)

    @property
    def has_mac_signature_key_information(self) -> bool:
        return self.has_field(0x0042_004E)

    def mac_signature_key_information_item(self) -> ttlv.TtlvItem | None:
        """Return an owned raw MAC/Signature Key Information Structure when present."""
        return self.field_item(0x0042_004E)

    @property
    def mac_signature(self) -> bytes:
        return self.field_bytes(0x0042_004D)

    @property
    def iv_counter_nonce(self) -> bytes:
        return self.field_bytes(0x0042_003D)

    @property
    def encoding_option(self) -> int:
        return self.field_enumeration(0x0042_00A3)

    @classmethod
    def builder(cls) -> KeyWrappingDataBuilder:
        """Start an ordered typed Key Wrapping Data builder."""
        return KeyWrappingDataBuilder()


class _TtlvFieldListBuilder:
    """Shared resource-safe ordered TTLV field list helper for typed key builders."""

    __slots__ = ("_items", "_limits", "_closed")

    def __init__(self) -> None:
        self._items: list[ttlv.TtlvItem] = []
        self._limits = ttlv.codec_limits_defaults()
        self._closed = False

    def _ensure_open(self) -> None:
        if self._closed:
            errors.raise_for_status(4)

    def _add_value(self, raw_tag: int, value: ttlv.Value) -> None:
        self._ensure_open()
        try:
            with ttlv.raw_tag_from_raw(raw_tag) as raw, ttlv.raw_tag_try_checked(raw) as tag:
                self._items.append(ttlv.ttlv_item_create(tag, value, self._limits))
        finally:
            value.close()

    def add_enumeration(self, raw_tag: int, value: int) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFF_FFFF:
            errors.raise_for_status(4)
        self._add_value(raw_tag, ttlv.ttlv_value_enumeration(value))

    def add_integer(self, raw_tag: int, value: int) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or not -(1 << 31) <= value < (1 << 31):
            errors.raise_for_status(4)
        self._add_value(raw_tag, ttlv.ttlv_value_integer(value))

    def add_bytes(self, raw_tag: int, data: bytes | bytearray | memoryview) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            errors.raise_for_status(4)
        self._add_value(raw_tag, ttlv.ttlv_value_byte_string(bytes(data), self._limits))

    def add_big_integer(self, raw_tag: int, data: bytes | bytearray | memoryview) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            errors.raise_for_status(4)
        self._add_value(raw_tag, ttlv.ttlv_value_big_integer(bytes(data), self._limits))

    def add_structure(self, raw_tag: int, structure: ttlv.Structure) -> None:
        if not isinstance(structure, ttlv.Structure):
            errors.raise_for_status(4)
        self._add_value(raw_tag, ttlv.ttlv_value_structure(structure.copy(), self._limits))

    def add_item(self, item: ttlv.TtlvItem) -> None:
        self._ensure_open()
        if not isinstance(item, ttlv.TtlvItem):
            errors.raise_for_status(4)
        self._items.append(ttlv.ttlv_item_copy(item))

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for item in self._items:
            try:
                item.close()
            except Exception:
                pass
        self._items.clear()
        try:
            self._limits.close()
        except Exception:
            pass


class _FieldListBuilderBase:
    __slots__ = ("_fields",)

    def __init__(self) -> None:
        self._fields = _TtlvFieldListBuilder()

    def field(self, item: ttlv.TtlvItem) -> Self:
        self._fields.add_item(item)
        return self

    def close(self) -> None:
        self._fields.close()

    def __enter__(self) -> Self:
        self._fields._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class KeyBlockBuilder(_FieldListBuilderBase):
    """Typed ordered builder for KMIP Key Block items."""

    def key_format_type(self, value: int) -> KeyBlockBuilder:
        self._fields.add_enumeration(0x0042_0042, value)
        return self

    def key_compression_type(self, value: int) -> KeyBlockBuilder:
        self._fields.add_enumeration(0x0042_0041, value)
        return self

    def cryptographic_algorithm(self, value: int) -> KeyBlockBuilder:
        self._fields.add_enumeration(0x0042_0028, value)
        return self

    def cryptographic_length(self, bits: int) -> KeyBlockBuilder:
        self._fields.add_integer(0x0042_002A, bits)
        return self

    def key_value(self, value: KeyValue) -> KeyBlockBuilder:
        if not isinstance(value, KeyValue):
            errors.raise_for_status(4)
        self._fields.add_item(value)
        return self

    def key_value_wrapped(self, wrapped_bytes: bytes | bytearray | memoryview) -> KeyBlockBuilder:
        self._fields.add_bytes(0x0042_0045, wrapped_bytes)
        return self

    def key_value_item(self, item: ttlv.TtlvItem) -> KeyBlockBuilder:
        self._fields.add_item(item)
        return self

    def key_wrapping_data(self, data: KeyWrappingData) -> KeyBlockBuilder:
        if not isinstance(data, KeyWrappingData):
            errors.raise_for_status(4)
        self._fields.add_item(data)
        return self

    def build(self) -> KeyBlock:
        self._fields._ensure_open()
        return KeyBlock.from_fields(self._fields._items)


class KeyValueBuilder(_FieldListBuilderBase):
    """Typed ordered builder for KMIP Key Value items."""

    __slots__ = ("_format_raw",)

    def __init__(self, format_raw: int) -> None:
        super().__init__()
        if not isinstance(format_raw, int) or isinstance(format_raw, bool) or not 0 <= format_raw <= 0xFFFF_FFFF:
            errors.raise_for_status(4)
        self._format_raw = format_raw

    def key_material(self, material: KeyMaterial) -> KeyValueBuilder:
        if not isinstance(material, KeyMaterial):
            errors.raise_for_status(4)
        self._fields.add_item(material)
        return self

    def key_material_bytes(self, raw_bytes: bytes | bytearray | memoryview) -> KeyValueBuilder:
        self._fields.add_bytes(0x0042_0043, raw_bytes)
        return self

    def key_material_item(self, item: ttlv.TtlvItem) -> KeyValueBuilder:
        self._fields.add_item(item)
        return self

    def attributes(self, value: Any) -> KeyValueBuilder:
        if isinstance(value, ttlv.Structure):
            self._fields.add_structure(0x0042_0125, value)
            return self
        from .attribute_operations import AttributeSet

        if isinstance(value, AttributeSet):
            with value.as_items() as structure:
                self._fields.add_structure(0x0042_0125, structure)
            return self
        errors.raise_for_status(4)

    def build(self) -> KeyValue:
        self._fields._ensure_open()
        return KeyValue.from_fields(self._format_raw, self._fields._items)


class KeyMaterialBuilder(_FieldListBuilderBase):
    """Typed ordered builder for KMIP Key Material items."""

    __slots__ = ("_format_raw",)

    def __init__(self, format_raw: int) -> None:
        super().__init__()
        if not isinstance(format_raw, int) or isinstance(format_raw, bool) or not 0 <= format_raw <= 0xFFFF_FFFF:
            errors.raise_for_status(4)
        self._format_raw = format_raw

    def modulus(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_0052, data)
        return self

    def public_exponent(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_006C, data)
        return self

    def key_byte_string(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_bytes(0x0042_003F, data)
        return self

    def p(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_005E, data)
        return self

    def q(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_0071, data)
        return self

    def g(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_0037, data)
        return self

    def x(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_009F, data)
        return self

    def y(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_00A0, data)
        return self

    def j(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_003E, data)
        return self

    def d(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_002E, data)
        return self

    def q_string(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_bytes(0x0042_0072, data)
        return self

    def recommended_curve(self, value: int) -> KeyMaterialBuilder:
        self._fields.add_enumeration(0x0042_0075, value)
        return self

    def private_exponent(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_0063, data)
        return self

    def prime_exponent_p(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_0060, data)
        return self

    def prime_exponent_q(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_0061, data)
        return self

    def crt_coefficient(self, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(0x0042_0027, data)
        return self

    def field_bytes(self, raw_tag: int, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_bytes(raw_tag, data)
        return self

    def field_big_integer(self, raw_tag: int, data: bytes | bytearray | memoryview) -> KeyMaterialBuilder:
        self._fields.add_big_integer(raw_tag, data)
        return self

    def field_enumeration(self, raw_tag: int, value: int) -> KeyMaterialBuilder:
        self._fields.add_enumeration(raw_tag, value)
        return self

    def field_integer(self, raw_tag: int, value: int) -> KeyMaterialBuilder:
        self._fields.add_integer(raw_tag, value)
        return self

    def build(self) -> KeyMaterial:
        self._fields._ensure_open()
        return KeyMaterial.from_fields(self._format_raw, self._fields._items)


class KeyWrappingDataBuilder(_FieldListBuilderBase):
    """Typed ordered builder for KMIP Key Wrapping Data items."""

    def wrapping_method(self, value: int) -> KeyWrappingDataBuilder:
        self._fields.add_enumeration(0x0042_009E, value)
        return self

    def encryption_key_information(self, info: ttlv.Structure) -> KeyWrappingDataBuilder:
        self._fields.add_structure(0x0042_0036, info)
        return self

    def mac_signature_key_information(self, info: ttlv.Structure) -> KeyWrappingDataBuilder:
        self._fields.add_structure(0x0042_004E, info)
        return self

    def mac_signature(self, data: bytes | bytearray | memoryview) -> KeyWrappingDataBuilder:
        self._fields.add_bytes(0x0042_004D, data)
        return self

    def iv_counter_nonce(self, data: bytes | bytearray | memoryview) -> KeyWrappingDataBuilder:
        self._fields.add_bytes(0x0042_003D, data)
        return self

    def encoding_option(self, value: int) -> KeyWrappingDataBuilder:
        self._fields.add_enumeration(0x0042_00A3, value)
        return self

    def build(self) -> KeyWrappingData:
        self._fields._ensure_open()
        return KeyWrappingData.from_fields(self._fields._items)


__all__ = [
    "KeyBlock",
    "KeyBlockBuilder",
    "KeyMaterial",
    "KeyMaterialBuilder",
    "KeyValue",
    "KeyValueBuilder",
    "KeyWrappingData",
    "KeyWrappingDataBuilder",
    "ManagedObject",
]
