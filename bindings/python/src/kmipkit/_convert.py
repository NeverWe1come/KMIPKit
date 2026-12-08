"""How the fields of a request or a response cross the ABI.

Each generated payload class lists its fields with the kind the ABI gives
each (`_FIELDS`: `("unique_identifier", "optional_id")`...), which is the
function of `crates/kmipkit-ffi/src/convert.rs` that reads it. One function
per direction converts any payload from it.

What is given to C lives in a `Keep` until the call returns: the bytes and
texts the structure points to. The bytes of a field that may hold a secret
are overwritten with zeros then (`Keep.wipe`).
"""

from __future__ import annotations

from collections.abc import Sequence
from ctypes import (
    POINTER,
    Array,
    addressof,
    byref,
    c_bool,
    c_char_p,
    c_int32,
    c_int64,
    c_uint8,
    c_uint32,
    c_void_p,
    cast,
    memset,
    pointer,
    sizeof,
    string_at,
)
from typing import Any, TypeVar

from . import _ffi
from ._core import Call, DataSource, Id, Request, Response
from .attributes import Attributes
from .constants import DataKind, IdKind
from .item import Item, _text

_NUMBERS: dict[str, Any] = {
    "bool": c_bool,
    "int32_t": c_int32,
    "int64_t": c_int64,
    "uint32_t": c_uint32,
}

_SECRET = frozenset({"secret", "optional_secret", "secrets"})


class Keep:
    """What a C structure given to the library points to, alive until the
    call returns; the secrets among it are erased then."""

    def __init__(self) -> None:
        self.alive: list[Any] = []
        self.secrets: list[Array[c_uint8]] = []

    def data(self, value: bytes | bytearray | memoryview, secret: bool) -> _ffi.kmip_bytes:
        data = bytes(value)
        # A buffer of at least one byte: empty is not the same as absent.
        buffer = (c_uint8 * max(len(data), 1)).from_buffer_copy(data or b"\0")
        self.alive.append(buffer)
        if secret:
            self.secrets.append(buffer)
        return _ffi.kmip_bytes(cast(buffer, POINTER(c_uint8)), len(data))

    def text(self, value: str) -> bytes:
        encoded = _text(value)
        self.alive.append(encoded)
        return encoded

    def array(self, kind: Any, values: Sequence[Any]) -> Any:
        array = (kind * max(len(values), 1))(*values)
        self.alive.append(array)
        return array

    def wipe(self) -> None:
        for buffer in self.secrets:
            memset(addressof(buffer), 0, sizeof(buffer))
        self.secrets.clear()
        self.alive.clear()


# ---------------------------------------------------------------------------
# Python to C
# ---------------------------------------------------------------------------


def _id(value: str | Id | None, keep: Keep) -> _ffi.kmip_id:
    out = _ffi.kmip_id()
    if value is None:
        return out
    if isinstance(value, str):
        out.text = keep.text(value)
        out.kind = IdKind.TEXT
        return out
    if not isinstance(value, Id):
        raise TypeError(f"an identifier is a str or an Id, not {type(value).__name__}")
    out.kind = value.kind
    out.number = value.number
    if value.text is not None:
        out.text = keep.text(value.text)
    return out


def _handle(value: Any, kind: type[Any]) -> int | None:
    if value is None:
        return None
    if not isinstance(value, kind):
        raise TypeError(f"expected {kind.__name__}, not {type(value).__name__}")
    handle: int = value._handle
    return handle


def _list(structure: Any, items: Any, count: int) -> Any:
    out = structure()
    out.items = items
    out.count = count
    return out


def to_c_field(c: Any, name: str, kind: str, value: Any, keep: Keep) -> None:
    """Sets the field `name` of the C structure `c` from a Python value."""
    if kind in ("id", "optional_id"):
        setattr(c, name, _id(value, keep))
    elif kind == "ids":
        if value is not None:
            ids = [_id(each, keep) for each in value]
            setattr(c, name, _list(_ffi.kmip_id_list, keep.array(_ffi.kmip_id, ids), len(ids)))
    elif kind in ("bytes", "optional_bytes", "secret", "optional_secret"):
        if value is not None:
            setattr(c, name, keep.data(value, kind in _SECRET))
    elif kind in ("bytes_list", "secrets"):
        if value is not None:
            each = [keep.data(v, kind in _SECRET) for v in value]
            array = keep.array(_ffi.kmip_bytes, each)
            setattr(c, name, _list(_ffi.kmip_bytes_list, array, len(each)))
    elif kind in ("text", "optional_text"):
        if value is not None:
            setattr(c, name, keep.text(value))
    elif kind == "texts":
        if value is not None:
            texts = [keep.text(v) for v in value]
            array = keep.array(c_char_p, texts)
            setattr(c, name, _list(_ffi.kmip_text_list, array, len(texts)))
    elif kind in ("attributes", "optional_attributes"):
        setattr(c, name, _handle(value, Attributes))
    elif kind in ("attribute", "optional_attribute", "object", "structure", "optional_structure"):
        setattr(c, name, _handle(value, Item))
    elif kind in ("items", "structures"):
        if value is not None:
            handles = [_handle(v, Item) for v in value]
            array = keep.array(c_void_p, handles)
            setattr(c, name, _list(_ffi.kmip_item_list, array, len(handles)))
    elif kind == "optional_data":
        data = _ffi.kmip_data()
        if isinstance(value, DataSource):
            data.kind = value.kind
            data.number = value.number
        elif value is not None:
            given = keep.data(value, True)
            data.data = given.data
            data.len = given.len
            data.kind = DataKind.BYTES
        setattr(c, name, data)
    elif kind in ("enumeration", "optional_enumeration"):
        setattr(c, name, int(value or 0))
    elif kind in ("enumerations", "optional_masks"):
        if value is not None:
            numbers = [int(v) & 0xFFFFFFFF for v in value]
            array = keep.array(c_uint32, numbers)
            setattr(c, name, _list(_ffi.kmip_u32_list, array, len(numbers)))
    elif kind == "optional_mask":
        if value is not None:
            number = c_uint32(int(value) & 0xFFFFFFFF)
            keep.alive.append(number)
            setattr(c, name, pointer(number))
    elif kind.startswith("value:"):
        setattr(c, name, value)
    elif kind.startswith("optional:"):
        if value is not None:
            number = _NUMBERS[kind.split(":", 1)[1]](value)
            keep.alive.append(number)
            setattr(c, name, pointer(number))
    else:
        raise AssertionError(f"no conversion for the kind {kind}")


def request_to_c(request: Request[Any], keep: Keep) -> Any:
    """The C structure of a request, which points into `keep`."""
    c = request._C()
    c.size = sizeof(request._C)
    for name, kind in request._FIELDS:
        to_c_field(c, name, kind, getattr(request, name), keep)
    return c


def response_to_c(response: Response, c: Any, keep: Keep) -> None:
    """Writes the fields of a response into its C structure (for the answer a
    handler gives to *Query*); its `owner` is left as it is."""
    for name, kind in response._FIELDS:
        to_c_field(c, name, kind, getattr(response, name), keep)


def call_to_c(call: Call | None, keep: Keep) -> Any:
    """A `kmip_call`, or None."""
    if call is None:
        return None
    c = _ffi.kmip_call()
    c.size = sizeof(_ffi.kmip_call)
    c.asynchronous = call.asynchronous
    c.values_as_given = call.values_as_given
    if call.extensions:
        handles = [_handle(item, Item) for item in call.extensions]
        array = keep.array(c_void_p, handles)
        c.extensions = _list(_ffi.kmip_item_list, array, len(handles))
    keep.alive.append(c)
    return byref(c)


# ---------------------------------------------------------------------------
# C to Python
# ---------------------------------------------------------------------------


def _read_bytes(value: Any) -> bytes | None:
    return string_at(value.data, value.len) if value.data else None


def _read_text(value: bytes | None) -> str | None:
    return None if value is None else value.decode("utf-8")


def _read_id(value: Any) -> str | Id | None:
    text = _read_text(value.text)
    if value.kind == IdKind.TEXT:
        return text
    return Id(IdKind(value.kind), text, value.number)


def _items(value: Any) -> tuple[Item, ...]:
    if not value.items:
        return ()
    found = (Item._copy_of(value.items[i]) for i in range(value.count))
    return tuple(item for item in found if item is not None)


def from_c_field(c: Any, name: str, kind: str) -> Any:
    """The Python value of the field `name` of a C structure. What it points
    to is copied: nothing returned points into the structure."""
    value = getattr(c, name)
    if kind in ("id", "optional_id"):
        found = _read_id(value)
        return "" if found is None and kind == "id" else found
    if kind == "ids":
        if not value.items:
            return None
        return tuple(_read_id(value.items[i]) for i in range(value.count))
    if kind in ("bytes", "secret"):
        return _read_bytes(value) or b""
    if kind in ("optional_bytes", "optional_secret"):
        return _read_bytes(value)
    if kind in ("bytes_list", "secrets"):
        if not value.items:
            return None
        return tuple(_read_bytes(value.items[i]) or b"" for i in range(value.count))
    if kind == "text":
        return _read_text(value) or ""
    if kind == "optional_text":
        return _read_text(value)
    if kind == "texts":
        if not value.items:
            return None
        return tuple(_read_text(value.items[i]) or "" for i in range(value.count))
    if kind in ("attributes", "optional_attributes"):
        found_attributes = Attributes._copy_of(value)
        if found_attributes is None and kind == "attributes":
            return Attributes()
        return found_attributes
    if kind in ("attribute", "optional_attribute", "object", "structure", "optional_structure"):
        return Item._copy_of(value)
    if kind in ("items", "structures"):
        return _items(value) if value.items else None
    if kind == "optional_data":
        if value.kind == DataKind.BYTES:
            return string_at(value.data, value.len) if value.data else None
        return DataSource(DataKind(value.kind), value.number)
    if kind in ("enumeration", "optional_enumeration") or kind.startswith("value:"):
        return value
    if kind in ("enumerations", "optional_masks"):
        if not value.items:
            return None
        return tuple(value.items[i] for i in range(value.count))
    if kind == "optional_mask" or kind.startswith("optional:"):
        return value[0] if value else None
    raise AssertionError(f"no conversion for the kind {kind}")


_P = TypeVar("_P")


def payload_from_c(cls: type[_P], c: Any) -> _P:
    """A request or response of class `cls` from its C structure."""
    values = {name: from_c_field(c, name, kind) for name, kind in cls._FIELDS}  # type: ignore[attr-defined]
    if issubclass(cls, Response):
        # ABI: the encodings a response did not arrive in come as empty bytes
        # with a pointer, where the header says null: both are "not this one".
        values["raw_ttlv"] = _read_bytes(c.raw_ttlv) or None
        values["raw_json"] = _read_bytes(c.raw_json) or None
        values["raw_xml"] = _read_bytes(c.raw_xml) or None
        values["extensions"] = _items(c.extensions)
        values["unread_attributes"] = _items(c.unread_attributes)
    return cls(**values)
