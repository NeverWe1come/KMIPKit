"""Items: any structure or value of a KMIP message.

A field of a request that is a structure (*Cryptographic Parameters*, a
*Key Wrapping Specification*, an object to register) is an `Item`, built
with its tag and the items inside it; what a response holds as a structure
(a key, a certificate) is an `Item` too, read with the methods below. This
is what makes the binding complete: there is nothing in the protocol that
cannot be written this way.

    parameters = Item.structure(
        Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
        Item.integer(Tag.TAG_LENGTH, 16),
    )

An item made here belongs to Python and is freed (its secrets erased) when
it is no longer used. One read from a response or from another item belongs
to it: it keeps it alive, and cannot be changed (`clone()` gives one that
can).
"""

from __future__ import annotations

import weakref
from collections.abc import Iterator, Sequence
from ctypes import byref, c_bool, c_char_p, c_int32, c_int64, c_uint32, c_void_p, string_at
from dataclasses import dataclass, field
from typing import Any

from . import _ffi, _library
from .constants import Encoding, ItemType, Tag
from .errors import KmipError, check

_EMPTY = b""


def _lib() -> Any:
    return _library.lib()


def _text(text: str) -> bytes:
    encoded = text.encode("utf-8")
    if b"\0" in encoded:
        raise ValueError("a text of KMIP cannot hold a zero byte")
    return encoded


def _take_string(pointer: int | None) -> str | None:
    """A `char *` of the library, read and freed."""
    if not pointer:
        return None
    try:
        return string_at(pointer).decode("utf-8", "replace")
    finally:
        _lib().kmip_string_free(pointer)


def _take_buffer(buffer: _ffi.kmip_buffer) -> bytes:
    """The bytes of a `kmip_buffer`, copied and freed (erased)."""
    try:
        return string_at(buffer.data, buffer.len) if buffer.data else b""
    finally:
        _lib().kmip_buffer_free(byref(buffer))


@dataclass(frozen=True)
class Naming:
    """How names are written and read in JSON and XML, besides those of the
    specification.

    Attributes:
        vendors: The products (`vendor_product`) whose names are understood
            when reading.
        vendor_names: Whether their items are written by name instead of in
            hexadecimal.
        hexadecimal_enumerations: Whether the values of KMIP's enumerations
            are written in hexadecimal instead of by name.
    """

    vendors: Sequence[str] = field(default_factory=tuple)
    vendor_names: bool = False
    hexadecimal_enumerations: bool = False

    def _c(self, keep: list[Any]) -> _ffi.kmip_naming:
        naming = _ffi.kmip_naming()
        naming.size = _sizeof(_ffi.kmip_naming)
        if self.vendors:
            texts = (c_char_p * len(self.vendors))(*(_text(v) for v in self.vendors))
            keep.append(texts)
            naming.vendors.items = texts
            naming.vendors.count = len(self.vendors)
        naming.vendor_names = self.vendor_names
        naming.hexadecimal_enumerations = self.hexadecimal_enumerations
        return naming


def _sizeof(structure: Any) -> int:
    from ctypes import sizeof

    return sizeof(structure)


class Item:
    """An item of a KMIP message: a value with its tag, or a structure of
    items. Built with the class methods (`Item.structure`, `Item.integer`...)
    and read with the properties and `get_*` methods."""

    __slots__ = ("__weakref__", "_finalizer", "_handle", "_owner")

    _handle: int
    _owner: object | None
    _finalizer: weakref.finalize[Any, Any] | None

    def __init__(self) -> None:
        raise TypeError("items are made with Item.structure(), Item.integer()...")

    @classmethod
    def _own(cls, handle: int | None, what: str = "item") -> Item:
        """An item the caller owns from now on, freed with it."""
        if not handle:
            raise ValueError(f"the {what} could not be made")
        item = object.__new__(cls)
        item._handle = handle
        item._owner = None
        item._finalizer = weakref.finalize(item, _lib().kmip_item_free, handle)
        return item

    @classmethod
    def _borrow(cls, handle: int | None, owner: object) -> Item | None:
        """An item that belongs to `owner`, which it keeps alive."""
        if not handle:
            return None
        item = object.__new__(cls)
        item._handle = handle
        item._owner = owner
        item._finalizer = None
        return item

    @classmethod
    def _copy_of(cls, handle: int | None) -> Item | None:
        """An owned copy of an item that belongs to something else."""
        if not handle:
            return None
        return cls._own(_lib().kmip_item_clone(handle))

    # ---- Building ------------------------------------------------------

    @classmethod
    def structure(cls, tag: int, *children: Item) -> Item:
        """A structure, with the items given inside it (copies of them)."""
        item = cls._own(_lib().kmip_item_structure(tag), f"structure {tag:#08x}")
        item.add(*children)
        return item

    @classmethod
    def integer(cls, tag: int, value: int) -> Item:
        """An Integer."""
        return cls._own(_lib().kmip_item_integer(tag, value))

    @classmethod
    def long_integer(cls, tag: int, value: int) -> Item:
        """A Long Integer."""
        return cls._own(_lib().kmip_item_long_integer(tag, value))

    @classmethod
    def big_integer(cls, tag: int, value: bytes | int) -> Item:
        """A Big Integer: the bytes of its two's complement, big endian, or an
        `int`."""
        if isinstance(value, int):
            length = max(1, (value.bit_length() + 8) // 8)
            value = value.to_bytes(length, "big", signed=True)
        data = bytes(value)
        return cls._own(_lib().kmip_item_big_integer(tag, data or _EMPTY, len(data)))

    @classmethod
    def enumeration(cls, tag: int, value: int) -> Item:
        """An Enumeration."""
        return cls._own(_lib().kmip_item_enumeration(tag, value))

    @classmethod
    def boolean(cls, tag: int, value: bool) -> Item:
        """A Boolean."""
        return cls._own(_lib().kmip_item_boolean(tag, value))

    @classmethod
    def text(cls, tag: int, value: str) -> Item:
        """A Text String."""
        return cls._own(_lib().kmip_item_text(tag, _text(value)))

    @classmethod
    def byte_string(cls, tag: int, value: bytes | bytearray | memoryview) -> Item:
        """A Byte String."""
        data = bytes(value)
        return cls._own(_lib().kmip_item_bytes(tag, data, len(data)))

    @classmethod
    def date_time(cls, tag: int, seconds: int) -> Item:
        """A Date Time: seconds since 1970-01-01 UTC."""
        return cls._own(_lib().kmip_item_date_time(tag, seconds))

    @classmethod
    def interval(cls, tag: int, seconds: int) -> Item:
        """An Interval: seconds."""
        return cls._own(_lib().kmip_item_interval(tag, seconds))

    @classmethod
    def date_time_extended(cls, tag: int, microseconds: int) -> Item:
        """A Date Time Extended: microseconds since 1970-01-01 UTC."""
        return cls._own(_lib().kmip_item_date_time_extended(tag, microseconds))

    @classmethod
    def identifier(cls, tag: int, value: str) -> Item:
        """An Identifier (KMIP 3.0)."""
        return cls._own(_lib().kmip_item_identifier(tag, _text(value)))

    @classmethod
    def unique_identifier(cls, tag: int, value: str, version: int) -> Item:
        """The identifier of an object inside a structure built by hand, in the
        type the KMIP `version` gives it (`client.version`): a Text String
        in 2.x, an Identifier from 3.0."""
        return cls._own(_lib().kmip_item_unique_identifier(tag, _text(value), version))

    @classmethod
    def mask(cls, tag: int, bits: int) -> Item:
        """An Integer that is a bit mask (`CryptographicUsageMask`...)."""
        return cls._own(_lib().kmip_item_mask(tag, int(bits) & 0xFFFFFFFF))

    @classmethod
    def reference(cls, tag: int, value: str) -> Item:
        """A Reference (KMIP 3.0)."""
        return cls._own(_lib().kmip_item_reference(tag, _text(value)))

    @classmethod
    def name_reference(cls, tag: int, value: str) -> Item:
        """A Name Reference (KMIP 3.0)."""
        return cls._own(_lib().kmip_item_name_reference(tag, _text(value)))

    @classmethod
    def decode(
        cls,
        data: bytes | bytearray | memoryview,
        encoding: int = Encoding.TTLV,
        naming: Naming | None = None,
    ) -> Item:
        """Reads an item from TTLV, or from the text of JSON or XML."""
        data = bytes(data)
        out = c_void_p()
        error = c_void_p()
        if naming is None:
            status = _lib().kmip_item_decode(encoding, data, len(data), byref(out), byref(error))
        else:
            keep: list[Any] = []
            names = naming._c(keep)
            status = _lib().kmip_item_decode_naming(
                encoding, data, len(data), byref(names), byref(out), byref(error)
            )
        check(status, error)
        return cls._own(out.value)

    def add(self, *children: Item) -> Item:
        """Adds copies of `children` at the end of this structure; returns it,
        so that calls can be chained."""
        if self._owner is not None:
            raise TypeError("this item belongs to another; change a clone() of it")
        for child in children:
            if not isinstance(child, Item):
                raise TypeError(f"a structure holds items, not {type(child).__name__}")
            if not _lib().kmip_item_add(self._handle, _lib().kmip_item_clone(child._handle)):
                raise ValueError(f"cannot add to {self!r}: it is not a structure")
        return self

    def clone(self) -> Item:
        """A copy that belongs to Python and can be changed."""
        return Item._own(_lib().kmip_item_clone(self._handle))

    def __copy__(self) -> Item:
        return self.clone()

    def __deepcopy__(self, memo: dict[int, Any]) -> Item:
        return self.clone()

    # ---- Reading -------------------------------------------------------

    @property
    def tag(self) -> int:
        """Its tag (a `Tag`, or a vendor's)."""
        value: int = _lib().kmip_item_tag(self._handle)
        try:
            return Tag(value)
        except ValueError:
            return value

    @property
    def type(self) -> ItemType:
        """Its type: Structure, Integer, Text String..."""
        return ItemType(_lib().kmip_item_type(self._handle))

    def __bool__(self) -> bool:
        """Always true: an item is something even if it holds nothing, so
        that `if parent.child(tag):` means "if there is one"."""
        return True

    def __len__(self) -> int:
        """How many items a structure has; 0 if it is not one."""
        count: int = _lib().kmip_item_count(self._handle)
        return count

    def __getitem__(self, index: int) -> Item:
        count = len(self)
        if index < 0:
            index += count
        if not 0 <= index < count:
            raise IndexError("no item at that index")
        child = Item._borrow(_lib().kmip_item_at(self._handle, index), self)
        assert child is not None
        return child

    def __iter__(self) -> Iterator[Item]:
        for index in range(len(self)):
            yield self[index]

    def child(self, tag: int) -> Item | None:
        """The first item with tag `tag` directly inside this structure."""
        return Item._borrow(_lib().kmip_item_child(self._handle, tag), self)

    def children(self, tag: int) -> list[Item]:
        """Every item with tag `tag` directly inside this structure."""
        return [item for item in self if item.tag == tag]

    def find(self, tag: int) -> Item | None:
        """The first item with tag `tag` anywhere inside this one (or itself),
        in depth and in order."""
        return Item._borrow(_lib().kmip_item_find(self._handle, tag), self)

    def get_integer(self) -> int | None:
        """The value of an Integer, or None if it is not one."""
        out = c_int32()
        return out.value if _lib().kmip_item_get_integer(self._handle, byref(out)) else None

    def get_long_integer(self) -> int | None:
        """The value of a Long Integer."""
        out = c_int64()
        ok = _lib().kmip_item_get_long_integer(self._handle, byref(out))
        return out.value if ok else None

    def get_enumeration(self) -> int | None:
        """The value of an Enumeration."""
        out = c_uint32()
        ok = _lib().kmip_item_get_enumeration(self._handle, byref(out))
        return out.value if ok else None

    def get_boolean(self) -> bool | None:
        """The value of a Boolean."""
        out = c_bool()
        return out.value if _lib().kmip_item_get_boolean(self._handle, byref(out)) else None

    def get_date_time(self) -> int | None:
        """The value of a Date Time (seconds) or a Date Time Extended
        (microseconds)."""
        out = c_int64()
        return out.value if _lib().kmip_item_get_date_time(self._handle, byref(out)) else None

    def get_interval(self) -> int | None:
        """The value of an Interval, in seconds."""
        out = c_uint32()
        return out.value if _lib().kmip_item_get_interval(self._handle, byref(out)) else None

    def get_text(self) -> str | None:
        """The text of a Text String, Identifier, Reference or Name Reference."""
        text = _lib().kmip_item_get_text(self._handle)
        return string_at(text.data, text.len).decode("utf-8") if text.data else None

    def get_bytes(self) -> bytes | None:
        """The bytes of a Byte String or Big Integer."""
        data = _lib().kmip_item_get_bytes(self._handle)
        return string_at(data.data, data.len) if data.data else None

    @property
    def value(self) -> Any:
        """The value, whatever the type: an `int` (Integer, Long Integer,
        Enumeration, Interval, Date Time...), a `bool`, a `str`, `bytes`
        (Byte String, Big Integer), or for a structure the list of its
        items."""
        kind = self.type
        if kind == ItemType.STRUCTURE:
            return list(self)
        for getter in (
            self.get_integer,
            self.get_long_integer,
            self.get_enumeration,
            self.get_boolean,
            self.get_date_time,
            self.get_interval,
            self.get_text,
            self.get_bytes,
        ):
            value = getter()
            if value is not None:
                return value
        return None

    def describe(self) -> str:
        """The item as text for a person: names instead of numbers, one item
        per line. The bytes it holds are written too: not for a log."""
        return _take_string(_lib().kmip_item_describe(self._handle)) or ""

    def encode(self, encoding: int = Encoding.TTLV, naming: Naming | None = None) -> bytes:
        """The item in TTLV, or the UTF-8 text of JSON or XML."""
        out = _ffi.kmip_buffer()
        error = c_void_p()
        if naming is None:
            status = _lib().kmip_item_encode(self._handle, encoding, byref(out), byref(error))
        else:
            keep: list[Any] = []
            names = naming._c(keep)
            status = _lib().kmip_item_encode_naming(
                self._handle, encoding, byref(names), byref(out), byref(error)
            )
        check(status, error)
        return _take_buffer(out)

    def key_bytes(self, version: int) -> bytes:
        """The key (or secret) of an object as bytes: what is inside the *Key
        Material* of a Symmetric Key, a Secret Data, a key in PKCS #8... as
        long as it is not wrapped. `version` is the one of the client that
        got it (`client.version`)."""
        out = _ffi.kmip_buffer()
        error = c_void_p()
        status = _lib().kmip_object_key_bytes(self._handle, version, byref(out), byref(error))
        check(status, error)
        return _take_buffer(out)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Item):
            return NotImplemented
        if self._handle == other._handle:
            return True
        try:
            return self.encode() == other.encode()
        except KmipError:
            # An item that cannot be written is equal to none.
            return False

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        # The values are left out: an item may hold a key.
        tag = self.tag
        name = tag.name if isinstance(tag, Tag) else f"{tag:#08x}"
        kind = self.type
        if kind == ItemType.STRUCTURE:
            return f"<Item {name} Structure of {len(self)}>"
        return f"<Item {name} {kind.name}>"


def tag_name(tag: int) -> str | None:
    """The name of a tag in the specification (`"Unique Identifier"`), or None
    if the standard does not define it."""
    name = _lib().kmip_tag_name(tag)
    return None if name is None else bytes(name).decode("utf-8")


def value_name(tag: int, value: int) -> str | None:
    """The name the specification gives to a value of the enumeration the tag
    holds (`"Active"` for `Tag.STATE` and `State.ACTIVE`), or to one bit of
    the mask it holds; None if it does not define it."""
    name = _lib().kmip_value_name(tag, value)
    return None if name is None else bytes(name).decode("utf-8")


def mask_describe(tag: int, bits: int) -> str | None:
    """The bits of a mask by their names, joined with `" | "`; None if the tag
    does not hold a mask."""
    return _take_string(_lib().kmip_mask_describe(tag, int(bits) & 0xFFFFFFFF))


def tag_in_version(tag: int, version: int) -> bool:
    """Whether the specification of `version` defines the tag."""
    return bool(_lib().kmip_tag_in_version(tag, version))


def status_name(status: int) -> str | None:
    """The name of a status (`"TIMEOUT"`), or None if the number is not one."""
    name = _lib().kmip_status_name(status)
    return None if name is None else bytes(name).decode("utf-8")


def library_version() -> str:
    """The version of the C library (`"0.1.0"`)."""
    return bytes(_lib().kmip_library_version()).decode("utf-8")


def vendor_product(name: str) -> str | None:
    """The full name of a product the library has the extensions of
    (`"Cosmian KMS"` for `"cosmian"`), or None."""
    found = _lib().kmip_vendor_product(_text(name))
    return None if found is None else bytes(found).decode("utf-8")


def vendor_products() -> list[str]:
    """The products the library has the extensions of."""
    c = _lib()
    count: int = c.kmip_vendor_product_count()
    return [bytes(c.kmip_vendor_product_at(index)).decode("utf-8") for index in range(count)]


def vendor_tag(product: str, name: str) -> int:
    """The number of a vendor's tag from the name of its product and the name
    the vendor writes it with in JSON and XML; 0 if either is not known."""
    tag: int = _lib().kmip_vendor_tag(_text(product), _text(name))
    return tag


def vendor_value(product: str, tag: int, name: str) -> int:
    """The number of a value a vendor adds to the enumeration of the standard
    tag `tag`; 0 if it is not known."""
    value: int = _lib().kmip_vendor_value(_text(product), tag, _text(name))
    return value


__all__ = [
    "Item",
    "Naming",
    "library_version",
    "mask_describe",
    "status_name",
    "tag_in_version",
    "tag_name",
    "value_name",
    "vendor_product",
    "vendor_products",
    "vendor_tag",
    "vendor_value",
]
