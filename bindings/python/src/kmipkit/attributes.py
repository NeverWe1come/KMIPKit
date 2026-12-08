"""Lists of attributes.

An attribute is a value with the tag that says which attribute it is:

    attributes = (
        Attributes()
        .add_name("payments-2026")
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)
    )

The library checks each attribute against the specification (its type, and
whether the KMIP version in use has it) when the request that carries the
list is sent: a mistake is an `InvalidRequest` that names the attribute.
`add_raw` is the exception: what it adds is sent as it is.

A list read from a response is a copy that belongs to Python.
"""

from __future__ import annotations

import weakref
from collections.abc import Iterator
from typing import Any

from . import _library
from .constants import Tag
from .item import Item, _take_string, _text


def _lib() -> Any:
    return _library.lib()


class Attributes:
    """A list of attributes; each method that adds one returns the list."""

    __slots__ = ("__weakref__", "_finalizer", "_handle")

    def __init__(self, *items: Item) -> None:
        """An empty list, or one with copies of `items` (added with
        `add_item`)."""
        handle = _lib().kmip_attributes_new()
        if not handle:
            raise MemoryError("no memory for a list of attributes")
        self._handle: int = handle
        self._finalizer = weakref.finalize(self, _lib().kmip_attributes_free, handle)
        for item in items:
            self.add_item(item)

    @classmethod
    def _copy_of(cls, handle: int | None) -> Attributes | None:
        """A copy of a list that belongs to something else (a response)."""
        if not handle:
            return None
        attributes = cls()
        c = _lib()
        for index in range(c.kmip_attributes_count(handle)):
            item = c.kmip_attributes_at(handle, index)
            if not c.kmip_attributes_add_item(attributes._handle, c.kmip_item_clone(item)):
                raise ValueError("an attribute of the response could not be copied")
        return attributes

    def _added(self, added: bool, tag: int) -> Attributes:
        if not added:
            raise ValueError(f"{tag:#08x} is not a tag")
        return self

    def add_integer(self, tag: int, value: int) -> Attributes:
        """An attribute whose value is an Integer (*Cryptographic Length*...;
        for a bit mask, `add_mask`)."""
        return self._added(_lib().kmip_attributes_add_integer(self._handle, tag, value), tag)

    def add_mask(self, tag: int, bits: int) -> Attributes:
        """An attribute whose value is a bit mask (*Cryptographic Usage Mask*
        with `CryptographicUsageMask`...)."""
        bits = int(bits) & 0xFFFFFFFF
        return self._added(_lib().kmip_attributes_add_mask(self._handle, tag, bits), tag)

    def add_long_integer(self, tag: int, value: int) -> Attributes:
        """An attribute whose value is a Long Integer."""
        return self._added(_lib().kmip_attributes_add_long_integer(self._handle, tag, value), tag)

    def add_enumeration(self, tag: int, value: int) -> Attributes:
        """An attribute whose value is an Enumeration (*Cryptographic
        Algorithm*, *Object Type*, *State*...)."""
        return self._added(_lib().kmip_attributes_add_enumeration(self._handle, tag, value), tag)

    def add_boolean(self, tag: int, value: bool) -> Attributes:
        """An attribute whose value is a Boolean (*Sensitive*, *Extractable*...)."""
        return self._added(_lib().kmip_attributes_add_boolean(self._handle, tag, value), tag)

    def add_text(self, tag: int, value: str) -> Attributes:
        """An attribute whose value is a Text String (*Object Group*...)."""
        return self._added(_lib().kmip_attributes_add_text(self._handle, tag, _text(value)), tag)

    def add_bytes(self, tag: int, value: bytes | bytearray | memoryview) -> Attributes:
        """An attribute whose value is a Byte String."""
        data = bytes(value)
        added = _lib().kmip_attributes_add_bytes(self._handle, tag, data, len(data))
        return self._added(added, tag)

    def add_date_time(self, tag: int, seconds: int) -> Attributes:
        """An attribute whose value is a Date Time, in seconds since
        1970-01-01 UTC (*Activation Date*...)."""
        return self._added(_lib().kmip_attributes_add_date_time(self._handle, tag, seconds), tag)

    def add_interval(self, tag: int, seconds: int) -> Attributes:
        """An attribute whose value is an Interval, in seconds."""
        return self._added(_lib().kmip_attributes_add_interval(self._handle, tag, seconds), tag)

    def add_name(self, name: str, name_type: int = 0) -> Attributes:
        """The attribute *Name*: the text and its type (*Uninterpreted Text
        String* if 0)."""
        added = _lib().kmip_attributes_add_name(self._handle, _text(name), name_type)
        return self._added(added, Tag.NAME)

    def add_item(self, item: Item) -> Attributes:
        """An attribute that is any item (a copy of it): a structure
        (*Cryptographic Parameters*, *Link*, a vendor's attribute...) or a
        value built with `Item`."""
        clone = _lib().kmip_item_clone(item._handle)
        return self._added(_lib().kmip_attributes_add_item(self._handle, clone), item.tag)

    def add_raw(self, item: Item) -> Attributes:
        """An attribute sent as it is (a copy of it): the library does not check
        it against the specification as it does every other. For what a
        server accepts and KMIP does not say, and for testing servers."""
        clone = _lib().kmip_item_clone(item._handle)
        return self._added(_lib().kmip_attributes_add_raw(self._handle, clone), item.tag)

    def __len__(self) -> int:
        count: int = _lib().kmip_attributes_count(self._handle)
        return count

    def __getitem__(self, index: int) -> Item:
        count = len(self)
        if index < 0:
            index += count
        if not 0 <= index < count:
            raise IndexError("no attribute at that index")
        item = Item._borrow(_lib().kmip_attributes_at(self._handle, index), self)
        assert item is not None
        return item

    def __iter__(self) -> Iterator[Item]:
        for index in range(len(self)):
            yield self[index]

    def get(self, tag: int) -> Item | None:
        """The first attribute with tag `tag`, or None."""
        return Item._borrow(_lib().kmip_attributes_get(self._handle, tag), self)

    def get_all(self, tag: int) -> list[Item]:
        """Every attribute with tag `tag`."""
        return [item for item in self if item.tag == tag]

    def __contains__(self, tag: object) -> bool:
        return isinstance(tag, int) and self.get(tag) is not None

    @property
    def name(self) -> str | None:
        """The text of the first attribute *Name*, or None."""
        return _take_string(_lib().kmip_attributes_copy_name(self._handle))

    def __repr__(self) -> str:
        names = []
        for item in self:
            tag = item.tag
            names.append(tag.name if isinstance(tag, Tag) else f"{tag:#08x}")
        return f"<Attributes {', '.join(names)}>"


__all__ = ["Attributes"]
