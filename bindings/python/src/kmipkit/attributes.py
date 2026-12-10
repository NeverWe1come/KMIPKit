"""Lists of attributes.

An attribute is a value with the tag that says which attribute it is:

    attributes = (
        Attributes()
        .add_name("payments-2026")
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
    )

The library checks each attribute against the specification (its type, and
whether the KMIP version in use has it) when the request that carries the
list is sent: a mistake is an `InvalidRequest` that names the attribute.
`add_raw` is the exception: what it adds is sent as it is.

A list read from a response is a copy that belongs to Python, and so is
an attribute read from a list (`attributes[0]`, `get`, iterating): changing
the list does not change it.
"""

from __future__ import annotations

import weakref
from collections.abc import Iterator
from ctypes import c_int32, c_int64, c_uint32
from typing import Any, NoReturn

from . import _library
from ._values import flag, number
from .constants import Tag
from .item import Item, _call_with_bytes, _tag, _take_string, _text, mask_describe


def _lib() -> Any:
    return _library.lib()


class Attributes:
    """A list of attributes; each method that adds one returns the list."""

    __slots__ = ("__weakref__", "_as_they_are", "_finalizer", "_handle")

    def __init__(self, *items: Item) -> None:
        """An empty list, or one with copies of `items` (added with
        `add_item`)."""
        handle = _lib().kmip_attributes_new()
        if not handle:
            raise MemoryError("no memory for a list of attributes")
        self._handle: int = handle
        self._finalizer = weakref.finalize(self, _lib().kmip_attributes_free, handle)
        # The indexes of what `add_raw` added: a copy of the list keeps them so.
        self._as_they_are: list[int] = []
        for item in items:
            self.add_item(item)

    def __reduce__(self) -> NoReturn:
        """Refuses: a pickled list would be the address of this one's
        native object, which means nothing once this one is gone or in
        another process."""
        raise TypeError("Attributes cannot be pickled: send each item encoded (Item.encode)")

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
        value = number(value, c_int32, "an Integer")
        return self._added(_lib().kmip_attributes_add_integer(self._handle, _tag(tag), value), tag)

    def add_mask(self, tag: int, bits: int) -> Attributes:
        """An attribute whose value is a bit mask (*Cryptographic Usage Mask*
        with `CryptographicUsageMask`...)."""
        bits = number(bits, c_uint32, "a mask")
        return self._added(_lib().kmip_attributes_add_mask(self._handle, _tag(tag), bits), tag)

    def add_usage(self, bits: int) -> Attributes:
        """The attribute *Cryptographic Usage Mask*: what the object may be
        used for, `CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT`
        for example. Rust's `.usage(mask)` of a call; the same as
        `add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, bits)`."""
        bits = number(bits, c_uint32, "a usage mask")
        added = _lib().kmip_attributes_add_usage(self._handle, bits)
        return self._added(added, Tag.CRYPTOGRAPHIC_USAGE_MASK)

    def add_long_integer(self, tag: int, value: int) -> Attributes:
        """An attribute whose value is a Long Integer."""
        value = number(value, c_int64, "a Long Integer")
        added = _lib().kmip_attributes_add_long_integer(self._handle, _tag(tag), value)
        return self._added(added, tag)

    def add_enumeration(self, tag: int, value: int) -> Attributes:
        """An attribute whose value is an Enumeration (*Cryptographic
        Algorithm*, *Object Type*, *State*...)."""
        value = number(value, c_uint32, "an Enumeration")
        added = _lib().kmip_attributes_add_enumeration(self._handle, _tag(tag), value)
        return self._added(added, tag)

    def add_boolean(self, tag: int, value: bool) -> Attributes:
        """An attribute whose value is a Boolean (*Sensitive*, *Extractable*...)."""
        value = flag(value, "a Boolean")
        return self._added(_lib().kmip_attributes_add_boolean(self._handle, _tag(tag), value), tag)

    def add_text(self, tag: int, value: str) -> Attributes:
        """An attribute whose value is a Text String (*Object Group*...)."""
        added = _lib().kmip_attributes_add_text(
            self._handle, _tag(tag), _text(value, "a Text String")
        )
        return self._added(added, tag)

    def add_bytes(self, tag: int, value: bytes | bytearray | memoryview) -> Attributes:
        """An attribute whose value is a Byte String."""
        tag = _tag(tag)
        added = _call_with_bytes(
            value,
            "a Byte String",
            lambda data, n: _lib().kmip_attributes_add_bytes(self._handle, tag, data, n),
        )
        return self._added(added, tag)

    def add_date_time(self, tag: int, seconds: int) -> Attributes:
        """An attribute whose value is a Date Time, in seconds since
        1970-01-01 UTC (*Activation Date*...)."""
        seconds = number(seconds, c_int64, "a Date Time")
        added = _lib().kmip_attributes_add_date_time(self._handle, _tag(tag), seconds)
        return self._added(added, tag)

    def add_interval(self, tag: int, seconds: int) -> Attributes:
        """An attribute whose value is an Interval, in seconds."""
        seconds = number(seconds, c_uint32, "an Interval")
        added = _lib().kmip_attributes_add_interval(self._handle, _tag(tag), seconds)
        return self._added(added, tag)

    def add_name(self, name: str, name_type: int = 0) -> Attributes:
        """The attribute *Name*: the text and its type (*Uninterpreted Text
        String* if 0)."""
        name_type = number(name_type, c_uint32, "the name type")
        added = _lib().kmip_attributes_add_name(self._handle, _text(name, "a Name"), name_type)
        return self._added(added, Tag.NAME)

    def add_item(self, item: Item) -> Attributes:
        """An attribute that is any item (a copy of it): a structure
        (*Cryptographic Parameters*, *Link*, a vendor's attribute...) or a
        value built with `Item`."""
        if not isinstance(item, Item):
            raise TypeError(f"an attribute is an Item, not {type(item).__name__}")
        clone = _lib().kmip_item_clone(item._handle)
        return self._added(_lib().kmip_attributes_add_item(self._handle, clone), item.tag)

    def add_raw(self, item: Item) -> Attributes:
        """An attribute sent as it is (a copy of it): the library does not check
        it against the specification as it does every other. For what a
        server accepts and KMIP does not say, and for testing servers."""
        if not isinstance(item, Item):
            raise TypeError(f"an attribute is an Item, not {type(item).__name__}")
        clone = _lib().kmip_item_clone(item._handle)
        added = self._added(_lib().kmip_attributes_add_raw(self._handle, clone), item.tag)
        self._as_they_are.append(len(self) - 1)
        return added

    def _add_copies(self, other: Attributes) -> None:
        """Adds a copy of every attribute of `other`, in its order; what it
        has as it is (`add_raw`) stays so."""
        c = _lib()
        for index in range(len(other)):
            clone = c.kmip_item_clone(c.kmip_attributes_at(other._handle, index))
            if index in other._as_they_are:
                self._as_they_are.append(len(self))
                added = c.kmip_attributes_add_raw(self._handle, clone)
            else:
                added = c.kmip_attributes_add_item(self._handle, clone)
            if not added:
                raise ValueError("an attribute could not be copied")

    def __len__(self) -> int:
        count: int = _lib().kmip_attributes_count(self._handle)
        return count

    def __getitem__(self, index: int) -> Item:
        """A copy of the attribute at `index`."""
        if isinstance(index, bool) or not isinstance(index, int):
            raise TypeError(f"an index is a whole number, not {type(index).__name__}")
        count = len(self)
        if index < 0:
            index += count
        if not 0 <= index < count:
            raise IndexError("no attribute at that index")
        item = Item._copy_of(_lib().kmip_attributes_at(self._handle, index))
        assert item is not None
        return item

    def __iter__(self) -> Iterator[Item]:
        for index in range(len(self)):
            yield self[index]

    def get(self, tag: int) -> Item | None:
        """A copy of the first attribute with tag `tag`, or None."""
        return Item._copy_of(_lib().kmip_attributes_get(self._handle, _tag(tag)))

    def get_all(self, tag: int) -> list[Item]:
        """Every attribute with tag `tag`."""
        return [item for item in self if item.tag == tag]

    def __contains__(self, tag: object) -> bool:
        if isinstance(tag, bool) or not isinstance(tag, int) or not 0 <= tag < 2**32:
            return False
        return _lib().kmip_attributes_get(self._handle, tag) is not None

    @property
    def name(self) -> str | None:
        """The text of the first attribute *Name*, or None."""
        return _take_string(_lib().kmip_attributes_copy_name(self._handle))

    def __repr__(self) -> str:
        """The attributes with their values, as people read them:
        `<Attributes Name='k', State=PreActive, CryptographicUsageMask=Encrypt|Decrypt>`.
        Tags and values by the names KMIP gives them in JSON and XML, a
        value KMIP does not name in hexadecimal, a structure in braces; a
        Byte String or a Big Integer (a key, a digest) only by its size,
        and a password never (`Item.describe`)."""
        shown = ", ".join(_shown(item) for item in self)
        return f"<Attributes {shown}>" if shown else "<Attributes>"


def _shown(item: Item) -> str:
    """One attribute as `Name=value`, from `Item.describe`, which hides what
    may be secret."""
    lines = item.describe().splitlines()
    head, _, value = lines[0].partition(": ") if lines else ("?", "", "")
    if len(lines) > 1:
        children = _children(lines[1:], "  ")
        # A Name of KMIP 2.x is its text.
        if head == "Name" and children and children[0].startswith("NameValue="):
            return f"Name={children[0].removeprefix('NameValue=')!r}"
        return f"{head}={{{', '.join(children)}}}"
    text = item.get_text()
    if text is not None and text == value:
        return f"{head}={text!r}"
    bits = item.get_integer()
    if bits is not None:
        mask = mask_describe(item.tag, bits)
        if mask:
            return f"{head}={mask.replace(' | ', '|')}"
    return f"{head}={value}"


def _children(lines: list[str], indent: str) -> list[str]:
    """The fields of a structure as `describe` writes them, one level down
    from `indent`, each as `Name=value` or `Name={...}`."""
    shown: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index].removeprefix(indent)
        head, _, value = line.partition(": ")
        inner: list[str] = []
        index += 1
        while index < len(lines) and lines[index].startswith(indent + "  "):
            inner.append(lines[index])
            index += 1
        if inner:
            shown.append(f"{head}={{{', '.join(_children(inner, indent + '  '))}}}")
        else:
            shown.append(f"{head}={value}")
    return shown


__all__ = ["Attributes"]
