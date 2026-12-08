"""What the generated operations are built on: identifiers, data, what a
request is sent with, and the base classes of requests and responses."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, Generic, TypeAlias, TypeVar

from .constants import DataKind, IdKind

if TYPE_CHECKING:
    from .item import Item

#: Bytes given to the library: any of the three forms, copied once into C and
#: erased there after the call.
Bytes: TypeAlias = bytes | bytearray | memoryview


@dataclass(frozen=True)
class Id:
    """A *Unique Identifier* in one of the forms other than plain text.

    Almost every identifier is the text a server returned, and is given and
    received as a `str`. The other forms the specification allows are made
    with the class methods: `Id.placeholder()`, `Id.index(n)`, and in KMIP
    3.0 `Id.reference(text)` and `Id.name(text)`.
    """

    kind: IdKind
    text: str | None = None
    number: int = 0

    @classmethod
    def placeholder(cls, value: int | None = None) -> Id:
        """A value of the *Unique Identifier* enumeration: by default the ID
        Placeholder, the object of the previous operation of a batch."""
        from .constants import UniqueIdentifier

        number = UniqueIdentifier.ID_PLACEHOLDER if value is None else value
        return cls(IdKind.PLACEHOLDER, None, int(number))

    @classmethod
    def index(cls, index: int) -> Id:
        """The `index`th identifier of the batch."""
        return cls(IdKind.INDEX, None, index)

    @classmethod
    def reference(cls, text: str) -> Id:
        """A *Reference* (KMIP 3.0)."""
        return cls(IdKind.REFERENCE, text)

    @classmethod
    def name(cls, text: str) -> Id:
        """A *Name Reference* (KMIP 3.0): the *Name* of the object."""
        return cls(IdKind.NAME, text)


@dataclass(frozen=True)
class DataSource:
    """*Data* of a cryptographic operation that is not bytes given here: in a
    batch, data an earlier operation of it produced."""

    kind: DataKind
    number: int

    @classmethod
    def output_of(cls, value: int) -> DataSource:
        """The output of an earlier operation: a value of the *Data*
        enumeration (`constants.Data`)."""
        return cls(DataKind.OUTPUT_OF, int(value))

    @classmethod
    def index(cls, index: int) -> DataSource:
        """The `index`th data of the batch."""
        return cls(DataKind.INDEX, index)


@dataclass(kw_only=True)
class Call:
    """What a request is sent with besides its own fields.

    Attributes:
        asynchronous: Whether the server may perform it asynchronously
            (`AsynchronousIndicator`): Optional lets it, Mandatory requires
            it, Prohibited forbids it. 0 says nothing, which a server takes
            as Prohibited. A request left pending raises `Pending`, whose
            `correlation_value` is what to give to Poll or Cancel.
        extensions: Fields of a vendor to send after those of the request:
            items built from a tag of the vendor. A vendor's *attribute* goes
            in the attributes instead.
        values_as_given: Send the values of enumerations as the numbers
            given, without checking that the KMIP version in use defines
            them (off: everything that is not strictly the standard is
            asked for).
    """

    asynchronous: int = 0
    extensions: Sequence[Item] = field(default_factory=tuple)
    values_as_given: bool = False


_R = TypeVar("_R", bound="Response")


@dataclass(kw_only=True)
class Request(Generic[_R]):
    """A request of an operation: the generated `CreateRequest`, `GetRequest`..."""

    OPERATION: ClassVar[int]
    _RESPONSE: ClassVar[Any]
    _C: ClassVar[Any]
    _FIELDS: ClassVar[tuple[tuple[str, str], ...]]


@dataclass(frozen=True, kw_only=True)
class Response:
    """What a server answered: the generated `CreateResponse`, `GetResponse`...

    Besides the fields of the operation, every response has:

    Attributes:
        raw_ttlv: The whole response message as it arrived, if it was TTLV.
        raw_json: The same, if it was JSON.
        raw_xml: The same, if it was XML.
        extensions: The fields with a vendor's tag.
        unread_attributes: The attributes the library could not read, kept
            apart when the client is told so (`UnreadableAttributes.KEEP`).
    """

    _C: ClassVar[Any]
    _FIELDS: ClassVar[tuple[tuple[str, str], ...]]

    raw_ttlv: bytes | None = field(default=None, repr=False)
    raw_json: bytes | None = field(default=None, repr=False)
    raw_xml: bytes | None = field(default=None, repr=False)
    extensions: tuple[Item, ...] = field(default=(), repr=False)
    unread_attributes: tuple[Item, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class Receipt(Generic[_R]):
    """What adding a request to a batch gives: what its result is asked for
    with (`BatchResults.get`)."""

    index: int
    request: Request[_R] = field(repr=False)
