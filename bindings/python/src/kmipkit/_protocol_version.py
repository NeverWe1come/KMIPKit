"""Shared immutable representation of a KMIP protocol version."""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

_I32_MIN = -(2**31)
_I32_MAX = 2**31 - 1


@dataclass(frozen=True, slots=True)
class ProtocolVersion:
    """A KMIP protocol version pair using raw signed TTLV Integer values."""

    major: int
    minor: int

    V2_0: ClassVar[ProtocolVersion]
    V2_1: ClassVar[ProtocolVersion]
    V3_0: ClassVar[ProtocolVersion]

    def __post_init__(self) -> None:
        for name, value in (("major", self.major), ("minor", self.minor)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be an integer")
            if not _I32_MIN <= value <= _I32_MAX:
                raise ValueError(f"{name} must fit a signed 32-bit integer")


ProtocolVersion.V2_0 = ProtocolVersion(2, 0)
ProtocolVersion.V2_1 = ProtocolVersion(2, 1)
ProtocolVersion.V3_0 = ProtocolVersion(3, 0)
