"""Crypto-agility for KMIPKit: policies kept outside the program, applied to
every request a client sends, and keys made as their recipes say
(docs/agility.md; the guide: docs/python/agility.md).

A package of its own, next to `kmipkit`, on the C library
`kmipkit_agility_c`. Everything here may be used from any thread.
"""

from ._ffi import load_library
from .central import CentralServer, deprecate, restore, validate
from .errors import (
    CONFIGURATION,
    FAILED,
    INVALID_ARGUMENT,
    INVALID_POLICY,
    IO,
    REFUSED,
    SIGNATURE,
    UNAVAILABLE,
    AgilityError,
)
from .guard import (
    PUBLIC_SUFFIX,
    TAG_ATTRIBUTE,
    TAG_NAMESPACE,
    TAG_VENDOR,
    Created,
    Finding,
    FindingKind,
    Guard,
    Mode,
    PolicyTag,
)
from .policy import Policy, SigningKey, TrustedKey
from .store import Change, ChangeKind, Connection, Source, Store, Stored, Unavailable

__all__ = [
    "CONFIGURATION",
    "FAILED",
    "INVALID_ARGUMENT",
    "INVALID_POLICY",
    "IO",
    "PUBLIC_SUFFIX",
    "REFUSED",
    "SIGNATURE",
    "TAG_ATTRIBUTE",
    "TAG_NAMESPACE",
    "TAG_VENDOR",
    "UNAVAILABLE",
    "AgilityError",
    "CentralServer",
    "Change",
    "ChangeKind",
    "Connection",
    "Created",
    "Finding",
    "FindingKind",
    "Guard",
    "Mode",
    "Policy",
    "PolicyTag",
    "SigningKey",
    "Source",
    "Store",
    "Stored",
    "TrustedKey",
    "Unavailable",
    "deprecate",
    "load_library",
    "restore",
    "validate",
]

__version__ = "0.1.0"
