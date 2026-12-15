"""Crypto-agility for KMIPKit: policies kept outside the program, applied to
every request a client sends, and keys made as their recipes say
(docs/agility.md; the guide: docs/python/agility.md).

A package of its own, next to `kmipkit`, on the C library
`kmipkit_agility_c`. Everything here may be used from any thread, but an
object's `close()` must not run while another call on it does.
"""

from ._ffi import load_library
from .central import CentralServer, check_with_server, deprecate, restore, validate
from .checks import (
    Capability,
    CheckAnswer,
    CheckOutcome,
    CheckState,
    KmsCheck,
    KmsReport,
    MeasuredOn,
    RecipeCheck,
)
from .errors import (
    CONFIGURATION,
    FAILED,
    INTERNAL,
    INVALID_ARGUMENT,
    INVALID_POLICY,
    INVALID_REQUEST,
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
from .store import (
    Change,
    ChangeKind,
    Connection,
    Source,
    Store,
    Stored,
    Unavailable,
    load_profile,
    load_profile_text,
)

__all__ = [
    "CONFIGURATION",
    "FAILED",
    "INTERNAL",
    "INVALID_ARGUMENT",
    "INVALID_POLICY",
    "INVALID_REQUEST",
    "IO",
    "PUBLIC_SUFFIX",
    "REFUSED",
    "SIGNATURE",
    "TAG_ATTRIBUTE",
    "TAG_NAMESPACE",
    "TAG_VENDOR",
    "UNAVAILABLE",
    "AgilityError",
    "Capability",
    "CentralServer",
    "Change",
    "ChangeKind",
    "CheckAnswer",
    "CheckOutcome",
    "CheckState",
    "Connection",
    "Created",
    "Finding",
    "FindingKind",
    "Guard",
    "KmsCheck",
    "KmsReport",
    "MeasuredOn",
    "Mode",
    "Policy",
    "PolicyTag",
    "RecipeCheck",
    "SigningKey",
    "Source",
    "Store",
    "Stored",
    "TrustedKey",
    "Unavailable",
    "check_with_server",
    "deprecate",
    "load_library",
    "load_profile",
    "load_profile_text",
    "restore",
    "validate",
]

__version__ = "0.1.0"
