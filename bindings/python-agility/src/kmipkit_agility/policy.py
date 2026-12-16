"""Policies, and the keys that sign them."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from ctypes import byref, c_void_p

from kmipkit import Client
from kmipkit.constants import QueryFunction
from kmipkit.operations import QueryRequest

from ._ffi import lib
from ._owned import Owned, c_bytes, made, owned_text, wipe
from ._owned import c_text as _c
from .checks import KmsReport, asked, report_of
from .errors import check

#: What the library reads of a *Query* to check a policy.
_CHECK_ASKS = (
    QueryFunction.QUERY_OPERATIONS,
    QueryFunction.QUERY_OBJECTS,
    QueryFunction.QUERY_SERVER_INFORMATION,
)


def _from_pem(function: Callable[..., int], pem: bytes | bytearray | memoryview) -> int:
    """`function` called with a C copy of `pem`, wiped once it returns."""
    array, length = c_bytes(pem)
    try:
        return made(function, array, length)
    finally:
        wipe(array)


class TrustedKey(Owned):
    """A public key that signed policies are checked with."""

    def __init__(self, pem: bytes | bytearray | memoryview) -> None:
        """The public key in `pem`."""
        super().__init__(
            _from_pem(lib().kmip_agility_trusted_key_from_pem, pem),
            "kmip_agility_trusted_key_free",
        )


class SigningKey(Owned):
    """A private key that signs policies, of any algorithm OpenSSL signs with."""

    def __init__(self, pem: bytes | bytearray | memoryview) -> None:
        """The private key in `pem`: a `bytearray` the program wipes once
        this returns leaves no copy behind (the library wipes its own)."""
        super().__init__(
            _from_pem(lib().kmip_agility_signing_key_from_pem, pem),
            "kmip_agility_signing_key_free",
        )

    def sign(self, text: str) -> str:
        """`text` with its signature as its last line."""
        out = c_void_p()
        with self._use() as handle:
            check(
                lambda error: lib().kmip_agility_signing_key_sign(
                    handle, _c(text), byref(out), error
                )
            )
        return owned_text(out)


@contextmanager
def keys_array(keys: Sequence[Owned]) -> Iterator[object]:
    """A C array of the pointers of `keys`, or None for none, for the calls
    made inside the `with`."""
    with ExitStack() as held:
        pointers = [held.enter_context(key._use()) for key in keys]
        yield (c_void_p * len(keys))(*pointers) if keys else None


class Policy(Owned):
    """A policy, read and checked (docs/agility/policy-format.md): what may
    be sent, and how each key of a recipe is made. It does not change once
    read: its `name`, `version`, `serial`, `deprecated` and `recipes` are read
    once."""

    def __init__(self, handle: int) -> None:
        super().__init__(handle, "kmip_agility_policy_free")
        library = lib()
        self.name: str = library.kmip_agility_policy_name(handle).decode("utf-8")
        #: The first 16 hexadecimal digits of the SHA-256 of the text it was
        #: read from, signature included.
        self.version: str = library.kmip_agility_policy_version(handle).decode("utf-8")
        self.serial: int = int(library.kmip_agility_policy_serial(handle))
        self.deprecated: bool = bool(library.kmip_agility_policy_deprecated(handle))
        self.recipes: list[str] = [
            library.kmip_agility_policy_recipe_name(handle, index).decode("utf-8")
            for index in range(library.kmip_agility_policy_recipe_count(handle))
        ]

    @classmethod
    def from_yaml(cls, text: str) -> Policy:
        """Reads and checks the policy in `text`. `AgilityError` with
        `INVALID_POLICY`, and the line, column and key of the problem."""
        return cls(made(lib().kmip_agility_policy_from_yaml, _c(text)))

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> Policy:
        """Reads and checks the policy in the file `path`."""
        return cls(made(lib().kmip_agility_policy_from_file, _c(path)))

    @classmethod
    def from_signed_yaml(cls, text: str, keys: Sequence[TrustedKey]) -> Policy:
        """Reads and checks the policy in `text`, which must be signed by one
        of `keys`."""
        with keys_array(keys) as array:
            return cls(made(lib().kmip_agility_policy_from_signed_yaml, _c(text), array, len(keys)))

    def check(self, client: Client) -> KmsReport:
        """Whether the server of `client` can make the key of each recipe,
        as far as can be known without making one: a *Query* is sent and
        nothing else, and the policy is not applied
        (docs/agility.md#can-the-kms-do-it). The *Query* passes the client's
        hook, as any other request. If it fails, raises the client's own
        exception, and `AgilityError` if its answer cannot be read."""
        # A copy, taken before the Query: nothing is sent for a closed policy,
        # and the client's hook may close this one without waiting for itself.
        with self._use() as handle:
            copy = Policy._copy(handle)
        with copy, copy._use() as handle:
            payload = client.send_raw(QueryRequest(query_functions=_CHECK_ASKS)).encode()
            return report_of(
                asked(
                    lib().kmip_agility_policy_report,
                    handle,
                    client.version,
                    payload,
                    len(payload),
                )
            )

    @classmethod
    def _copy(cls, lent: int) -> Policy:
        return cls(lib().kmip_agility_policy_clone(lent))

    def __repr__(self) -> str:
        state = ", deprecated" if self.deprecated else ""
        return f"Policy({self.name} {self.version}, serial {self.serial}{state})"
