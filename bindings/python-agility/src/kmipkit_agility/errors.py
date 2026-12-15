"""What goes wrong in a call of kmipkit-agility."""

from __future__ import annotations

from collections.abc import Callable
from ctypes import byref, c_void_p

from ._ffi import lib

#: A server profile that does not exist, or a setting that cannot be used.
CONFIGURATION = 1
#: A request that cannot be made in the KMIP version asked for, such as a
#: recipe's attribute that version does not have.
INVALID_REQUEST = 5
#: The guard refused: no policy in force has the recipe, or its policy is deprecated.
REFUSED = 14
#: An argument that cannot be used.
INVALID_ARGUMENT = 100
#: What the library, or this package, did not expect, such as an answer of
#: a newer library.
INTERNAL = 101
#: A policy that cannot be read or is not valid; a signed policy whose
#: signature is missing, of a key not trusted, or wrong.
INVALID_POLICY = 120
#: A file that cannot be read.
IO = 121
#: A key that cannot be read, or a signature that cannot be made.
SIGNATURE = 122
#: A store's source could not give its policies the first time.
UNAVAILABLE = 123
#: `deprecate` or `restore` could not write the new version; or
#: `check_with_server` has no answers.
FAILED = 124
#: No *Active* key has the name; if a *Pre-Active* one has, the message has
#: its identifier.
NOT_FOUND = 125
#: More than one *Active* key has the name.
SEVERAL = 126
#: The key is not what the recipe says, or its mark names another recipe.
NOT_AS_RECIPE = 127
#: The server did not say something that has to be known, or says what cannot be.
NOT_KNOWN = 128
#: The new key could not protect data, for the dates it takes from the old one.
EXPIRED = 129
#: Inside the package: the failure of a request it told the library ends the task.
SENDING = 130


class AgilityError(Exception):
    """What went wrong: its `status` (one of the constants of this module,
    or another of the core's), and for a policy that cannot be read, where in
    its text: `line` and `column` (from 1; 0 if none) and `key`
    (`rules[2].allow`, or "")."""

    def __init__(self, status: int, message: str, line: int = 0, column: int = 0, key: str = ""):
        super().__init__(message)
        self.status = status
        self.line = line
        self.column = column
        self.key = key


def _text(value: bytes | None) -> str:
    return "" if value is None else value.decode("utf-8", "replace")


def check(call: Callable[[c_void_p], int]) -> None:
    """Calls `call` with a pointer to an error, and raises `AgilityError` if
    the status it returns is not 0."""
    error = c_void_p()
    status = call(byref(error))  # type: ignore[arg-type]
    if status == 0:
        return
    if not error.value:
        raise AgilityError(status, f"kmipkit-agility: status {status}")
    try:
        raise AgilityError(
            status,
            _text(lib().kmip_agility_error_message(error)),
            int(lib().kmip_agility_error_line(error)),
            int(lib().kmip_agility_error_column(error)),
            _text(lib().kmip_agility_error_key(error)),
        )
    finally:
        lib().kmip_agility_error_free(error)
