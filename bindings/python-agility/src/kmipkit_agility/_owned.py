"""What holds something of the C library."""

from __future__ import annotations

import os
import threading
import weakref
from collections.abc import Callable
from ctypes import Array, addressof, c_uint8, c_void_p, memset, sizeof, string_at
from enum import IntEnum
from typing import Any

from ._ffi import lib
from .errors import INVALID_ARGUMENT, AgilityError


class Inside(threading.local):
    """Whether this thread is in the listener of a guard or a store. The
    library refuses a listener that changes itself, but a thread that waits
    in the library for it to end may have the lock the change needs."""

    depth = 0

    def __enter__(self) -> None:
        self.depth += 1

    def __exit__(self, *raised: object) -> None:
        self.depth -= 1

    def refuse(self) -> None:
        if self.depth:
            raise AgilityError(INVALID_ARGUMENT, "kmipkit-agility: a listener cannot change itself")


class Owned:
    """An object of the library: freed by `close()`, by the end of a `with`,
    or once it is no longer reachable."""

    def __init__(self, handle: int | None, free: str) -> None:
        self._pointer: int | None = handle
        self._finalizer = weakref.finalize(self, _free, free, handle)

    @property
    def _handle(self) -> int:
        if self._pointer is None or not self._finalizer.alive:
            raise ValueError(f"the {type(self).__name__} is closed")
        return self._pointer

    def _give_away(self) -> int:
        """The pointer, which the caller now owns: closing this no longer frees it."""
        handle = self._handle
        self._finalizer.detach()
        self._pointer = None
        return handle

    def close(self) -> None:
        """Frees it. Closing it again does nothing."""
        self._finalizer()

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


def c_text(text: str | os.PathLike[str] | None) -> bytes | None:
    """`text` as a C string, or None. A zero byte, which C would cut the
    text short at, is a `ValueError`."""
    if text is None:
        return None
    encoded = os.fspath(text).encode("utf-8")
    if b"\0" in encoded:
        raise ValueError("a text holds a zero byte, which C cannot carry")
    return encoded


def c_bytes(value: bytes | bytearray | memoryview) -> tuple[Array[c_uint8], int]:
    """A C copy of `value`, made without another copy in Python (which could
    not be wiped), for `wipe` once the call returns; and its length."""
    view = memoryview(value).cast("B")
    if not view.nbytes:
        return (c_uint8 * 1)(), 0
    return (c_uint8 * view.nbytes).from_buffer_copy(view), view.nbytes


def wipe(array: Array[Any]) -> None:
    """Overwrites a C array with zeros."""
    memset(addressof(array), 0, sizeof(array))


def known(kind: type[IntEnum], number: int) -> Any:
    """`number` as one of `kind`, or the number itself: a newer library may
    say a value this package has no name for."""
    try:
        return kind(number)
    except ValueError:
        return int(number)


def _free(name: str, handle: int | None) -> None:
    if handle:
        getattr(lib(), name)(handle)


def owned_text(pointer: c_void_p) -> str:
    """The text the library gave at `pointer`, which is then freed."""
    try:
        return string_at(pointer.value).decode("utf-8") if pointer.value else ""
    finally:
        lib().kmip_agility_string_free(pointer)


def made(function: Callable[..., int], *arguments: Any) -> int:
    """Calls `function(*arguments, &out, &error)`: what it put in `out`."""
    from ctypes import byref

    from .errors import check

    out = c_void_p()
    check(lambda error: function(*arguments, byref(out), error))
    assert out.value is not None
    return out.value


def strings(pointer: c_void_p) -> list[str]:
    """The texts of a kmip_agility_strings, which is then freed."""
    try:
        count = lib().kmip_agility_strings_count(pointer)
        return [
            lib().kmip_agility_strings_at(pointer, index).decode("utf-8") for index in range(count)
        ]
    finally:
        lib().kmip_agility_strings_free(pointer)
