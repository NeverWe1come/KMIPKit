"""What holds something of the C library."""

from __future__ import annotations

import os
import threading
import weakref
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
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
            raise AgilityError(
                INVALID_ARGUMENT,
                "kmipkit-agility: a listener cannot change itself, nor close what holds it",
            )


class _Held:
    """A pointer of the library and how many calls use it. It refers to
    nothing of its object, so that the finalizer can hold it."""

    def __init__(self, pointer: int | None, free: str) -> None:
        self._pointer = pointer
        self._free = free
        self._calls = 0
        self._changed = threading.Condition(threading.Lock())

    @contextmanager
    def use(self, what: str) -> Iterator[int]:
        with self._changed:
            if self._pointer is None:
                raise ValueError(f"the {what} is closed")
            pointer = self._pointer
            self._calls += 1
        try:
            yield pointer
        finally:
            with self._changed:
                self._calls -= 1
                self._changed.notify_all()

    def take(self) -> int | None:
        """The pointer, now the caller's, once no call uses it; None if it
        was taken. From here on, a call that starts finds it closed."""
        with self._changed:
            pointer, self._pointer = self._pointer, None
            try:
                self._changed.wait_for(lambda: pointer is None or not self._calls)
            except BaseException:  # Ctrl+C: it is still open.
                self._pointer = pointer
                raise
        return pointer

    def free(self) -> None:
        pointer = self.take()
        if pointer:
            getattr(lib(), self._free)(pointer)

    def finalize(self) -> None:
        """Frees it, unless a thread is in a call, as a daemon one may be at
        the exit of the interpreter: then it is left to the end of the process."""
        if not self._calls:
            self.free()


class Owned:
    """An object of the library: freed by `close()`, by the end of a `with`,
    or once it is no longer reachable."""

    def __init__(self, handle: int | None, free: str) -> None:
        self._held = _Held(handle, free)
        self._finalizer = weakref.finalize(self, self._held.finalize)

    def _use(self) -> AbstractContextManager[int]:
        """The pointer, for the calls made inside the `with`: `close()` waits
        for its end. No function of the program but a listener is called in it."""
        return self._held.use(type(self).__name__)

    def _give_away(self) -> int:
        """The pointer, which the caller now owns: closing this no longer frees it."""
        handle = self._held.take()
        if handle is None:
            raise ValueError(f"the {type(self).__name__} is closed")
        return handle

    def close(self) -> None:
        """Frees it, once the calls in progress on it end. Closing it again
        does nothing."""
        self._held.free()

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
