"""What holds something of the C library."""

from __future__ import annotations

import weakref
from collections.abc import Callable
from ctypes import c_void_p, string_at
from typing import Any

from ._ffi import lib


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
