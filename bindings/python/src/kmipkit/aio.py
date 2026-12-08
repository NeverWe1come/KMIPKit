"""The asynchronous pool, for `asyncio`.

    async with await AsyncPool.connect(options, 4) as pool:
        responses = await asyncio.gather(
            *(pool.get(unique_identifier=id) for id in ids)
        )

A request returns as soon as the library has read it; the answer arrives on
a thread of the pool, where every request in flight advances (a hundred
requests are one thread, not a hundred), and is handed to the event loop
that awaits it. Nothing of the event loop is blocked while requests are in
flight.

An awaited request that is cancelled is still sent and answered: only its
answer is dropped.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import threading
import weakref
from ctypes import byref, c_void_p
from typing import TYPE_CHECKING, Any, TypeVar

from . import _convert, _ffi, _library
from ._core import Call, Request, Response
from .errors import check, error_from
from .item import _take_string
from .operations import AsyncOperations

if TYPE_CHECKING:
    from .batch import Batch, BatchResults
    from .client import Options

_R = TypeVar("_R", bound=Response)


def _lib() -> Any:
    return _library.lib()


# What is waiting for an answer, by the number given to C as `user`: the
# loop and future to give it to, and how to read it. A number, not a Python
# object, crosses into C, so that nothing is freed while C holds it.
_pending: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Future[Any], Any]] = {}
_pending_lock = threading.Lock()
_numbers = itertools.count(1)


def _settle(future: asyncio.Future[Any], outcome: Any) -> None:
    if future.cancelled():
        return
    if isinstance(outcome, BaseException):
        future.set_exception(outcome)
    else:
        future.set_result(outcome)


def _deliver(user: int | None, read: Any) -> None:
    """On the thread of the pool: reads the answer for `user` while it lives,
    and hands it to the loop that waits for it."""
    with _pending_lock:
        entry = _pending.pop(user or 0, None)
    if entry is None:
        return
    loop, future, how = entry
    try:
        outcome = read(how)
    except BaseException as error:  # noqa: BLE001 - nothing may cross back into C
        outcome = error
    # A loop that was closed has nobody waiting any more.
    with contextlib.suppress(RuntimeError):
        loop.call_soon_threadsafe(_settle, future, outcome)


def _on_completion(user: int | None, status: int, response: int | None, error: int | None) -> None:
    def read(response_class: Any) -> Any:
        if status != 0:
            return error_from(status, error)
        c_response = response_class._C.from_address(response)
        # The structure lives only during this call: everything is copied.
        return _convert.payload_from_c(response_class, c_response)

    _deliver(user, read)


def _on_batch(user: int | None, status: int, results: int | None, error: int | None) -> None:
    from .batch import _results

    def read(receipts: Any) -> Any:
        if status != 0:
            return error_from(status, error)
        return _results(results or 0, receipts)

    _deliver(user, read)


# The functions C calls, alive as long as the module.
_COMPLETION = _ffi.kmip_completion(_on_completion)
_BATCH_COMPLETION = _ffi.kmip_batch_completion(_on_batch)


def _free_pool(handle: int, trace: object) -> None:
    del trace
    _lib().kmip_async_pool_free(handle)


class AsyncPool(AsyncOperations):
    """Connections to one server for requests that do not block, as
    coroutines: `await pool.create(...)`, `await pool.send(request)`.

    Made with `await AsyncPool.connect(options, size)`, which opens the first
    connection on a thread of its own (`AsyncPool(options, size)` does the
    same, blocking). Closed with `await pool.aclose()` or at the end of an
    `async with` block, which wait for every request in flight; `close()`
    is the same for code that is not a coroutine. A pool can be used from
    several threads and event loops at once.
    """

    def __init__(self, options: Options, size: int) -> None:
        if not _library.has_async():
            raise RuntimeError("the KMIPKit library was built without its asynchronous pool")
        from .client import options_to_c

        keep = _convert.Keep()
        c, trace = options_to_c(options, keep)
        handle = c_void_p()
        error = c_void_p()
        status = _lib().kmip_async_pool_new(byref(c), size, byref(handle), byref(error))
        keep.wipe()
        check(status, error)
        assert handle.value is not None
        self._handle: int | None = handle.value
        self._trace = trace
        self._closing = threading.Lock()
        self._finalizer = weakref.finalize(self, _free_pool, handle.value, trace)

    @classmethod
    async def connect(cls, options: Options, size: int) -> AsyncPool:
        """A pool of at most `size` connections, the first of which is opened
        now, to agree with the server on the KMIP version."""
        return await asyncio.to_thread(cls, options, size)

    def _live(self) -> int:
        handle = self._handle
        if handle is None:
            raise ValueError("the pool is closed")
        return handle

    # ---- Life ------------------------------------------------------------

    def close(self) -> None:
        """Waits until every request has been answered, closes the
        connections and stops the thread. It blocks while it waits: in a
        coroutine, `aclose` waits on another thread instead."""
        with self._closing:
            if self._handle is not None:
                self._handle = None
                self._finalizer()

    async def aclose(self) -> None:
        """`close`, on another thread: the event loop goes on meanwhile."""
        await asyncio.to_thread(self.close)

    async def __aenter__(self) -> AsyncPool:
        return self

    async def __aexit__(self, *exception: object) -> None:
        await self.aclose()

    @property
    def version(self) -> int:
        """The KMIP version the pool speaks (`Version`)."""
        version: int = _lib().kmip_async_pool_version(self._live())
        return version

    @property
    def in_flight(self) -> int:
        """How many requests are waiting for their answer."""
        count: int = _lib().kmip_async_pool_in_flight(self._live())
        return count

    @property
    def size(self) -> int:
        """How many connections the pool may have open at once."""
        size: int = _lib().kmip_async_pool_size(self._live())
        return size

    @property
    def idle(self) -> int:
        """How many connections are open and waiting to be used."""
        idle: int = _lib().kmip_async_pool_idle(self._live())
        return idle

    # ---- Sending ---------------------------------------------------------

    def _register(self, how: Any) -> tuple[int, asyncio.Future[Any]]:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[Any] = loop.create_future()
        number = next(_numbers)
        with _pending_lock:
            _pending[number] = (loop, future, how)
        return number, future

    def _forget(self, number: int) -> None:
        with _pending_lock:
            _pending.pop(number, None)

    async def send(self, request: Request[_R], call: Call | None = None) -> _R:
        """Sends a request without blocking and waits for its answer: the
        response, or a `KmipError`."""
        keep = _convert.Keep()
        c_request = _convert.request_to_c(request, keep)
        c_call = _convert.call_to_c(call, keep)
        number, future = self._register(request._RESPONSE)
        error = c_void_p()
        try:
            status = _lib().kmip_async_send_with(
                self._live(),
                request.OPERATION,
                byref(c_request),
                c_call,
                _COMPLETION,
                number,
                byref(error),
            )
        except BaseException:
            self._forget(number)
            raise
        finally:
            # The library copied what it needs: nothing given is kept.
            keep.wipe()
        if status != 0:
            # The completion function is never called for a request that
            # could not be read.
            self._forget(number)
            check(status, error)
        response: _R = await future
        return response

    async def send_batch(self, batch: Batch) -> BatchResults:
        """Sends a batch without blocking and waits for its results."""
        from .batch import _fill

        c = _lib()
        handle = c.kmip_async_batch_new(self._live())
        if not handle:
            raise ValueError("no batch could be made for the pool")
        try:
            receipts = _fill(batch, handle)
            number, future = self._register(receipts)
            error = c_void_p()
            status = c.kmip_async_batch_send(
                self._live(), handle, _BATCH_COMPLETION, number, byref(error)
            )
            if status != 0:
                self._forget(number)
                check(status, error)
        finally:
            c.kmip_batch_free(handle)
        results: BatchResults = await future
        return results

    def _validate(self, request: Request[Any], call: Call | None) -> None:
        keep = _convert.Keep()
        c_request = _convert.request_to_c(request, keep)
        c_call = _convert.call_to_c(call, keep)
        error = c_void_p()
        try:
            status = _lib().kmip_async_request_validate(
                self._live(), request.OPERATION, byref(c_request), c_call, byref(error)
            )
        finally:
            keep.wipe()
        check(status, error)

    def _preview(self, request: Request[Any], call: Call | None) -> str:
        keep = _convert.Keep()
        c_request = _convert.request_to_c(request, keep)
        c_call = _convert.call_to_c(call, keep)
        text = c_void_p()
        error = c_void_p()
        try:
            status = _lib().kmip_async_request_preview(
                self._live(), request.OPERATION, byref(c_request), c_call, byref(text), byref(error)
            )
        finally:
            keep.wipe()
        check(status, error)
        return _take_string(text.value) or ""

    async def validate_request(self, request: Request[Any], call: Call | None = None) -> None:
        """Checks a request as the pool would send it, without sending it. It
        waits for a connection of the pool, on another thread."""
        await asyncio.to_thread(self._validate, request, call)

    async def preview_request(self, request: Request[Any], call: Call | None = None) -> str:
        """The message the pool would send for a request, as text without its
        secrets. It waits for a connection of the pool, on another thread."""
        return await asyncio.to_thread(self._preview, request, call)


__all__ = ["AsyncPool"]
