"""The asynchronous pool, for `asyncio`.

    async with await AsyncPool.connect(options, 4) as pool:
        responses = await asyncio.gather(
            *(pool.get(id) for id in ids)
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
from ctypes import byref, c_size_t, c_void_p
from typing import TYPE_CHECKING, Any, TypeVar

from . import _convert, _ffi, _library
from ._core import Call, Request, Response
from ._life import Life
from ._values import number
from .constants import Version
from .errors import check, error_from
from .item import Item, _take_string
from .operations import AsyncOperations, DestroyResponse

if TYPE_CHECKING:
    from .batch import Batch, BatchResults
    from .client import DetectedProfile, Event, Options, RequestHook, Trace, Verdict

_R = TypeVar("_R", bound=Response)


def _lib() -> Any:
    return _library.lib()


# What is waiting for an answer, by the number given to C as `user`: the
# loop and future to give it to, how to read it, and the pool that sent it.
# A number, not a Python object, crosses into C, so that nothing is freed
# while C holds it; and the entry keeps the pool, so that a pool whose
# awaits were cancelled is not collected while its requests run in C.
_pending: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Future[Any], Any, AsyncPool]] = {}
_pending_lock = threading.Lock()
_numbers = itertools.count(1)


def _settle(future: asyncio.Future[Any], outcome: Any) -> None:
    if future.cancelled():
        return
    if isinstance(outcome, BaseException):
        future.set_exception(outcome)
    else:
        future.set_result(outcome)


# Set on a thread of a pool while it runs Python: while it delivers an
# answer, and while it calls the trace. A close there (from a callback)
# would wait for that same thread, so it raises instead.
_on_pool_thread = threading.local()


def _on_a_pool_thread() -> bool:
    return bool(getattr(_on_pool_thread, "active", False))


def _deliver(user: int | None, read: Any) -> None:
    """On the thread of the pool: reads the answer for `user` while it lives,
    and hands it to the loop that waits for it. Nothing raises back into C."""
    previous = _on_a_pool_thread()
    _on_pool_thread.active = True
    try:
        with _pending_lock:
            entry = _pending.pop(user or 0, None)
        if entry is None:
            return
        loop, future, how, pool = entry
        # The pool may go with its last reference here, on its own thread:
        # its finalizer frees it on another one (`_finalize`).
        del entry, pool
        try:
            outcome = read(how)
        except BaseException as error:  # noqa: BLE001 - nothing may cross back into C
            outcome = error
        # A loop that was closed has nobody waiting any more.
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(_settle, future, outcome)
    except BaseException:  # noqa: BLE001
        return
    finally:
        _on_pool_thread.active = previous


# What a raw send waits for, in place of a response class: the payload.
_RAW = object()
# What a detection waits for: the `kmip_detected` lent to the completion.
_DETECTED = object()


def _on_completion(user: int | None, status: int, response: int | None, error: int | None) -> None:
    def read(response_class: Any) -> Any:
        if status != 0:
            return error_from(status, error)
        if response_class is _RAW:
            # The payload of kmip_async_send_raw, lent for this call: copied.
            return Item._copy_of(response)
        if response_class is _DETECTED:
            # The detection of kmip_async_detect_profile, lent: copied.
            from .client import _read_detected

            return _read_detected(response or 0)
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


def _free_pool(handle: int) -> None:
    """Frees a pool now, for `close`: it waits for every request in flight
    and for the pool's thread to end (`close` refuses to run on that
    thread)."""
    _lib().kmip_async_pool_free(handle)


def _free_holding(handle: int, trace: Any) -> None:
    """Frees a pool; `trace`, the function C calls for its trace, is held
    until the library will call it no more: until the free returns."""
    _lib().kmip_async_pool_free(handle)
    del trace


def _finalize(life: Life, trace: Any) -> None:
    """The finalizer of a pool nobody refers to any more.

    It runs wherever the last reference went or the collector ran: on the
    event loop's thread (where a free would block the loop until every
    request in flight is answered), under `_pending_lock` (which those
    answers need: a deadlock), or on the pool's own thread (whose end the
    free waits for). So it never frees where it runs: a thread of its own
    does, and holds the trace function until the free returns."""
    handle = life.take()
    if handle is None:
        return
    # At the exit of the interpreter (`weakref.finalize` runs then for the
    # pools still alive) no thread can be started, or one would not be
    # waited for: the pool is freed here, as before the exit, unless this is
    # its own thread; then it is left to the end of the process.
    #
    # The thread is not a daemon, so that the exit waits for the free: a
    # thread started from one Python did not start (the pool's own thread,
    # where the collector may run) would be a daemon by default, as that
    # thread is, and the exit would cut the free short.
    if threading.main_thread().is_alive():
        try:
            threading.Thread(
                target=_free_holding, args=(handle, trace), name="kmipkit-free", daemon=False
            ).start()
        except RuntimeError:
            pass
        else:
            return
    if not _on_a_pool_thread():
        _free_holding(handle, trace)


def _pool_trace(pool: AsyncPool, trace: Trace) -> Trace:
    """What C calls for the trace of `pool`, on the pool's thread.

    It marks the thread as the pool's, so that a close from the trace raises
    instead of waiting for its own thread. And it refers to the pool only
    weakly: the finalizer holds this function (C may call it until the free
    returns), and a trace that refers to its pool must not keep the pool for
    ever. The pool holds `trace`; once the pool is collected, what C still
    traces while the pool is freed is dropped."""
    pool._user_trace = trace
    reference = weakref.ref(pool)
    del pool

    def forward(event: Event) -> None:
        previous = _on_a_pool_thread()
        _on_pool_thread.active = True
        try:
            alive = reference()
            if alive is None:
                return
            given = alive._user_trace
            # The trace may drop the last reference to its pool.
            del alive
            if given is not None:
                given(event)
        finally:
            _on_pool_thread.active = previous

    return forward


def _pool_hook(pool: AsyncPool, hook: RequestHook) -> RequestHook:
    """What C calls for the request hook of `pool`, on the pool's thread: as
    `_pool_trace`, it marks the thread as the pool's, so that a close from
    the hook raises instead of waiting for the request the hook is judging,
    and it refers to the pool only weakly. Once the pool is collected, a
    request still judged is refused: it is never sent unjudged."""
    from .client import Refuse

    pool._user_hook = hook
    reference = weakref.ref(pool)
    del pool

    def forward(message: Item) -> Verdict:
        previous = _on_a_pool_thread()
        _on_pool_thread.active = True
        try:
            alive = reference()
            given = alive._user_hook if alive is not None else None
            del alive
            if given is None:
                return Refuse("the pool is closed")
            return given(message)
        finally:
            _on_pool_thread.active = previous

    return forward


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
        handle = c_void_p()
        error = c_void_p()
        self._user_trace: Trace | None = None
        self._user_hook: RequestHook | None = None
        try:
            c, trace = options_to_c(
                options,
                keep,
                lambda given: _pool_trace(self, given),
                lambda given: _pool_hook(self, given),
            )
            count = number(size, c_size_t, "size")
            status = _lib().kmip_async_pool_new(byref(c), count, byref(handle), byref(error))
        finally:
            keep.wipe()
        check(status, error)
        assert handle.value is not None
        # The trace function C calls lives as long as the object and, after
        # it, until the finalizer's free returns: it refers to the pool only
        # weakly (`_pool_trace`), so the finalizer can hold it.
        self._trace = trace
        self._life = Life(handle.value, _free_pool, "pool")
        self._finalizer = weakref.finalize(self, _finalize, self._life, trace)

    @classmethod
    async def connect(cls, options: Options, size: int) -> AsyncPool:
        """A pool of at most `size` connections, the first of which is opened
        now, to agree with the server on the KMIP version."""
        return await asyncio.to_thread(cls, options, size)

    # ---- Life ------------------------------------------------------------

    def close(self) -> None:
        """Waits until every request has been answered, closes the
        connections and stops the thread. It blocks while it waits: in a
        coroutine, `aclose` waits on another thread instead. Calls that start
        meanwhile raise `ValueError`. Not on the pool's own thread (in a
        function that runs while an answer is delivered): `RuntimeError`."""
        if _on_a_pool_thread():
            raise RuntimeError(
                "the pool cannot be closed on its own thread: it would wait for itself"
            )
        self._life.close()
        self._finalizer.detach()

    async def aclose(self) -> None:
        """`close`, on another thread: the event loop goes on meanwhile."""
        await asyncio.to_thread(self.close)

    async def __aenter__(self) -> AsyncPool:
        return self

    async def __aexit__(self, *exception: object) -> None:
        await self.aclose()

    @property
    def version(self) -> Version:
        """The KMIP version the pool speaks: `str()` writes it as people do
        (`"2.1"`), and it is the number `Version.V2_1` too."""
        with self._life.call() as handle:
            version: int = _lib().kmip_async_pool_version(handle)
        return Version(version)

    @property
    def in_flight(self) -> int:
        """How many requests the pool has taken and not yet finished with: a
        request counts from the moment it is sent until its answer has been
        handed over (the coroutine that awaits it is resumed during that
        hand-over), so it may still count for a moment after the `await`
        returned. For a gauge of the load, not for synchronising: `aclose`
        is what waits for every request."""
        with self._life.call() as handle:
            count: int = _lib().kmip_async_pool_in_flight(handle)
        return count

    @property
    def size(self) -> int:
        """How many connections the pool may have open at once."""
        with self._life.call() as handle:
            size: int = _lib().kmip_async_pool_size(handle)
        return size

    @property
    def idle(self) -> int:
        """How many connections are open and waiting to be used."""
        with self._life.call() as handle:
            idle: int = _lib().kmip_async_pool_idle(handle)
        return idle

    # ---- Sending ---------------------------------------------------------

    def _register(self, how: Any) -> tuple[int, asyncio.Future[Any]]:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[Any] = loop.create_future()
        number = next(_numbers)
        with _pending_lock:
            _pending[number] = (loop, future, how, self)
        return number, future

    def _forget(self, number: int) -> None:
        if not number:
            return
        with _pending_lock:
            _pending.pop(number, None)

    async def send(self, request: Request[_R], call: Call | None = None) -> _R:
        """Sends a request without blocking and waits for its answer: the
        response, or a `KmipError`."""
        _convert.check_request(request)
        keep = _convert.Keep()
        error = c_void_p()
        ticket = 0
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            ticket, future = self._register(request._RESPONSE)
            with self._life.call() as handle:
                status = _lib().kmip_async_send_with(
                    handle,
                    request.OPERATION,
                    byref(c_request),
                    c_call,
                    _COMPLETION,
                    ticket,
                    byref(error),
                )
        except BaseException:
            self._forget(ticket)
            raise
        finally:
            # The library copied what it needs: nothing given is kept.
            keep.wipe()
        if status != 0:
            # The completion function is never called for a request that
            # could not be read.
            self._forget(ticket)
            check(status, error)
        response: _R = await future
        return response

    async def send_raw(self, request: Request[Any], call: Call | None = None) -> Item:
        """`Client.send_raw` without blocking: sends a request and gives the
        payload of the response as the server wrote it, as an item, without
        reading it: to see what a server that does not follow KMIP answered.
        A refusal of the server is a `KmipError` as always.

        Nothing is taken out of the payload or rewritten:
        `UnreadableAttributes.KEEP` does not set attributes apart here,
        whether the call, the pool or its profile says it; the settings of
        JSON and XML still say how the message is written and read."""
        _convert.check_request(request)
        keep = _convert.Keep()
        error = c_void_p()
        ticket = 0
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            ticket, future = self._register(_RAW)
            with self._life.call() as handle:
                status = _lib().kmip_async_send_raw(
                    handle,
                    request.OPERATION,
                    byref(c_request),
                    c_call,
                    _COMPLETION,
                    ticket,
                    byref(error),
                )
        except BaseException:
            self._forget(ticket)
            raise
        finally:
            keep.wipe()
        if status != 0:
            self._forget(ticket)
            check(status, error)
        payload: Item = await future
        return payload

    async def retire(
        self, unique_identifier: str, reason: Item, state: int | None = None
    ) -> DestroyResponse:
        """`Client.retire` without blocking: revokes the object if it is
        Active, then destroys it, through a connection of the pool, and
        returns the response to *Destroy*. A convenience of this library over
        standard operations, not an operation of KMIP: it sends the requests
        `Client.retire` lists, one after the other on one connection, each in
        a message of its own (so a `Batch` has no `retire`). The first
        request that fails raises its `KmipError`, and what was done stays
        done (Rust: `client.retire(id, reason)` on a client of
        `kmipkit::aio::Pool`)."""
        from .client import _retire_arguments

        known = _retire_arguments(unique_identifier, reason, state)
        keep = _convert.Keep()
        error = c_void_p()
        ticket = 0
        try:
            identifier = keep.text(unique_identifier, "unique_identifier")
            ticket, future = self._register(DestroyResponse)
            with self._life.call() as handle:
                status = _lib().kmip_async_retire(
                    handle, identifier, reason._handle, known, _COMPLETION, ticket, byref(error)
                )
        except BaseException:
            self._forget(ticket)
            raise
        finally:
            keep.wipe()
        if status != 0:
            # The completion function is never called then.
            self._forget(ticket)
            check(status, error)
        response: DestroyResponse = await future
        return response

    async def send_batch(self, batch: Batch) -> BatchResults:
        """Sends a batch without blocking and waits for its results."""
        from .batch import Batch, _fill

        if not isinstance(batch, Batch):
            raise TypeError(f"expected a Batch, not {type(batch).__name__}")
        c = _lib()
        ticket = 0
        with self._life.call() as pool:
            handle = c.kmip_async_batch_new(pool)
            if not handle:
                raise ValueError("no batch could be made for the pool")
            try:
                receipts = _fill(batch, handle)
                ticket, future = self._register(receipts)
                error = c_void_p()
                status = c.kmip_async_batch_send(
                    pool, handle, _BATCH_COMPLETION, ticket, byref(error)
                )
                if status != 0:
                    self._forget(ticket)
                    check(status, error)
            except BaseException:
                self._forget(ticket)
                raise
            finally:
                c.kmip_batch_free(handle)
        results: BatchResults = await future
        return results

    async def detect_profile(self) -> DetectedProfile:
        """Asks the server what it is and which profile there is for it, as
        `Client.detect_profile` does: *Query* with *Query Server
        Information* through a connection of the pool, without blocking,
        and the profiles for the server's answer. Only a suggestion: the pool
        goes on as it was. A refusal of *Query*, or an answer that cannot be
        read, raises its `KmipError`."""
        error = c_void_p()
        ticket = 0
        try:
            ticket, future = self._register(_DETECTED)
            with self._life.call() as handle:
                status = _lib().kmip_async_detect_profile(handle, _COMPLETION, ticket, byref(error))
        except BaseException:
            self._forget(ticket)
            raise
        if status != 0:
            # The completion function is never called then.
            self._forget(ticket)
            check(status, error)
        detected: DetectedProfile = await future
        return detected

    def _validate(self, request: Request[Any], call: Call | None) -> None:
        _convert.check_request(request)
        keep = _convert.Keep()
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            with self._life.call() as handle:
                status = _lib().kmip_async_request_validate(
                    handle, request.OPERATION, byref(c_request), c_call, byref(error)
                )
        finally:
            keep.wipe()
        check(status, error)

    def _preview(self, request: Request[Any], call: Call | None) -> str:
        _convert.check_request(request)
        keep = _convert.Keep()
        text = c_void_p()
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            with self._life.call() as handle:
                status = _lib().kmip_async_request_preview(
                    handle,
                    request.OPERATION,
                    byref(c_request),
                    c_call,
                    byref(text),
                    byref(error),
                )
        finally:
            keep.wipe()
        check(status, error)
        return _take_string(text.value) or ""

    async def validate_request(self, request: Request[Any], call: Call | None = None) -> None:
        """Checks a request as the pool would send it, in the version it
        speaks, without sending it. It needs no connection: it neither opens
        one nor waits for one, and returns at once."""
        self._validate(request, call)

    async def preview_request(self, request: Request[Any], call: Call | None = None) -> str:
        """The message the pool would send for a request, as text without its
        secrets. Like `validate_request`, it needs no connection and returns
        at once."""
        return self._preview(request, call)


__all__ = ["AsyncPool"]
