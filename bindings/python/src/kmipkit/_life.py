"""How an object that holds a handle of the library lives and ends.

A `Life` counts the calls in progress on the handle, by thread, so that:

- closing waits until no call is in progress, and a call that starts after
  it raises `ValueError`: the handle is never freed under a call;
- a call made again on a thread already inside one (from a callback the
  library is running for it: a trace, a transport, a handler) raises
  `RuntimeError`, and so does closing from there, which would free the
  handle the library is using;
- the finalizer, which runs when the object is collected or when the
  interpreter exits, never waits long and never frees a handle in use (a
  daemon thread may still be in a call at exit): then the handle is left to
  the end of the process.

A `Life` refers to nothing of its object, so that the finalizer can hold it
without keeping the object alive.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager

# How long a finalizer waits for the lock of a handle: it is only held for
# moments, but a finalizer must never block the exit.
_FINALIZER_WAIT = 1.0


class Life:
    """The handle of an object of the library and the calls in progress on it."""

    def __init__(
        self,
        handle: int,
        free: Callable[[int], None],
        what: str,
        *,
        one_at_a_time: bool = False,
    ) -> None:
        self.handle: int | None = handle
        self._free = free
        self._what = what
        self._one_at_a_time = one_at_a_time
        self._state = threading.Condition(threading.Lock())
        self._calls = 0
        self._held = 0
        self._threads: set[int] = set()
        self._closing = False
        self._freeing = False

    @property
    def closed(self) -> bool:
        return self.handle is None or self._closing

    @contextmanager
    def call(self) -> Iterator[int]:
        """The handle, for the duration of one call on it."""
        me = threading.get_ident()
        with self._state:
            if me in self._threads:
                raise RuntimeError(
                    f"the {self._what} is already in a call on this thread: a function "
                    "it calls (trace, request hook, transport, handler) cannot use it"
                )
            while self._one_at_a_time and self._calls and not self._closing:
                self._state.wait()
            if self._closing or self.handle is None:
                raise ValueError(f"the {self._what} is closed")
            self._calls += 1
            self._threads.add(me)
            handle = self.handle
        try:
            yield handle
        finally:
            with self._state:
                self._calls -= 1
                self._threads.discard(me)
                self._state.notify_all()

    def hold(self) -> None:
        """Counts something that uses the handle beyond a call (a client lent
        by a pool): closing waits for `release`, the finalizer leaves it."""
        with self._state:
            self._held += 1

    def release(self) -> None:
        with self._state:
            self._held -= 1
            self._state.notify_all()

    def stop(self) -> None:
        """From now on, a call that starts raises `ValueError`; those in
        progress go on. Not from inside a call on it."""
        self._outside(threading.get_ident())
        with self._state:
            self._closing = True
            # A call that waits for its turn (`one_at_a_time`) wakes now
            # and raises, instead of when the call before it ends.
            self._state.notify_all()

    def close(self) -> bool:
        """Stops new calls, waits for those in progress (and what is held) and
        frees the handle; False if it was already. Not from inside a call on
        it."""
        self._outside(threading.get_ident())
        with self._state:
            self._closing = True
            while self._freeing:
                self._state.wait()
            if self.handle is None:
                return False
            while self._calls or self._held:
                self._state.wait()
            if self.handle is None:
                return False
            handle = self.handle
            self._freeing = True
        try:
            self._free(handle)
        finally:
            with self._state:
                self.handle = None
                self._freeing = False
                self._state.notify_all()
        return True

    def _outside(self, me: int) -> None:
        with self._state:
            if me in self._threads:
                raise RuntimeError(
                    f"the {self._what} cannot be closed by a function it calls "
                    "(trace, request hook, transport, handler): close it after the call returns"
                )

    def finalize(self) -> None:
        """For `weakref.finalize`: frees the handle unless it is in use or the
        lock cannot be had soon (at the exit of the interpreter, a daemon
        thread may be in a call); then it is left to the end of the process."""
        handle = self.take()
        if handle is not None:
            self._free(handle)

    def take(self) -> int | None:
        """For a finalizer that frees the handle its own way: the handle, now
        the caller's to free, or None when `finalize` would leave it (in use,
        already freed, or the lock not had soon)."""
        if not self._state.acquire(timeout=_FINALIZER_WAIT):
            return None
        try:
            if self.handle is None or self._freeing or self._calls or self._held:
                return None
            handle, self.handle = self.handle, None
        finally:
            self._state.release()
        return handle
