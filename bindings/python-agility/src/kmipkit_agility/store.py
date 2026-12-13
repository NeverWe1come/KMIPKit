"""The store: policies kept outside the program, read again while it runs."""

from __future__ import annotations

import contextlib
import os
import threading
from collections.abc import Callable, Sequence
from ctypes import byref, c_char_p, c_void_p, sizeof
from dataclasses import KW_ONLY, dataclass
from datetime import timedelta
from enum import IntEnum

from kmipkit.constants import Version

from . import _ffi
from ._ffi import lib
from ._owned import Owned, made
from .errors import check
from .guard import Guard, Mode
from .policy import Policy, TrustedKey, keys_array


def _c(text: str | os.PathLike[str] | None) -> bytes | None:
    return None if text is None else os.fspath(text).encode("utf-8")


def _ms(duration: timedelta | None) -> int:
    """Milliseconds for the library; None and zero are 0, its default."""
    if duration is None or duration <= timedelta(0):
        return 0
    return max(1, int(duration.total_seconds() * 1000))


@dataclass(frozen=True)
class Connection:
    """How a store reaches a KMS or a central server: always mutual TLS, in
    TTLV, to `host` on `port`, with the program's `certificate_file` and
    `key_file`. `ca_file`: the authority that signed the server's
    certificate (None: the system's);
    `version` None is the library's default; `profile` is the server
    profile's product and, if it has one, version (docs/profiles.md);
    `timeout`: how long a request may take (None: 30 seconds)."""

    host: str
    _: KW_ONLY
    certificate_file: str | os.PathLike[str]
    key_file: str | os.PathLike[str]
    port: int = 5696
    ca_file: str | os.PathLike[str] | None = None
    version: Version | None = None
    profile: tuple[str, str | None] | None = None
    timeout: timedelta | None = None

    def _c(self) -> _ffi.Connection:
        product, version = self.profile if self.profile is not None else (None, None)
        return _ffi.Connection(
            size=sizeof(_ffi.Connection),
            host=_c(self.host),
            port=self.port,
            ca_file=_c(self.ca_file),
            certificate_file=_c(self.certificate_file),
            key_file=_c(self.key_file),
            version=0 if self.version is None else int(self.version),
            profile_product=_c(product),
            profile_version=_c(version),
            timeout_ms=_ms(self.timeout),
        )


class Source(Owned):
    """Where a store reads its policies. A store takes it: it is used once."""

    def __init__(self, handle: int) -> None:
        super().__init__(handle, "kmip_agility_source_free")

    @classmethod
    def folder(cls, path: str | os.PathLike[str]) -> Source:
        """Every `*.yaml` / `*.yml` file of the folder `path`, one policy each."""
        return cls(made(lib().kmip_agility_source_folder, _c(path)))

    @classmethod
    def kmip(cls, connection: Connection, names: Sequence[str]) -> Source:
        """The policies `names`, kept as Opaque Objects of that name in a KMS."""
        array = (c_char_p * len(names))(*[name.encode("utf-8") for name in names])
        return cls(made(lib().kmip_agility_source_kmip, byref(connection._c()), array, len(names)))

    @classmethod
    def central(cls, connection: Connection) -> Source:
        """The policies a central server gives this program's certificate,
        pushed to it as they change (docs/agility/central-server.md)."""
        return cls(made(lib().kmip_agility_source_central, byref(connection._c())))


class Unavailable(IntEnum):
    """What a store does while a policy cannot be had."""

    #: Keep the last valid one in force (the default).
    KEEP_LAST = 0
    #: Refuse every request of its guards until it can be had.
    REFUSE = 1


class ChangeKind(IntEnum):
    """What happened to a policy of a store."""

    #: A new version was read, checked whole and put in force.
    APPLIED = 1
    #: A new version is invalid, or below the floor: the previous one stays.
    INVALID = 2
    #: The policy cannot be had.
    UNAVAILABLE = 3
    #: It can be had again, unchanged.
    AVAILABLE = 4
    #: A new version says `deprecated: true`: it is no longer applied.
    DEPRECATED = 5
    #: The source no longer gives it, and it is no longer applied.
    WITHDRAWN = 6
    #: The source no longer gives it, and with signatures it stays in force.
    KEPT = 7


@dataclass(frozen=True)
class Change:
    """What happened to the policy `policy` of a store, and why."""

    policy: str
    kind: ChangeKind
    message: str


@dataclass(frozen=True)
class Stored:
    """A policy of a store, and the fingerprint of the text it was read from."""

    policy: Policy
    fingerprint: str


def _change(change: _ffi.Change) -> Change:
    return Change(
        (change.policy or b"").decode("utf-8", "replace"),
        ChangeKind(change.kind),
        (change.message or b"").decode("utf-8", "replace"),
    )


class Store(Owned):
    """The policies of a source, read by the first `guard()` and again on
    `refresh()`, every `every`, or as a central server pushes them, each
    checked whole before it is put in force; its guards follow it, and keep
    it alive. Its methods may be called from any thread, but `close()` must
    not run while another call on it does. Close it when done: a listener
    that refers to it would otherwise keep it, and its thread, alive.

        with Store(Source.folder("policies")) as store, store.guard() as guard:
            ...
    """

    def __init__(
        self,
        source: Source,
        *,
        every: timedelta | None = None,
        floor: Policy | None = None,
        signed_by: Sequence[TrustedKey] = (),
        reconnect: tuple[timedelta, timedelta] | None = None,
        remember_serials: str | os.PathLike[str] | None = None,
        when_unavailable: Unavailable = Unavailable.KEEP_LAST,
    ) -> None:
        """A store of `source`, which it takes.

        `every`: how often it reads, on a thread of its own (at least 10 ms;
        None or zero: never, the program calls `refresh`; a central source
        is pushed to). `floor`: what no version may be weaker than.
        `signed_by`: the keys every policy must be signed by. `reconnect`:
        the shortest and longest wait before connecting again to a central
        server (1 second and 5 minutes). `remember_serials`: with
        `signed_by`, a file (JSON) where the highest serial of each policy
        is kept, so that none goes down across restarts.
        `when_unavailable`: what it does while a policy cannot be had.

        Nothing is read yet: the first `guard()` raises `AgilityError` with
        `UNAVAILABLE` if the source cannot give its policies."""
        keys = keys_array(signed_by)
        shortest, longest = reconnect if reconnect is not None else (None, None)
        options = _ffi.StoreOptions(
            size=sizeof(_ffi.StoreOptions),
            every_ms=_ms(every),
            floor=None if floor is None else floor._handle,
            signed_by=keys,
            signed_by_count=len(signed_by),
            reconnect_shortest_ms=_ms(shortest),
            reconnect_longest_ms=_ms(longest),
            remember_serials=_c(remember_serials),
            when_unavailable=int(when_unavailable),
        )
        handle = source._give_away()
        out = c_void_p()
        check(lambda error: lib().kmip_agility_store_new(handle, byref(options), byref(out), error))
        super().__init__(out.value, "kmip_agility_store_free")
        self._listener: object = None
        self._lock = threading.Lock()

    def guard(self, mode: Mode = Mode.ENFORCE) -> Guard:
        """A guard of every policy of the store, in `mode`, which follows it."""
        return Guard._of(made(lib().kmip_agility_store_guard, self._handle, int(mode)), self)

    def policies(self) -> list[Stored]:
        """Every policy it holds, with its fingerprint: copies, for the caller to close."""
        stored = c_void_p(made(lib().kmip_agility_store_policies, self._handle))
        try:
            return [
                Stored(
                    Policy._copy(lib().kmip_agility_stored_policy(stored, index)),
                    lib().kmip_agility_stored_fingerprint(stored, index).decode("utf-8"),
                )
                for index in range(lib().kmip_agility_stored_count(stored))
            ]
        finally:
            lib().kmip_agility_stored_free(stored)

    def refresh(self) -> list[Change]:
        """Reads the source now, as it does every `every`: what changed."""
        changes = c_void_p(made(lib().kmip_agility_store_refresh, self._handle))
        try:
            return [
                _change(lib().kmip_agility_changes_at(changes, index).contents)
                for index in range(lib().kmip_agility_changes_count(changes))
            ]
        finally:
            lib().kmip_agility_changes_free(changes)

    def on_change(self, listener: Callable[[Change], None] | None) -> None:
        """Calls `listener(change)` with every change from now on, on the
        store's thread (or the one that calls `refresh`); None stops it, and
        once that returns it is called no more. What it raises is ignored."""
        if listener is None:
            function = _ffi.ChangeListener()
        else:

            def told(user: object, pointer: object) -> None:
                del user
                # Nothing may cross into the library.
                with contextlib.suppress(Exception):
                    listener(_change(pointer.contents))  # type: ignore[attr-defined]

            function = _ffi.ChangeListener(told)
        with self._lock:
            check(
                lambda error: lib().kmip_agility_store_on_change(
                    self._handle, function, None, error
                )
            )
            self._listener = function

    def close(self) -> None:
        """Stops it and frees it; its listener is called no more. Its guards
        keep the policies they had."""
        super().close()
        self._listener = None
