"""Connections to a server: `Options`, `Client` and `Pool`.

    options = Options(host="kms.example.com", ca_file="ca.pem",
                      certificate_file="client.pem", key_file="client.key")
    with Client(options) as client:
        created = client.create(object_type=ObjectType.SYMMETRIC_KEY,
                                attributes=attributes)
        print(created.unique_identifier)

A client is one connection. It can be used from several threads, one call at
a time (it has a lock). A `Pool` keeps several, for threads that send at the
same time. `aio.AsyncPool` sends without blocking, with `asyncio`.
"""

from __future__ import annotations

import os
import threading
import weakref
from collections.abc import Callable, Sequence
from ctypes import byref, c_uint8, c_uint32, c_void_p, pointer, sizeof, string_at
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, TypeVar

from . import _convert, _ffi, _library
from ._core import Call, Request, Response
from .constants import EventKind, ServeEnd
from .errors import check, in_python
from .item import Item, _take_string, _text
from .operations import Operations

if TYPE_CHECKING:
    from .batch import Batch, BatchResults
    from .serve import Handler

_R = TypeVar("_R", bound=Response)


def _lib() -> Any:
    return _library.lib()


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@dataclass(kw_only=True)
class Retry:
    """When to send a request again after the connection failed.

    Attributes:
        attempts: How many times more, at most. 0: never.
        delay_ms: How long to wait before the first, in milliseconds.
        backoff: By how much the wait is multiplied each time. 0: the default, 2.
        max_delay_ms: The longest wait, in milliseconds. 0: the default, 30 s.
        also: Operations (`Operation`) to repeat besides the ones that only read.
    """

    attempts: int = 0
    delay_ms: int = 0
    backoff: int = 0
    max_delay_ms: int = 0
    also: Sequence[int] = field(default_factory=tuple)


@dataclass(frozen=True)
class Vendor:
    """A product the server is, so that its extensions have names.

    Attributes:
        product: The product: `"Cosmian KMS"`, or its first word.
        version: Its version, `(major, minor, patch)`, if known.
    """

    product: str
    version: tuple[int, int, int] | None = None


@dataclass(frozen=True)
class Event:
    """What a client does, told to the trace function.

    Attributes:
        kind: What happened (`EventKind`).
        text: The event in one line, for a log.
        message: The message sent or received, as text for a person, without
            its secrets (`REQUEST`, `RESPONSE`).
        elapsed_us: How long the server took, in microseconds (`RESPONSE`).
        host: Where it connects again (`RECONNECTING`).
        port: The same.
        attempt: Which attempt this is (`RETRYING`).
        attempts: How many attempts there may be.
        error: The error (`RETRYING`, `FAILED`).
        hint: What may fix it (`FAILED`), or None.
    """

    kind: EventKind
    text: str
    message: str | None = None
    elapsed_us: int = 0
    host: str | None = None
    port: int = 0
    attempt: int = 0
    attempts: int = 0
    error: str | None = None
    hint: str | None = None


Trace = Callable[[Event], None]


@dataclass(kw_only=True)
class Options:
    """Everything that can be said of a connection. Only `host` is required:
    what is 0, empty or None is the default of the library
    ([configuration.md](../../../../docs/configuration.md)).

    Attributes:
        host: The server.
        port: Its port. 0: 5696.
        ca_file: A file with the CA certificates to trust, in PEM. Neither
            this nor `ca_pem`: the authorities of the system.
        ca_pem: The same, in memory.
        certificate_file: The client's certificate (and its chain), a PEM file.
        key_file: The client's private key, a PEM file.
        certificate_pem: The client's certificate, in memory.
        key_pem: The client's private key, in memory.
        pkcs12: The client's certificate and key as a PKCS #12 archive.
        pkcs12_password: The password of the archive.
        server_name: The name the server's certificate must have, if not `host`.
        insecure_skip_verification: Do not verify the server's certificate.
            For tests only.
        cipher_list: The TLS 1.2 ciphers, in OpenSSL's syntax.
        cipher_suites: The TLS 1.3 cipher suites, in OpenSSL's syntax.
        minimum_tls_version: `TlsVersion.TLS_1_2` or `TLS_1_3`. 0: TLS 1.2.
        https: Send the messages in HTTPS POST requests instead of over TLS.
        https_path: The path of those requests. None: `/kmip`. Only used
            when `https` is True.
        encoding: `Encoding.TTLV`, `JSON` or `XML`. 0: TTLV.
        versions: The KMIP versions to accept (`Version`). One: that one,
            without asking the server. None: the newest both have.
        timeout_ms: How long to wait for an answer, in milliseconds. 0: the
            default (30 s); negative: for ever.
        connect_timeout_ms: How long to wait for the connection. 0: the
            default; negative: for ever.
        max_message_size: The largest message accepted, in bytes. 0: the default.
        max_depth: The deepest nesting accepted. 0: the default.
        pool_wait_ms: How long a pool makes a caller wait for a connection,
            in milliseconds. 0: the default (for ever); negative: for ever.
        username: *Username* of a credential sent with every request.
        password: Its *Password*.
        vendors: The products the server is (`Vendor`, or the name).
        extension_names: `ExtensionNames`: how a vendor's items are written.
        enumeration_names: `EnumerationNames`: how enumerations are written.
        unreadable_attributes: `UnreadableAttributes`: what to do with an
            attribute of a response that cannot be read.
        retry: When to send again. None: once, the operations that only read.
        connection: `Connection`: one connection kept open, or one per request.
        trace: A function told what the client does (`Event`). It is called
            by the thread that uses the client, or the pool's thread.
    """

    host: str
    port: int = 0
    ca_file: str | os.PathLike[str] | None = None
    ca_pem: bytes | None = None
    certificate_file: str | os.PathLike[str] | None = None
    key_file: str | os.PathLike[str] | None = None
    certificate_pem: bytes | None = None
    key_pem: bytes | None = field(default=None, repr=False)
    pkcs12: bytes | None = field(default=None, repr=False)
    pkcs12_password: str | None = field(default=None, repr=False)
    server_name: str | None = None
    insecure_skip_verification: bool = False
    cipher_list: str | None = None
    cipher_suites: str | None = None
    minimum_tls_version: int = 0
    https: bool = False
    https_path: str | None = None
    encoding: int = 0
    versions: Sequence[int] = field(default_factory=tuple)
    timeout_ms: int = 0
    connect_timeout_ms: int = 0
    max_message_size: int = 0
    max_depth: int = 0
    pool_wait_ms: int = 0
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    vendors: Sequence[Vendor | str] = field(default_factory=tuple)
    extension_names: int = 0
    enumeration_names: int = 0
    unreadable_attributes: int = 0
    retry: Retry | None = None
    connection: int = 0
    trace: Trace | None = None


def _path(value: str | os.PathLike[str] | None, keep: _convert.Keep) -> bytes | None:
    return None if value is None else keep.text(os.fspath(value))


def _vendor(vendor: Vendor | str, keep: _convert.Keep) -> _ffi.kmip_vendor:
    if isinstance(vendor, str):
        vendor = Vendor(vendor)
    out = _ffi.kmip_vendor()
    out.product = keep.text(vendor.product)
    if vendor.version is not None:
        out.versioned = True
        out.major, out.minor, out.patch = vendor.version
    return out


def _trace_function(trace: Trace | None) -> Any:
    """The C function of a trace, or a null one; to keep alive as long as
    the client it is given to."""
    if trace is None:
        return _ffi.kmip_trace_function()

    def called(user: int | None, event: Any) -> None:
        del user
        e = event.contents

        def text(value: bytes | None) -> str | None:
            return None if value is None else value.decode("utf-8", "replace")

        def said(value: bytes | None) -> str | None:
            # The library's words, written for C: with the Python names.
            return None if value is None else in_python(value.decode("utf-8", "replace"))

        try:
            kind: EventKind | int = EventKind(e.kind)
        except ValueError:
            kind = e.kind
        # An exception is reported by ctypes (sys.unraisablehook) and goes
        # no further: the client carries on.
        trace(
            Event(
                kind=kind,  # type: ignore[arg-type]
                text=said(e.text) or "",
                message=text(e.message),
                elapsed_us=e.elapsed_us,
                host=text(e.host),
                port=e.port,
                attempt=e.attempt,
                attempts=e.attempts,
                error=said(e.error),
                hint=said(e.hint),
            )
        )

    return _ffi.kmip_trace_function(called)


def options_to_c(options: Options, keep: _convert.Keep) -> tuple[Any, Any]:
    """A `kmip_options` from `options`, and its trace function, which is to be
    kept alive as long as what is made with them."""
    if not isinstance(options, Options):
        raise TypeError(f"expected Options, not {type(options).__name__}")
    c = _ffi.kmip_options()
    c.size = sizeof(_ffi.kmip_options)
    c.host = keep.text(options.host)
    c.port = options.port
    c.ca_file = _path(options.ca_file, keep)
    if options.ca_pem is not None:
        c.ca_pem = keep.data(options.ca_pem, False)
    c.certificate_file = _path(options.certificate_file, keep)
    c.key_file = _path(options.key_file, keep)
    if options.certificate_pem is not None:
        c.certificate_pem = keep.data(options.certificate_pem, False)
    if options.key_pem is not None:
        c.key_pem = keep.data(options.key_pem, True)
    if options.pkcs12 is not None:
        c.pkcs12 = keep.data(options.pkcs12, True)
    if options.pkcs12_password is not None:
        c.pkcs12_password = keep.text(options.pkcs12_password)
    if options.server_name is not None:
        c.server_name = keep.text(options.server_name)
    c.insecure_skip_verification = options.insecure_skip_verification
    if options.cipher_list is not None:
        c.cipher_list = keep.text(options.cipher_list)
    if options.cipher_suites is not None:
        c.cipher_suites = keep.text(options.cipher_suites)
    c.minimum_tls_version = options.minimum_tls_version
    c.https = options.https
    if options.https_path is not None:
        c.https_path = keep.text(options.https_path)
    c.encoding = options.encoding
    if options.versions:
        versions = keep.array(c_uint32, [int(v) for v in options.versions])
        c.versions.items = versions
        c.versions.count = len(options.versions)
    c.timeout_ms = options.timeout_ms
    c.connect_timeout_ms = options.connect_timeout_ms
    c.max_message_size = options.max_message_size
    c.max_depth = options.max_depth
    c.pool_wait_ms = options.pool_wait_ms
    if options.username is not None:
        c.username = keep.text(options.username)
    if options.password is not None:
        c.password = keep.text(options.password)
    if options.vendors:
        vendors = [_vendor(v, keep) for v in options.vendors]
        c.vendors.items = keep.array(_ffi.kmip_vendor, vendors)
        c.vendors.count = len(vendors)
    c.extension_names = options.extension_names
    c.enumeration_names = options.enumeration_names
    c.unreadable_attributes = options.unreadable_attributes
    if options.retry is not None:
        retry = _ffi.kmip_retry()
        retry.attempts = options.retry.attempts
        retry.delay_ms = options.retry.delay_ms
        retry.backoff = options.retry.backoff
        retry.max_delay_ms = options.retry.max_delay_ms
        if options.retry.also:
            also = [int(o) for o in options.retry.also]
            retry.also.items = keep.array(c_uint32, also)
            retry.also.count = len(also)
        keep.alive.append(retry)
        c.retry = pointer(retry)
    c.connection = options.connection
    trace = _trace_function(options.trace)
    c.trace = trace
    return c, trace


# ---------------------------------------------------------------------------
# A transport of the caller's own
# ---------------------------------------------------------------------------


class Transport(Protocol):
    """A way of carrying messages of the caller's own (a tunnel, a test
    double), for `Client.over`."""

    def exchange(self, request: bytes) -> bytes:
        """Sends one request message (TTLV) and returns the response message.
        An exception says there is none; its text is the reason."""
        ...


def _transport_functions(transport: Transport) -> Any:
    fields: dict[str, Any] = {name: kind for name, kind, *_ in _ffi.kmip_transport._fields_}

    def exchange(user: int | None, data: Any, length: int, reply: int) -> None:
        del user
        try:
            response = bytes(transport.exchange(string_at(data, length)))
        except BaseException as error:  # noqa: BLE001 - nothing may cross back into C
            _lib().kmip_reply_fail(reply, _text(str(error) or type(error).__name__))
            return
        buffer = (c_uint8 * max(len(response), 1)).from_buffer_copy(response or b"\0")
        _lib().kmip_reply_set(reply, buffer, len(response))

    def close(user: int | None) -> None:
        del user
        closer = getattr(transport, "close", None)
        if callable(closer):
            closer()

    c = _ffi.kmip_transport()
    c.exchange = fields["exchange"](exchange)
    c.close = fields["close"](close)
    return c


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


def _free_client(handle: int, *keep_alive: object) -> None:
    del keep_alive
    _lib().kmip_client_free(handle)


class Client(Operations):
    """A connection to a KMIP server.

    Made from `Options` (`Client(options)`), lent by a `Pool`
    (`pool.get()`), or over a transport of the caller's
    (`Client.over(transport)`). Closed with `close()` or at the end of a
    `with` block; one that is forgotten is closed when it is collected.

    Every operation is a method that takes the fields of its request
    (`client.get(unique_identifier=id)`), and `send` sends any request
    object. Each returns the response, or raises a `KmipError`.
    """

    def __init__(self, options: Options) -> None:
        keep = _convert.Keep()
        c, trace = options_to_c(options, keep)
        handle = c_void_p()
        error = c_void_p()
        status = _lib().kmip_connect(byref(c), byref(handle), byref(error))
        keep.wipe()
        check(status, error)
        self._setup(handle.value, (trace,))

    def _setup(self, handle: int | None, keep_alive: tuple[object, ...]) -> None:
        if not handle:
            raise ValueError("no client")
        self._handle: int | None = handle
        self._lock = threading.RLock()
        # The functions C calls (trace, transport) live as long as the client.
        self._keep_alive: list[object] = list(keep_alive)
        self._finalizer = weakref.finalize(self, _free_client, handle, self._keep_alive)

    @classmethod
    def _lent(cls, handle: int | None, pool: object) -> Client:
        client = cls.__new__(cls)
        client._setup(handle, (pool,))
        return client

    @classmethod
    def over(cls, transport: Transport, version: int = 0) -> Client:
        """A client that carries its messages through `transport` instead of
        TLS. `version` is the KMIP version to speak (`Version`), or 0 to ask
        the server which."""
        c = _transport_functions(transport)
        handle = c_void_p()
        error = c_void_p()
        status = _lib().kmip_client_over(byref(c), version, byref(handle), byref(error))
        check(status, error)
        client = cls.__new__(cls)
        client._setup(handle.value, (c, transport))
        return client

    # ---- Life ------------------------------------------------------------

    def _live(self) -> int:
        handle = self._handle
        if handle is None:
            raise ValueError("the client is closed")
        return handle

    def close(self) -> None:
        """Closes the connection, or gives it back to its pool. Closing again
        does nothing."""
        with self._lock:
            if self._handle is not None:
                self._handle = None
                self._finalizer()

    @property
    def closed(self) -> bool:
        """Whether `close` was called."""
        return self._handle is None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()

    @property
    def version(self) -> int:
        """The KMIP version the client speaks (`Version`)."""
        with self._lock:
            version: int = _lib().kmip_client_version(self._live())
        return version

    # ---- Sending ---------------------------------------------------------

    def send(self, request: Request[_R], call: Call | None = None) -> _R:
        """Sends a request and waits for the answer: its response, or a
        `KmipError`. `call` says what it is sent with besides its fields."""
        keep = _convert.Keep()
        c_request = _convert.request_to_c(request, keep)
        c_call = _convert.call_to_c(call, keep)
        response_class = request._RESPONSE
        c_response = response_class._C()
        error = c_void_p()
        try:
            with self._lock:
                status = _lib().kmip_send_with(
                    self._live(),
                    request.OPERATION,
                    byref(c_request),
                    c_call,
                    byref(c_response),
                    byref(error),
                )
        finally:
            keep.wipe()
        check(status, error)
        try:
            response: _R = _convert.payload_from_c(response_class, c_response)
        finally:
            _lib().kmip_response_free(byref(c_response))
        return response

    def send_raw(self, request: Request[Any], call: Call | None = None) -> Item:
        """Sends a request and gives the payload of the response as the server
        wrote it, as an item, without reading it: to see what a server that
        does not follow KMIP answered."""
        keep = _convert.Keep()
        c_request = _convert.request_to_c(request, keep)
        c_call = _convert.call_to_c(call, keep)
        payload = c_void_p()
        error = c_void_p()
        try:
            with self._lock:
                status = _lib().kmip_send_raw(
                    self._live(),
                    request.OPERATION,
                    byref(c_request),
                    c_call,
                    byref(payload),
                    byref(error),
                )
        finally:
            keep.wipe()
        check(status, error)
        return Item._own(payload.value)

    def validate_request(self, request: Request[Any], call: Call | None = None) -> None:
        """Checks, without sending anything, everything about a request that
        needs no server: the same checks `send` makes first. Raises the
        `KmipError` sending would."""
        keep = _convert.Keep()
        c_request = _convert.request_to_c(request, keep)
        c_call = _convert.call_to_c(call, keep)
        error = c_void_p()
        try:
            with self._lock:
                status = _lib().kmip_request_validate(
                    self._live(), request.OPERATION, byref(c_request), c_call, byref(error)
                )
        finally:
            keep.wipe()
        check(status, error)

    def preview_request(self, request: Request[Any], call: Call | None = None) -> str:
        """The whole message `send` would send, as text without the values
        that may be secret. Nothing is sent."""
        keep = _convert.Keep()
        c_request = _convert.request_to_c(request, keep)
        c_call = _convert.call_to_c(call, keep)
        text = c_void_p()
        error = c_void_p()
        try:
            with self._lock:
                status = _lib().kmip_request_preview(
                    self._live(),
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

    def send_batch(self, batch: Batch) -> BatchResults:
        """Sends the requests of a batch in one message and waits for the
        answer. Each result is read from what this returns."""
        from .batch import _send

        with self._lock:
            handle = _lib().kmip_batch_new(self._live())
            return _send(batch, handle)

    # ---- Changing it -----------------------------------------------------

    def add_credential(self, credential: Item) -> None:
        """Adds a credential sent with every request from now on: a
        *Credential* structure (the options cover user and password; this
        covers the rest: device, attestation, ticket...)."""
        error = c_void_p()
        with self._lock:
            status = _lib().kmip_client_add_credential(
                self._live(), credential._handle, byref(error)
            )
        check(status, error)

    def add_vendor(self, vendor: Vendor | str) -> None:
        """Tells the client one more product the server is."""
        keep = _convert.Keep()
        c = _vendor(vendor, keep)
        error = c_void_p()
        with self._lock:
            status = _lib().kmip_client_add_vendor(self._live(), byref(c), byref(error))
        check(status, error)

    def set_unreadable_attributes(self, unreadable_attributes: int) -> None:
        """Changes what the client does with attributes it cannot read
        (`UnreadableAttributes`)."""
        error = c_void_p()
        with self._lock:
            status = _lib().kmip_client_set_unreadable_attributes(
                self._live(), unreadable_attributes, byref(error)
            )
        check(status, error)

    def set_trace(self, trace: Trace | None) -> None:
        """Sets the function told what the client does from now on (None:
        none)."""
        function = _trace_function(trace)
        error = c_void_p()
        with self._lock:
            status = _lib().kmip_client_set_trace(self._live(), function, None, byref(error))
            check(status, error)
            # The functions given before are kept too: it costs little.
            self._keep_alive.append(function)

    # ---- Serving ---------------------------------------------------------

    def serve(self, handler: Handler) -> ServeEnd:
        """Exchanges roles with the server (*Set Endpoint Role*) and answers
        what it sends with `handler`, over this same connection, until it
        closes it or gives the roles back: which, is returned."""
        from .serve import _serve_with

        with self._lock:
            handle = self._live()
            return _serve_with(
                handler, lambda c, how, err: _lib().kmip_client_serve(handle, c, how, err)
            )


# ---------------------------------------------------------------------------
# Pool
# ---------------------------------------------------------------------------


def _free_pool(handle: int, trace: object) -> None:
    del trace
    _lib().kmip_pool_free(handle)


class Pool:
    """Connections to one server shared by several threads: at most `size`,
    opened as they are needed.

        with Pool(options, 4) as pool:
            with pool.get() as client:   # in each thread
                client.get(unique_identifier=id)
    """

    def __init__(self, options: Options, size: int) -> None:
        keep = _convert.Keep()
        c, trace = options_to_c(options, keep)
        handle = c_void_p()
        error = c_void_p()
        status = _lib().kmip_pool_new(byref(c), size, byref(handle), byref(error))
        keep.wipe()
        check(status, error)
        assert handle.value is not None
        self._handle: int | None = handle.value
        self._trace = trace
        self._lent: weakref.WeakSet[Client] = weakref.WeakSet()
        self._lock = threading.Lock()
        self._finalizer = weakref.finalize(self, _free_pool, handle.value, trace)

    def _live(self) -> int:
        handle = self._handle
        if handle is None:
            raise ValueError("the pool is closed")
        return handle

    def get(self) -> Client:
        """A connection of the pool, waiting for one if all are in use (as
        long as `Options.pool_wait_ms` says). Closing it gives it back."""
        handle = c_void_p()
        error = c_void_p()
        status = _lib().kmip_pool_get(self._live(), byref(handle), byref(error))
        check(status, error)
        client = Client._lent(handle.value, self)
        with self._lock:
            self._lent.add(client)
        return client

    def try_get(self) -> Client | None:
        """The same without waiting: None if every connection is in use."""
        handle = c_void_p()
        error = c_void_p()
        status = _lib().kmip_pool_try_get(self._live(), byref(handle), byref(error))
        check(status, error)
        if not handle.value:
            return None
        client = Client._lent(handle.value, self)
        with self._lock:
            self._lent.add(client)
        return client

    @property
    def size(self) -> int:
        """How many connections the pool may have."""
        size: int = _lib().kmip_pool_size(self._live())
        return size

    @property
    def idle(self) -> int:
        """How many connections are open and not in use."""
        idle: int = _lib().kmip_pool_idle(self._live())
        return idle

    def close(self) -> None:
        """Closes the pool, after giving back the clients it lent that are
        still open (each waits for the call it is in). Closing again does
        nothing."""
        with self._lock:
            lent = list(self._lent)
        for client in lent:
            client.close()
        if self._handle is not None:
            self._handle = None
            self._finalizer()

    def __enter__(self) -> Pool:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


__all__ = ["Client", "Event", "Options", "Pool", "Retry", "Trace", "Transport", "Vendor"]
