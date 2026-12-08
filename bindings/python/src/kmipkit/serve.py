"""What a server sends to the client: *Put*, *Notify* and *Query*.

A server sends them over a connection it opens to a `Listener` of the
client, or over the client's own connection after exchanging roles
(`Client.serve`). The client answers with a `Handler`: a method per
operation, which returns to accept, or raises `Refusal` to refuse.

    class Keys(Handler):
        def on_put(self, request: PutRequest) -> None:
            if request.object is None or request.object.tag != Tag.SYMMETRIC_KEY:
                raise Refusal(ResultReason.INVALID_FIELD, "only symmetric keys")
            print("received", request.unique_identifier)

    with Listener(ListenerOptions(address="0.0.0.0:5697", ...)) as listener:
        with listener.accept() as server:
            server.serve(Keys())

A method a handler does not define is refused as not supported (for *Put*
and *Notify*) or answered by the library (*Query*).
"""

from __future__ import annotations

import os
import threading
import weakref
from collections.abc import Callable
from ctypes import byref, c_uint32, c_void_p, sizeof
from dataclasses import dataclass, field
from typing import Any

from . import _convert, _ffi, _library
from .constants import EndpointRole, ResultReason, ServeEnd
from .errors import check
from .item import _take_buffer, _take_string, _text
from .operations import NotifyRequest, PutRequest, QueryRequest, QueryResponse


def _lib() -> Any:
    return _library.lib()


class Refusal(Exception):
    """Raised by a method of a `Handler` to refuse the request, with the
    *Result Reason* (`ResultReason`) and *Result Message* to answer with."""

    def __init__(self, reason: int = ResultReason.GENERAL_FAILURE, message: str = "") -> None:
        super().__init__(message or f"refused: {reason:#010x}")
        self.reason = reason
        self.message = message


class Handler:
    """What to do with what a server sends. Subclass it and define the
    methods of the operations to answer; each returns to accept the request
    or raises `Refusal`. What it receives is a copy: it may be kept. Any
    other exception refuses the request with *General Failure*."""

    def on_put(self, request: PutRequest) -> None:
        """A *Put*: the server gives an object."""
        raise NotImplementedError

    def on_notify(self, request: NotifyRequest) -> None:
        """A *Notify*: the server tells of a change."""
        raise NotImplementedError

    def on_query(
        self, request: QueryRequest, version: int, response: QueryResponse
    ) -> QueryResponse | None:
        """A *Query*: the server asks what the client supports. `response` is
        the library's answer; return another (`dataclasses.replace(response,
        ...)`) to change it, or None to give it as it is."""
        raise NotImplementedError


def _defines(handler: Handler, name: str) -> bool:
    return getattr(type(handler), name) is not getattr(Handler, name)


class _Functions:
    """The C handler of a Python one, and what its answers point to, alive
    while it serves."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        # What the last answer to Query points to: the library reads it after
        # the function returns.
        self.answer = _convert.Keep()
        fields: dict[str, Any] = {name: kind for name, kind, *_ in _ffi.kmip_handler._fields_}
        self.c = _ffi.kmip_handler()
        if _defines(handler, "on_put"):
            self.c.on_put = fields["on_put"](self._put)
        if _defines(handler, "on_notify"):
            self.c.on_notify = fields["on_notify"](self._notify)
        if _defines(handler, "on_query"):
            self.c.on_query = fields["on_query"](self._query)

    @staticmethod
    def _refuse(refusal: int | None, error: BaseException) -> int:
        if isinstance(error, Refusal):
            if error.message and refusal:
                _lib().kmip_refusal_set_message(refusal, _text(error.message))
            return int(error.reason) or int(ResultReason.GENERAL_FAILURE)
        if refusal:
            message = f"{type(error).__name__}: {error}"
            _lib().kmip_refusal_set_message(refusal, _text(message.replace("\0", " ")))
        return int(ResultReason.GENERAL_FAILURE)

    def _put(self, user: int | None, request: Any, refusal: int | None) -> int:
        del user
        try:
            self.handler.on_put(_convert.payload_from_c(PutRequest, request.contents))
        except BaseException as error:  # noqa: BLE001 - nothing may cross back into C
            return self._refuse(refusal, error)
        return 0

    def _notify(self, user: int | None, request: Any, refusal: int | None) -> int:
        del user
        try:
            self.handler.on_notify(_convert.payload_from_c(NotifyRequest, request.contents))
        except BaseException as error:  # noqa: BLE001
            return self._refuse(refusal, error)
        return 0

    def _query(
        self, user: int | None, request: Any, version: int, response: Any, refusal: int | None
    ) -> int:
        del user
        try:
            given = _convert.payload_from_c(QueryResponse, response.contents)
            answer = self.handler.on_query(
                _convert.payload_from_c(QueryRequest, request.contents), version, given
            )
            if answer is not None:
                self.answer.wipe()
                _convert.response_to_c(answer, response.contents, self.answer)
        except BaseException as error:  # noqa: BLE001
            return self._refuse(refusal, error)
        return 0


def _serve_with(handler: Handler, serve: Callable[[Any, Any, Any], int]) -> ServeEnd:
    functions = _Functions(handler)
    how = c_uint32()
    error = c_void_p()
    try:
        status = serve(byref(functions.c), byref(how), byref(error))
    finally:
        functions.answer.wipe()
    check(status, error)
    return ServeEnd(how.value)


def respond(handler: Handler, request: bytes) -> tuple[bytes, EndpointRole]:
    """The answer to one request message of a server (TTLV), for who carries
    the messages on its own: the response message, and the role the client
    has after it."""
    functions = _Functions(handler)
    keep = _convert.Keep()
    given = keep.data(request, True)
    reply = _ffi.kmip_buffer()
    role = c_uint32()
    error = c_void_p()
    try:
        status = _lib().kmip_respond(
            byref(functions.c), given, byref(reply), byref(role), byref(error)
        )
    finally:
        keep.wipe()
        functions.answer.wipe()
    check(status, error)
    return _take_buffer(reply), EndpointRole(role.value)


@dataclass(kw_only=True)
class ListenerOptions:
    """Where servers connect to.

    Attributes:
        address: The address to listen at: `"0.0.0.0:5697"`, `"127.0.0.1:0"`...
        certificate_file: The listener's certificate (and its chain), a PEM file.
        key_file: Its private key, a PEM file.
        certificate_pem: The certificate, in memory.
        key_pem: The private key, in memory.
        pkcs12: Certificate and key as a PKCS #12 archive.
        pkcs12_password: The password of the archive.
        ca_file: A file with the CAs whose servers are accepted, in PEM.
        ca_pem: The same, in memory.
        insecure_accept_anyone: Accept whoever connects, with or without a
            certificate. For tests.
        encoding: `Encoding`. 0: TTLV.
        https: Expect the messages in HTTPS POST requests.
        https_path: The path of those requests. None: `/kmip`. Only used
            when `https` is True.
        timeout_ms: How long to wait for a server to speak, in milliseconds.
            0: the default; negative: for ever.
        max_message_size: The largest message accepted, in bytes. 0: the default.
        max_depth: The deepest nesting accepted. 0: the default.
    """

    address: str
    certificate_file: str | os.PathLike[str] | None = None
    key_file: str | os.PathLike[str] | None = None
    certificate_pem: bytes | None = None
    key_pem: bytes | None = field(default=None, repr=False)
    pkcs12: bytes | None = field(default=None, repr=False)
    pkcs12_password: str | None = field(default=None, repr=False)
    ca_file: str | os.PathLike[str] | None = None
    ca_pem: bytes | None = None
    insecure_accept_anyone: bool = False
    encoding: int = 0
    https: bool = False
    https_path: str | None = None
    timeout_ms: int = 0
    max_message_size: int = 0
    max_depth: int = 0


def _listener_options(options: ListenerOptions, keep: _convert.Keep) -> Any:
    c = _ffi.kmip_listener_options()
    c.size = sizeof(_ffi.kmip_listener_options)
    c.address = keep.text(options.address)

    def path(value: str | os.PathLike[str] | None) -> bytes | None:
        return None if value is None else keep.text(os.fspath(value))

    c.certificate_file = path(options.certificate_file)
    c.key_file = path(options.key_file)
    if options.certificate_pem is not None:
        c.certificate_pem = keep.data(options.certificate_pem, False)
    if options.key_pem is not None:
        c.key_pem = keep.data(options.key_pem, True)
    if options.pkcs12 is not None:
        c.pkcs12 = keep.data(options.pkcs12, True)
    if options.pkcs12_password is not None:
        c.pkcs12_password = keep.text(options.pkcs12_password)
    c.ca_file = path(options.ca_file)
    if options.ca_pem is not None:
        c.ca_pem = keep.data(options.ca_pem, False)
    c.insecure_accept_anyone = options.insecure_accept_anyone
    c.encoding = options.encoding
    c.https = options.https
    if options.https_path is not None:
        c.https_path = keep.text(options.https_path)
    c.timeout_ms = options.timeout_ms
    c.max_message_size = options.max_message_size
    c.max_depth = options.max_depth
    return c


class Connection:
    """A server that connected to a `Listener`. One thread at a time."""

    def __init__(self, handle: int, listener: Listener) -> None:
        self._handle: int | None = handle
        self._lock = threading.Lock()
        self._finalizer = weakref.finalize(self, _lib().kmip_connection_free, handle)
        self._listener = listener

    def _live(self) -> int:
        if self._handle is None:
            raise ValueError("the connection is closed")
        return self._handle

    @property
    def peer(self) -> str | None:
        """The address of the server (`"192.0.2.1:40312"`), if it can be known."""
        return _take_string(_lib().kmip_connection_peer(self._live()))

    @property
    def peer_certificate(self) -> bytes | None:
        """The certificate the server presented, in DER, or None."""
        out = _ffi.kmip_buffer()
        _lib().kmip_connection_peer_certificate(self._live(), byref(out))
        found = _take_buffer(out)
        return found or None

    def serve(self, handler: Handler) -> ServeEnd:
        """Answers what the server sends until it closes the connection or
        gives the roles back: which, is returned."""
        with self._lock:
            handle = self._live()
            return _serve_with(
                handler, lambda c, how, error: _lib().kmip_connection_serve(handle, c, how, error)
            )

    def close(self) -> None:
        """Closes the connection."""
        with self._lock:
            if self._handle is not None:
                self._handle = None
                self._finalizer()

    def __enter__(self) -> Connection:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


class Listener:
    """A port servers connect to. Can be used by several threads at once."""

    def __init__(self, options: ListenerOptions) -> None:
        keep = _convert.Keep()
        c = _listener_options(options, keep)
        handle = c_void_p()
        error = c_void_p()
        status = _lib().kmip_listener_bind(byref(c), byref(handle), byref(error))
        keep.wipe()
        check(status, error)
        self._handle: int | None = handle.value
        self._finalizer = weakref.finalize(self, _lib().kmip_listener_free, handle.value)

    def _live(self) -> int:
        if self._handle is None:
            raise ValueError("the listener is closed")
        return self._handle

    @property
    def port(self) -> int:
        """The port it listens at (useful when the address asked for port 0)."""
        port: int = _lib().kmip_listener_port(self._live())
        return port

    def accept(self) -> Connection:
        """Waits for a server to connect and does the TLS handshake with it."""
        handle = c_void_p()
        error = c_void_p()
        status = _lib().kmip_listener_accept(self._live(), byref(handle), byref(error))
        check(status, error)
        assert handle.value is not None
        return Connection(handle.value, self)

    def close(self) -> None:
        """Stops listening."""
        if self._handle is not None:
            self._handle = None
            self._finalizer()

    def __enter__(self) -> Listener:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


__all__ = ["Connection", "Handler", "Listener", "ListenerOptions", "Refusal", "respond"]
