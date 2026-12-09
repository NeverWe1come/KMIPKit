"""The exceptions of KMIPKit.

Every failure of the library is a `KmipError`, of the subclass of its kind
(`ServerError`, `TimeoutFailure`...). Its `kind` is the number of the C
status, which is the numbered `ErrorKind` of the Rust library and never
changes (docs/diagnostics.md in the repository); `message` says
what happened, `hint` what may fix it, and a server's refusal has its
*Result Status*, *Result Reason* and *Result Message*.

The library writes its messages and hints for C: the names of the C ABI in
them (`kmip_locate`, `kmip_options.timeout_ms`, `KMIP_QUERY_FUNCTION_...`)
are replaced with what Python calls the same thing (`Client.locate`,
`Options.timeout_ms`, `QueryFunction....`), from the table `cargo xtask
python` generates (`_names.py`). A name with no Python equivalent stays,
and what the server wrote (its *Result Message*) is never changed.

A mistake of the program itself (a value of the wrong type, a client used
after it was closed) is the usual Python exception: `TypeError`,
`ValueError`.
"""

from __future__ import annotations

import re
from ctypes import c_void_p, string_at
from typing import Any

from . import _library, constants
from ._names import CONSTANT_PREFIXES, NAMES
from .constants import ResultReason, Status


class KmipError(Exception):
    """A call of the library failed.

    Attributes:
        kind: What kind of failure (`Status`), the same in every language.
        message: What happened, in English.
        hint: What may fix it, or None if the library has nothing to add.
        result_status: The server's *Result Status* (0 if the error is not
            the server's).
        result_reason: The server's *Result Reason*, or 0.
        result_message: The server's *Result Message*, or None.
        correlation_value: The *Asynchronous Correlation Value* of an
            operation the server left pending (`Pending`), to give to Poll;
            empty otherwise.
        nothing_was_sent: Whether it is certain that the server received
            nothing, so that the request can be sent again safely.
        is_connection_failure: Whether the connection is what failed.
        is_not_in_version: Whether the request uses something the KMIP
            version of the connection does not have.
    """

    kind: Status
    message: str
    hint: str | None
    result_status: int
    result_reason: int
    result_message: str | None
    correlation_value: bytes
    nothing_was_sent: bool
    is_connection_failure: bool
    is_not_in_version: bool

    def __init__(
        self,
        message: str,
        *,
        kind: int = Status.INVALID_ARGUMENT,
        hint: str | None = None,
        result_status: int = 0,
        result_reason: int = 0,
        result_message: str | None = None,
        correlation_value: bytes = b"",
        nothing_was_sent: bool = False,
        is_connection_failure: bool = False,
        is_not_in_version: bool = False,
    ) -> None:
        super().__init__(message)
        try:
            self.kind = Status(kind)
        except ValueError:
            self.kind = Status.INTERNAL
        self.message = message
        self.hint = hint
        self.result_status = result_status
        self.result_reason = result_reason
        self.result_message = result_message
        self.correlation_value = correlation_value
        self.nothing_was_sent = nothing_was_sent
        self.is_connection_failure = is_connection_failure
        self.is_not_in_version = is_not_in_version

    def __str__(self) -> str:
        text = f"{self.kind.name}: {self.message}"
        if self.result_reason:
            text += f" (result reason: {_reason_name(self.result_reason)})"
        if self.hint:
            text += f"\nhint: {self.hint}"
        return text

    def __reduce__(self) -> tuple[Any, ...]:
        return (_rebuild, (type(self), self.message, self.__dict__))


def _rebuild(cls: type[KmipError], message: str, state: dict[str, Any]) -> KmipError:
    error = cls.__new__(cls)
    Exception.__init__(error, message)
    error.__dict__.update(state)
    return error


def _reason_name(reason: int) -> str:
    try:
        return ResultReason(reason).name
    except ValueError:
        return f"{reason:#010x}"


class ConfigurationError(KmipError):
    """A setting cannot be used (a file that is not there, a certificate that
    cannot be read). Nothing was sent."""


class ConnectionFailure(KmipError):
    """The server cannot be reached, or the connection broke. The server may
    or may not have received the request."""


class TimeoutFailure(KmipError):
    """The server did not answer in time. It may have received the request.

    From `Listener.accept`: no server connected within
    `ListenerOptions.accept_timeout_ms` (5 minutes by default). Nothing is
    wrong, and the listener can accept again."""


class TlsError(KmipError):
    """The TLS handshake failed. Nothing was sent."""


class InvalidRequest(KmipError):
    """The request is not valid KMIP in the version in use, cannot be written
    in the connection's encoding (XML cannot hold a control character), or
    uses what the declared product does not have. Nothing was sent."""


class InvalidResponse(KmipError):
    """The answer is not a valid KMIP response: not TTLV, not KMIP in the
    connection's JSON or XML, or with attributes not as KMIP defines them
    (`UnreadableAttributes.KEEP` reads the rest). The exchange worked, and
    the server may have done what was asked."""


class ServerError(KmipError):
    """The server refused or failed: see `result_reason`."""


class Pending(KmipError):
    """The server accepted the request and is doing it asynchronously: Poll
    with `correlation_value`. Not a failure."""


class NotPerformed(KmipError):
    """In a batch: not done because an earlier operation failed."""


class PoolTimeout(KmipError):
    """Every connection of the pool was in use for as long as the pool waits."""


class NoCommonVersion(KmipError):
    """The server speaks none of the KMIP versions asked for."""


class HttpError(KmipError):
    """The HTTPS server did not answer with a KMIP message."""


class ListenerClosed(KmipError):
    """`Listener.accept` on a listener that was closed (`Listener.close`),
    before or while it waited. Not a failure: the end of accepting."""


class InvalidArgument(KmipError):
    """The library was given something it cannot use."""


class InternalError(KmipError):
    """A defect of the library: it panicked. To report."""


_CLASSES: dict[Status, type[KmipError]] = {
    Status.CONFIGURATION: ConfigurationError,
    Status.CONNECTION: ConnectionFailure,
    Status.TIMEOUT: TimeoutFailure,
    Status.TLS: TlsError,
    Status.INVALID_REQUEST: InvalidRequest,
    Status.INVALID_RESPONSE: InvalidResponse,
    Status.SERVER: ServerError,
    Status.PENDING: Pending,
    Status.NOT_PERFORMED: NotPerformed,
    Status.POOL_TIMEOUT: PoolTimeout,
    Status.NO_COMMON_VERSION: NoCommonVersion,
    Status.HTTP: HttpError,
    Status.LISTENER_CLOSED: ListenerClosed,
    Status.INVALID_ARGUMENT: InvalidArgument,
    Status.INTERNAL: InternalError,
}


def _text(value: bytes | None) -> str | None:
    return None if value is None else value.decode("utf-8", "replace")


# A function, a structure or its field, a constant, or a group of constants
# as the library writes one: `KMIP_ENCODING_*`, any `KMIP_ENCODING_` one.
_C_NAME = re.compile(r"\bkmip_[a-z0-9_]+(?:\.[a-z0-9_]+)?|\bKMIP_[A-Z0-9_]*[A-Z0-9](?:_\*)?")
_PREFIXES = sorted(CONSTANT_PREFIXES.items(), key=lambda item: -len(item[0]))


def _python_name(match: re.Match[str]) -> str:
    name = match.group(0)
    if name in NAMES:
        return NAMES[name]
    if name.endswith("_*"):
        # Any member of the enumeration: `Encoding.*`.
        enumeration = CONSTANT_PREFIXES.get(name[:-1])
        return f"{enumeration}.*" if enumeration else name
    for prefix, enumeration in _PREFIXES:
        member = name[len(prefix) :]
        if name.startswith(prefix) and hasattr(getattr(constants, enumeration), member):
            return f"{enumeration}.{member}"
    return name


# What the library says of a profile in the words of C, and in Python's: the
# two fields of `kmip_options` are `Options.profile` (also where a message
# names the field it refuses), and the product and the version a C program
# gives are what `Profile.find` is given.
_PROFILE_FIELDS = "`profile_product` and `profile_version` of `kmip_options`"
_PROFILE_FIELD = re.compile(r"^profile_product: ")
_PROFILE = re.compile(r'`"([^"`]+)"` and `"([^"`]+)"`')


def _in_python(text: str) -> str:
    text = text.replace(_PROFILE_FIELDS, "`Options.profile`")
    text = _PROFILE_FIELD.sub("Options.profile: ", text)
    text = _PROFILE.sub(r'`Profile.find("\1", "\2")`', text)
    return _C_NAME.sub(_python_name, text)


def in_python(text: str, quoted: str | None = None) -> str:
    """A message or hint of the library with the Python names of what it
    calls by its C name. `quoted` is text of someone else's the message
    quotes (the server's *Result Message*): it is left as it is."""
    if quoted:
        return quoted.join(_in_python(part) for part in text.split(quoted))
    return _in_python(text)


def _python_text(value: bytes | None, quoted: str | None = None) -> str | None:
    text = _text(value)
    return None if text is None else in_python(text, quoted)


def error_from(status: int, handle: int | None) -> KmipError:
    """The exception of a failed call, read from its `kmip_error` (which is
    not freed here; it may be null)."""
    try:
        kind = Status(status)
    except ValueError:
        kind = Status.INTERNAL
    cls = _CLASSES.get(kind, KmipError)
    if not handle:
        name = _library.lib().kmip_status_name(status)
        return cls(_python_text(name) or f"status {status}", kind=status)
    c = _library.lib()
    # The error says which status it is the details of: the same, unless the
    # caller of this function mixed them up.
    assert c.kmip_error_status(handle) == status
    correlation = c.kmip_error_correlation_value(handle)
    result_message = _text(c.kmip_error_result_message(handle))
    return cls(
        _python_text(c.kmip_error_message(handle), result_message) or "",
        kind=status,
        hint=_python_text(c.kmip_error_hint(handle)),
        result_status=c.kmip_error_result_status(handle),
        result_reason=c.kmip_error_result_reason(handle),
        result_message=result_message,
        correlation_value=string_at(correlation.data, correlation.len) if correlation.data else b"",
        nothing_was_sent=bool(c.kmip_error_nothing_was_sent(handle)),
        is_connection_failure=bool(c.kmip_error_is_connection_failure(handle)),
        is_not_in_version=bool(c.kmip_error_is_not_in_version(handle)),
    )


def check(status: int, error: c_void_p) -> None:
    """Raises the exception of a call that did not return OK, freeing its
    error; frees the error in any case."""
    handle = error.value
    if status == Status.OK:
        if handle:
            _library.lib().kmip_error_free(handle)
            error.value = None
        return
    try:
        exception = error_from(status, handle)
    finally:
        if handle:
            _library.lib().kmip_error_free(handle)
            error.value = None
    raise exception


__all__ = [
    "ConfigurationError",
    "ConnectionFailure",
    "HttpError",
    "InternalError",
    "InvalidArgument",
    "InvalidRequest",
    "InvalidResponse",
    "KmipError",
    "NoCommonVersion",
    "NotPerformed",
    "Pending",
    "PoolTimeout",
    "ServerError",
    "TimeoutFailure",
    "TlsError",
]
