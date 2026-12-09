"""Batches: several operations in one message.

    batch = Batch()
    first = batch.activate(unique_identifier=id)
    # The object of the previous operation of the batch.
    second = batch.get_attributes(unique_identifier=Id.placeholder())
    results = client.send_batch(batch)
    print(len(results.get(second).attributes))

Each request added gives a receipt; the results of the batch give, for each
receipt, the response of that operation, or raise the error it had: as it
would have failed alone, or `NotPerformed` if the server did not do it
because an earlier one failed.

A batch is only a list of requests until it is sent, by a client
(`client.send_batch`) or by the asynchronous pool (`await
pool.send_batch(batch)`), so it can be sent again. A request that the
library cannot write is an error of `send_batch`, before anything is sent.
"""

from __future__ import annotations

from ctypes import byref, c_size_t, c_uint32, c_void_p, string_at
from dataclasses import dataclass, field
from typing import Any, TypeVar

from . import _convert, _library
from ._core import Receipt, Request, Response
from ._values import number
from .constants import Encoding
from .errors import KmipError, check, error_from
from .operations import BatchOperations

_R = TypeVar("_R", bound=Response)


def _lib() -> Any:
    return _library.lib()


class Batch(BatchOperations):
    """Requests to send in one message. Every operation is a method that adds
    its request (`batch.create(...)`) and returns its receipt; `add` adds a
    request object.

    Attributes:
        error_continuation: What the server does with the rest when an
            operation fails (`BatchErrorContinuationOption`); 0: the
            server's default.
        asynchronous: Whether the server may answer later
            (`AsynchronousIndicator`); 0: nothing is said.
    """

    def __init__(self, error_continuation: int = 0, asynchronous: int = 0) -> None:
        self.requests: list[Request[Any]] = []
        self.error_continuation = error_continuation
        self.asynchronous = asynchronous

    def add(self, request: Request[_R]) -> Receipt[_R]:
        """Adds a request; returns what its result is asked for with."""
        if not isinstance(request, Request):
            raise TypeError(f"expected a request, not {type(request).__name__}")
        self.requests.append(request)
        return Receipt(len(self.requests) - 1, request)

    def __len__(self) -> int:
        return len(self.requests)


@dataclass(frozen=True)
class BatchResults:
    """The results of a batch that was sent: one per request, in order.

    Attributes:
        raw_ttlv: The whole response message as it arrived, if it was TTLV.
        raw_json: The same, if it was JSON.
        raw_xml: The same, if it was XML.
    """

    _results: tuple[Response | KmipError, ...]
    raw_ttlv: bytes | None = field(default=None, repr=False)
    raw_json: bytes | None = field(default=None, repr=False)
    raw_xml: bytes | None = field(default=None, repr=False)

    def get(self, receipt: Receipt[_R]) -> _R:
        """The response of the request with this receipt, or the `KmipError`
        it failed with, raised."""
        result = self._results[receipt.index]
        if isinstance(result, KmipError):
            raise result
        return result  # type: ignore[return-value]

    def error(self, receipt: Receipt[Any]) -> KmipError | None:
        """The error of the request with this receipt, or None if it worked."""
        result = self._results[receipt.index]
        return result if isinstance(result, KmipError) else None

    def __len__(self) -> int:
        return len(self._results)


def _fill(batch: Batch, handle: int) -> list[tuple[int, Request[Any]]]:
    """Adds the requests of `batch` to the C batch `handle`; their receipts."""
    c = _lib()
    receipts = []
    error_continuation = number(batch.error_continuation, c_uint32, "Batch.error_continuation")
    asynchronous = number(batch.asynchronous, c_uint32, "Batch.asynchronous")
    if error_continuation:
        error = c_void_p()
        check(
            c.kmip_batch_set_error_continuation(handle, error_continuation, byref(error)),
            error,
        )
    if asynchronous:
        error = c_void_p()
        check(c.kmip_batch_set_asynchronous(handle, asynchronous, byref(error)), error)
    for request in batch.requests:
        keep = _convert.Keep()
        c_request = _convert.request_to_c(request, keep)
        receipt = c_size_t()
        error = c_void_p()
        try:
            status = c.kmip_batch_add(
                handle, request.OPERATION, byref(c_request), byref(receipt), byref(error)
            )
        finally:
            keep.wipe()
        check(status, error)
        receipts.append((receipt.value, request))
    return receipts


def _results(results: int, receipts: list[tuple[int, Request[Any]]]) -> BatchResults:
    """Everything a C `kmip_batch_results` holds, copied."""
    c = _lib()
    assert c.kmip_batch_results_count(results) == len(receipts)
    found: list[Response | KmipError] = []
    for receipt, request in receipts:
        response_class = request._RESPONSE
        c_response = response_class._C()
        error = c_void_p()
        status = c.kmip_batch_get(
            results, receipt, request.OPERATION, byref(c_response), byref(error)
        )
        if status != 0:
            found.append(error_from(status, error.value))
            c.kmip_error_free(error.value)
            continue
        c.kmip_error_free(error.value)
        try:
            found.append(_convert.payload_from_c(response_class, c_response))
        finally:
            c.kmip_response_free(byref(c_response))

    def raw(encoding: int) -> bytes | None:
        data = c.kmip_batch_results_raw(results, encoding)
        return string_at(data.data, data.len) if data.data else None

    return BatchResults(tuple(found), raw(Encoding.TTLV), raw(Encoding.JSON), raw(Encoding.XML))


def _send(batch: Batch, handle: int | None) -> BatchResults:
    """Sends `batch` through the C batch `handle` (of a client), freeing it."""
    if not handle:
        raise ValueError("no batch could be made for the client")
    c = _lib()
    try:
        receipts = _fill(batch, handle)
        results = c_void_p()
        error = c_void_p()
        check(c.kmip_batch_send(handle, byref(results), byref(error)), error)
        assert results.value is not None
        try:
            return _results(results.value, receipts)
        finally:
            c.kmip_batch_results_free(results.value)
    finally:
        c.kmip_batch_free(handle)


__all__ = ["Batch", "BatchResults"]
