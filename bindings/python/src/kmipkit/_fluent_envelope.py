"""Shared batch-item metadata and request-header envelope support for fluent builders."""

from __future__ import annotations

from functools import wraps
from typing import Any, Self

from . import credentials, errors, extensions
from ._protocol_version import ProtocolVersion

_MAX_INPUT_BYTES = 16 * 1024 * 1024
_MIN_I64 = -(1 << 63)
_MAX_I64 = (1 << 63) - 1
_MIN_I32 = -(1 << 31)
_MAX_I32 = (1 << 31) - 1


def _wipe_bytearray(buf: bytearray | None) -> None:
    if buf:
        buf[:] = b"\x00" * len(buf)


def _unsigned32(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFF_FFFF:
        errors.raise_for_status(4)
    return value


def _stage_envelope_bytes(
    value: str | bytes | bytearray | memoryview,
    *,
    allow_str: bool = True,
) -> bytearray:
    if isinstance(value, str):
        if not allow_str:
            errors.raise_for_status(4)
        raw = value.encode("utf-8")
        buf = bytearray(raw)
    elif isinstance(value, (bytes, bytearray, memoryview)):
        buf = bytearray(value)
    else:
        errors.raise_for_status(4)
    if len(buf) > _MAX_INPUT_BYTES:
        _wipe_bytearray(buf)
        errors.raise_for_status(6)
    return buf


class _FluentEnvelopeMixin:
    """Adds batch-item metadata and Request Header isolation across all fluent builders."""

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        raw_build = cls.__dict__.get("build")
        if raw_build is not None and not getattr(raw_build, "_envelope_wrapped", False):

            @wraps(raw_build)
            def _wrapped_build(self: Any, *args: Any, **kw: Any) -> extensions.ClientBatchItem:
                item = raw_build(self, *args, **kw)
                return self._apply_envelope_to_item(item)

            _wrapped_build._envelope_wrapped = True  # type: ignore[attr-defined]
            cls.build = _wrapped_build  # type: ignore[method-assign]
            cls.to_batch_item = _wrapped_build  # type: ignore[assignment]

        raw_close = cls.__dict__.get("close")
        if raw_close is not None and not getattr(raw_close, "_envelope_wrapped", False):

            @wraps(raw_close)
            def _wrapped_close(self: Any, *args: Any, **kw: Any) -> Any:
                try:
                    return raw_close(self, *args, **kw)
                finally:
                    self._close_envelope()

            _wrapped_close._envelope_wrapped = True  # type: ignore[attr-defined]
            cls.close = _wrapped_close  # type: ignore[method-assign]

    def _envelope_state(self) -> dict[str, Any]:
        state = getattr(self, "__envelope_state", None)
        if state is None:
            state = {
                "ephemeral": None,
                "unique_batch_item_id": None,
                "extensions": [],
                "protocol_version": None,
                "authentication": None,
                "request_time_stamp": None,
                "batch_order_option": None,
                "error_continuations": [],
                "client_correlation_value": None,
                "server_correlation_value": None,
                "maximum_response_size": None,
                "attestation_capable_indicator": None,
                "attestation_types": [],
                "validating": False,
            }
            setattr(self, "__envelope_state", state)
        return state

    def close(self) -> None:
        """Clear and close any buffered envelope secrets or attachments."""
        self._close_envelope()

    def _close_envelope(self) -> None:
        state = getattr(self, "__envelope_state", None)
        if state is None:
            return
        for key in ("unique_batch_item_id", "client_correlation_value", "server_correlation_value"):
            _wipe_bytearray(state[key])
            state[key] = None
        if state["authentication"] is not None:
            try:
                state["authentication"].close()
            except Exception:
                pass
            state["authentication"] = None
        for ext in state["extensions"]:
            try:
                ext.close()
            except Exception:
                pass
        state["extensions"].clear()

    def _apply_envelope_to_item(
        self, item: extensions.ClientBatchItem
    ) -> extensions.ClientBatchItem:
        state = getattr(self, "__envelope_state", None)
        if state is None:
            return item
        current = item
        try:
            if state["ephemeral"] is not None:
                current = current.with_ephemeral(state["ephemeral"])
            if state["unique_batch_item_id"] is not None:
                current = current.with_unique_batch_item_id(state["unique_batch_item_id"])
            if not state["validating"]:
                while state["extensions"]:
                    ext = state["extensions"].pop(0)
                    current = current.with_extension(ext)
            return current
        except BaseException:
            if current is not item:
                current.close()
            raise

    def _validate_envelope_item(self) -> None:
        state = self._envelope_state()
        prev = state["validating"]
        state["validating"] = True
        try:
            with self.build():  # type: ignore[attr-defined]
                pass
        finally:
            state["validating"] = prev

    def ephemeral(self, mode: int) -> Self:
        """Set KMIP Ephemeral mode on the built batch item without modifying Request Header."""
        self._envelope_state()["ephemeral"] = _unsigned32(mode)
        return self

    with_ephemeral = ephemeral

    def unique_batch_item_id(self, identifier: bytes | bytearray | memoryview) -> Self:
        """Set Unique Batch Item ID bytes on the built batch item."""
        staged = _stage_envelope_bytes(identifier, allow_str=False)
        state = self._envelope_state()
        _wipe_bytearray(state["unique_batch_item_id"])
        state["unique_batch_item_id"] = staged
        return self

    with_unique_batch_item_id = unique_batch_item_id

    def message_extension(self, extension: extensions.ClientRequestMessageExtension) -> Self:
        """Append a Message Extension to the built batch item."""
        if not isinstance(extension, extensions.ClientRequestMessageExtension):
            errors.raise_for_status(4)
        self._envelope_state()["extensions"].append(extension)
        return self

    with_message_extension = message_extension

    def protocol_version(
        self, version: ProtocolVersion | tuple[int, int] | int, minor: int | None = None
    ) -> Self:
        """Set Request Header Protocol Version for :meth:`to_batch`."""
        if minor is not None:
            if isinstance(version, bool) or not isinstance(version, int):
                errors.raise_for_status(4)
            pv = ProtocolVersion(version, minor)
        elif isinstance(version, ProtocolVersion):
            pv = version
        elif isinstance(version, tuple) and len(version) == 2:
            pv = ProtocolVersion(version[0], version[1])
        else:
            errors.raise_for_status(4)
        self._envelope_state()["protocol_version"] = pv
        return self

    def authentication(self, authentication: credentials.Authentication) -> Self:
        """Set Request Header Authentication for :meth:`to_batch`."""
        if not isinstance(authentication, credentials.Authentication):
            errors.raise_for_status(4)
        state = self._envelope_state()
        if state["authentication"] is not None and state["authentication"] is not authentication:
            try:
                state["authentication"].close()
            except Exception:
                pass
        state["authentication"] = authentication
        return self

    def request_time_stamp(self, unix_seconds: int) -> Self:
        """Set Request Header Time Stamp in signed Unix seconds for :meth:`to_batch`."""
        if isinstance(unix_seconds, bool) or not isinstance(unix_seconds, int) or not (
            _MIN_I64 <= unix_seconds <= _MAX_I64
        ):
            errors.raise_for_status(4)
        self._envelope_state()["request_time_stamp"] = unix_seconds
        return self

    def batch_order_option(self, enabled: bool) -> Self:
        """Set Request Header Batch Order Option for :meth:`to_batch`."""
        if not isinstance(enabled, bool):
            errors.raise_for_status(4)
        self._envelope_state()["batch_order_option"] = enabled
        return self

    def batch_error_continuation_option(self, option: int) -> Self:
        """Append Request Header Batch Error Continuation Option for :meth:`to_batch`."""
        self._envelope_state()["error_continuations"].append(_unsigned32(option))
        return self

    def client_correlation_value(self, value: str | bytes | bytearray | memoryview) -> Self:
        """Set Request Header Client Correlation Value for :meth:`to_batch`."""
        staged = _stage_envelope_bytes(value, allow_str=True)
        state = self._envelope_state()
        _wipe_bytearray(state["client_correlation_value"])
        state["client_correlation_value"] = staged
        return self

    def server_correlation_value(self, value: str | bytes | bytearray | memoryview) -> Self:
        """Set Request Header Server Correlation Value for :meth:`to_batch`."""
        staged = _stage_envelope_bytes(value, allow_str=True)
        state = self._envelope_state()
        _wipe_bytearray(state["server_correlation_value"])
        state["server_correlation_value"] = staged
        return self

    def maximum_response_size(self, max_bytes: int) -> Self:
        """Set Request Header Maximum Response Size for :meth:`to_batch`."""
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (
            _MIN_I32 <= max_bytes <= _MAX_I32
        ):
            errors.raise_for_status(4)
        self._envelope_state()["maximum_response_size"] = max_bytes
        return self

    def attestation_capable_indicator(self, enabled: bool) -> Self:
        """Set Request Header Attestation Capable Indicator for :meth:`to_batch`."""
        if not isinstance(enabled, bool):
            errors.raise_for_status(4)
        self._envelope_state()["attestation_capable_indicator"] = enabled
        return self

    def attestation_type(self, attestation_type: int) -> Self:
        """Append Request Header Attestation Type for :meth:`to_batch`."""
        self._envelope_state()["attestation_types"].append(_unsigned32(attestation_type))
        return self

    def to_batch(self) -> Any:
        """Build the batch item and wrap it into a Batch applying Request Header settings."""
        from .client import Batch

        batch = Batch.create()
        try:
            with self.build() as item:
                batch.add_item(item)
            async_indicator = getattr(self, "_asynchronous_indicator", None)
            if async_indicator is not None:
                batch.set_asynchronous_indicator(async_indicator)
            state = getattr(self, "__envelope_state", None)
            if state is not None:
                if state["protocol_version"] is not None:
                    batch.set_protocol_version(state["protocol_version"])
                if state["authentication"] is not None:
                    auth = state["authentication"]
                    state["authentication"] = None
                    batch.set_authentication(auth)
                if state["request_time_stamp"] is not None:
                    batch.set_request_timestamp(state["request_time_stamp"])
                if state["batch_order_option"] is not None:
                    batch.set_ordered(state["batch_order_option"])
                for opt in state["error_continuations"]:
                    batch.add_error_continuation_value(opt)
                if state["client_correlation_value"] is not None:
                    batch.set_client_correlation_value(bytes(state["client_correlation_value"]))
                if state["server_correlation_value"] is not None:
                    batch.set_server_correlation_value(bytes(state["server_correlation_value"]))
                if state["maximum_response_size"] is not None:
                    batch.set_maximum_response_size(state["maximum_response_size"])
                if state["attestation_capable_indicator"] is not None:
                    batch.set_attestation_capable_indicator(state["attestation_capable_indicator"])
                for att in state["attestation_types"]:
                    batch.add_attestation_type(att)
            return batch
        except BaseException:
            batch.close()
            raise
