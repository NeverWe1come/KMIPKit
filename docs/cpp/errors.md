# Errors

Part of the [C++ guide](../cpp.md). See also [error kinds](../diagnostics.md#error-kinds).

Every failure in `kmipkit::cpp` throws `kmipkit::Error` (which derives from
`std::runtime_error`) or one of its typed subclasses matching `ErrorKind`:

| Exception class | When thrown |
|---|---|
| `ServerError` | The KMIP server responded with a non-Success `Result Status`. |
| `PendingError` | The server accepted an asynchronous request (`Result Status = Pending`). Exposes `correlation_value()`. |
| `NotPerformedError` | A batch item was not performed because an earlier item failed. |
| `ConfigurationError` | Invalid client, TLS, or profile configuration before connecting. |
| `ConnectionError` | TCP connection failed or dropped unexpectedly. |
| `TimeoutError` | Connect or exchange timed out, or the `std::stop_token` of the call was stopped before sending (then `nothing_was_sent()` is true). |
| `TlsError` | TLS handshake or certificate verification failed. |
| `HttpError` | HTTPS transport returned an HTTP-level error. |
| `InvalidRequestError` | Request failed validation or is unsupported in the negotiated KMIP version (`is_not_in_version()`). |
| `InvalidResponseError` | Response could not be decoded (`unread_answer()` holds raw bytes when `keep_unread_answer` is set). |
| `PoolTimeoutError` | `Pool::get()` timed out waiting for a free connection. |
| `NoCommonVersionError` | Client and server share no compatible KMIP version. |
| `ListenerClosedError` | `Listener::accept()` returned because `close()` was called. |
| `RefusedError` | The request hook (`ClientOptions::request_hook`) refused the request, or gave back one that changes what the program wrote: nothing was sent, and its reason is in the message ([checking requests](request-hook.md)). |
| `IntegrityError` | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is not the one it was sealed with, or it is not sealed data. One message for all, which does not say which (`ErrorKind::Integrity`, from 1.1.0 on). |
| `InvalidArgumentError` | Invalid argument passed to the binding: nothing was sent. |
| `InternalError` | Unexpected internal error. |
| `LibraryError` | Binding-level error such as ABI version mismatch or using a closed handle. |

## Catching and inspecting errors

```cpp
try {
    auto res = client.get(key).send();
} catch (const kmipkit::ServerError& err) {
    std::cerr << "Server refused: " << err.message() << '\n';
    if (!err.hint().empty()) {
        std::cerr << "Hint: " << err.hint() << '\n';
    }
} catch (const kmipkit::PendingError& err) {
    // Poll later using err.correlation_value()
} catch (const kmipkit::Error& err) {
    std::cerr << "KMIP error: " << err.what() << '\n';
    if (!err.hint().empty()) {
        std::cerr << "Hint: " << err.hint() << '\n';
    }
}
```

## Accessors on `kmipkit::Error`

- `what()` / `message()`: diagnostic message. It starts with `KMIPKit: ` or, if the server sent it, `KMIP server: `; the words of a server are never changed.
- `kind()`: `kmipkit::ErrorKind` enum (identical numbering across all KMIPKit bindings).
- `origin()` / `from_server()` / `from_library()`: whether the server or the local library produced the error.
- `hint()`: actionable suggestion translated to C++ names (`ClientOptions::ca_file`, `Profile::find`, ...).
- `detail()`: optional structured detail string.
- `result_status()`, `result_reason()`, `result_message()`: KMIP server response fields. `result_message()` is as the server wrote it, control characters included: to print or log, use `message()`, which escapes them.
- `correlation_value()`: asynchronous correlation token on `PendingError`.
- `nothing_was_sent()`, `is_connection_failure()`, `is_not_in_version()`: retry and version predicates.
- `unread_answer()`: `std::optional<UnreadAnswer>` when `keep_unread_answer` is enabled.
