# Diagnostics

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/diagnostics.cpp`](../../bindings/cpp/examples/diagnostics.cpp).
See also [diagnostics across languages](../diagnostics.md).

## Checking and previewing a request

Validate or inspect the encoded KMIP payload of any request before transmitting
it over the network:

```cpp
auto call = client.create_aes_key(256).name("preview-test");
call.validate(); // throws InvalidRequestError / InvalidArgumentError if invalid
std::cout << call.preview() << '\n';

// Or directly on any request struct:
kmipkit::CreateRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
client.validate_request(req);
std::cout << client.preview_request(req) << '\n';
```

Both show what the [request hook](request-hook.md) makes of the request, if the
client has one; a refusal throws `RefusedError`.

## The library's logs

Install a structured log sink process-wide via `kmipkit::set_logger` or the
RAII guard `kmipkit::ScopedLogger`:

```cpp
kmipkit::ScopedLogger logger(
    kmipkit::LogLevel::Debug,
    [](const kmipkit::LogRecord& rec) {
        std::cerr << '[' << rec.target << "] " << rec.message << '\n';
    });
```

Without a function, `set_logger(LogLevel::Debug)` writes to the standard error.
`set_logger(LogLevel::Off)` turns the logs off. The function may be called from
several threads at once. `AsyncPool::close` throws `LibraryError` in it: the line
may be on the thread of the pool, for which it waits. Assigning a new `ScopedLogger` to another leaves the
new one in force.

Log messages never include key material, passwords, or plaintext data. One line
has the program's own words: the `what()` of an exception that a function of a
[`Handler`](server-requests.md#configuring-a-handler) threw, with the target
`kmipkit`. Without a function it goes to the standard error, also when
`KMIPKIT_LOG_FILE` names a file for the library's lines. A handler that fails
inside the function of the logs writes no line of its own.

## Tracing exchanges

Attach a `TraceCallback` on `ClientOptions::trace` (or `client.set_trace(...)`, or
`set_trace` of an `AsyncPool`, [while requests run](concurrency.md#changing-the-asynchronous-pool))
to observe every request, response, retry, and reconnect event with elapsed
duration and error hints. A probe has no trace: `Probe::run` refuses one.

## Keeping unreadable responses

Set `opts.keep_unread_answer = 65536` (up to `UnreadAnswer::kMaxBytes`, 1 MiB)
so that if a server replies with malformed or unexpected TTLV/JSON/XML, the
thrown `kmipkit::Error` carries the exact bytes in `err.unread_answer()`.
