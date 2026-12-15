# What is safe

Part of the [C++ guide](../cpp.md). See also [secrets in memory](../secrets.md).

## RAII and ownership

Every native handle (`Client`, `Pool`, `AsyncPool`, `Batch`, `Listener`,
`Connection`, `ProbeStop`, `ScopedLogger`) is a move-only RAII type. Calling
`.close()` releases the handle early and is idempotent; calling any operation
on a closed or moved-from handle throws `kmipkit::LibraryError` rather than
dereferencing null or freed memory.

Objects may be destroyed in any order: a borrowed `Client` keeps its `Pool`
alive, and a `Batch` keeps its client or pool. `pool.close()` waits for the
calls in progress of other threads and closes the clients still borrowed.

A function that the library calls (trace, request hook, transport, handler) cannot use or
close the client or connection it runs under: that would wait for itself, so it
throws `LibraryError`. Destroying an object from there is allowed.

Response structs, `Item` trees, `Attributes`, `BatchResults`, and `Error`
objects copy all data into standard C++ containers before returning, so they
remain valid after the `Client` or `Pool` that produced them is destroyed.

## Header hygiene

Public headers under `include/kmipkit/` never include `<kmipkit.h>` or any
platform-specific C ABI headers. All C FFI types stay isolated inside the
compiled `.cpp` translation units, preventing macro leakage into user code.

## Thread safety

| Type | Thread safety |
|---|---|
| `Client` | Calls on a single `Client` are serialized with an internal mutex; use `Pool` or `AsyncPool` for concurrent throughput. |
| `Pool` | Thread-safe: concurrent `get()` / `try_get()` from any number of threads. |
| `AsyncPool` | Thread-safe: concurrent calls returning `std::future<T>` from any thread. |
| `Listener` | `close()` may be called from another thread while `accept()` is blocked. |
| `ProbeStop` | Thread-safe: `stop()` may be called from any thread. |
| `set_logger` / `ScopedLogger` | Process-wide; synchronized internally, also from inside a callback. From outside, it waits for the calls of the previous logger: hold no lock that it takes. |

## Callbacks and exceptions

Exceptions thrown from C++ callbacks passed across the FFI boundary
(`Handler`, `TraceCallback`, `RequestHook`, `LogCallback`, `CustomTransport`) are caught
before crossing back into C: `Refusal` exceptions in `Handler` turn into the
corresponding KMIP refusal, and what a request hook throws refuses the request,
with its `what()` as the reason; any other exception is redacted to a generic error
so internal details are never leaked and undefined behavior never occurs across
`extern "C"`.

## Secrets

Sensitive byte buffers (key material, plaintext, passwords, PEM private keys,
PKCS#12 passphrases) are held in `kmipkit::Secret`. `Secret` zeroes its buffer
with `secure_zero` on destruction, reassignment, or explicit `.wipe()`. An
`Item` does the same with its text and bytes, and the raw bytes of a response
are a `Secret`. Plain copies are yours to erase: `Item::encode`,
`Secret::to_utf8`, and a preview. Every
request struct, response struct, `ClientOptions`, `ListenerOptions`, and
`UnreadAnswer` also provides `.wipe()` / `.erase()` to clear secrets in place.
