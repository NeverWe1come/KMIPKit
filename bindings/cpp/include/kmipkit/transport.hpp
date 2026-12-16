#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace kmipkit {

/// Custom transport for `Client::over`, replacing KMIPKit's built-in TLS/HTTPS transport.
class CustomTransport {
public:
    virtual ~CustomTransport() = default;

    /// Sends one encoded KMIP request message and returns the encoded KMIP response bytes.
    /// Throwing any exception aborts the exchange with an error.
    virtual std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) = 0;

    /// Called when the client closes the transport.
    virtual void close() noexcept {}
};

namespace detail {
struct AsyncReplyState;
} // namespace detail

/// Where an `AsyncTransport` gives the answer to one request, from any thread and at any time,
/// even after the call ended or the pool was closed: the answer is then ignored.
///
/// Its copies are the same reply, and the first answer is the one that counts. If the last copy
/// is destroyed without one, the exchange fails.
class AsyncReply {
public:
    /// Gives the whole response message, in TTLV. The bytes are copied. An empty one is an
    /// invalid response.
    void set(std::span<const std::uint8_t> response) const noexcept;

    /// Says why there is no answer: the request fails with a `ConnectionError` that says it, and
    /// the transport is closed.
    void fail(std::string_view why) const;

    explicit AsyncReply(std::shared_ptr<detail::AsyncReplyState> state) noexcept;

private:
    std::shared_ptr<detail::AsyncReplyState> state_;
};

/// What carries the messages of an `AsyncPool` (`AsyncPool::over`) instead of TLS, without
/// blocking a thread.
///
/// A pool cannot open its transport again: once an exchange fails, the transport is closed and
/// every later request of the pool fails with a `ConnectionError`, without sending anything.
class AsyncTransport {
public:
    virtual ~AsyncTransport() = default;

    /// Starts sending one request message, in TTLV, and returns without waiting: it is called on
    /// the pool's thread, one request at a time. The answer is given to `reply`, here or later.
    ///
    /// `request` holds the whole message, key material included, and lives only during this
    /// call: copy what is needed later (a `Secret` erases its bytes). Throwing fails the
    /// exchange with the `what()` of the exception. One not answered in 120 seconds, or in the
    /// `CallOptions::exchange_timeout` of its request, fails with a `TimeoutError`.
    virtual void exchange(std::span<const std::uint8_t> request, AsyncReply reply) = 0;

    /// Called once: when an exchange has failed or run out of time, or else when the pool is
    /// closed. It must not block, nor close the pool. The object is destroyed with the pool.
    virtual void close() noexcept {}
};

} // namespace kmipkit
