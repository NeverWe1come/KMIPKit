#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/options.hpp"

namespace kmipkit {

/// Exception thrown from a `Handler` callback to refuse a server-to-client request
/// with a specific KMIP `ResultReason` and optional message sent back to the server.
///
/// Any other exception thrown by a handler is redacted to a generic message so internal
/// details are never leaked over the wire.
class Refusal : public std::runtime_error {
public:
    explicit Refusal(spec::ResultReason reason, std::string message = {})
        : std::runtime_error(message.empty() ? spec::to_string(reason) : message),
          reason_(reason),
          message_(std::move(message)) {}

    [[nodiscard]] spec::ResultReason reason() const noexcept { return reason_; }
    [[nodiscard]] const std::string& refusal_message() const noexcept { return message_; }

private:
    spec::ResultReason reason_;
    std::string message_;
};

/// Callbacks handling server-to-client KMIP operations (`Put`, `Notify`, `Query`).
struct Handler {
    /// Called when the server pushes an object with `Put`. Throw `Refusal` to reject.
    std::function<void(const PutRequest&)> on_put{};

    /// Called when the server sends a `Notify` event. Throw `Refusal` to reject.
    std::function<void(const NotifyRequest&)> on_notify{};

    /// Called when the server queries this client's capabilities. Return a `QueryResponse`
    /// or throw `Refusal`.
    std::function<QueryResponse(const QueryRequest&, Version)> on_query{};

    /// Optional notification invoked for every incoming server message with its operation code.
    std::function<void(spec::Operation)> on_message{};
};

/// An accepted TLS/HTTPS connection from a KMIP server sending requests to the client.
class Connection {
public:
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&& other) noexcept;
    Connection& operator=(Connection&& other) noexcept;
    ~Connection() noexcept;

    /// Returns the remote peer address (host:port).
    [[nodiscard]] std::string peer() const;

    /// Returns the DER-encoded peer certificate, or empty if none was presented.
    [[nodiscard]] std::vector<std::uint8_t> peer_certificate() const;

    /// Serves incoming server-to-client requests until the peer disconnects or roles restore.
    ServeEnd serve(const Handler& handler);

    /// Closes the connection early.
    void close() noexcept;

private:
    friend class Listener;
    explicit Connection(void* raw_handle) noexcept;

    void* handle_{nullptr};
};

/// Listening TLS/HTTPS socket accepting server-initiated KMIP connections.
class Listener {
public:
    Listener(const Listener&) = delete;
    Listener& operator=(const Listener&) = delete;
    Listener(Listener&& other) noexcept;
    Listener& operator=(Listener&& other) noexcept;
    ~Listener() noexcept;

    /// Binds a listener according to `options`.
    [[nodiscard]] static Listener bind(const ListenerOptions& options);

    /// Returns the local TCP port bound by this listener.
    [[nodiscard]] std::uint16_t port() const noexcept;

    /// Accepts the next incoming connection (or throws `TimeoutError` / `ListenerClosedError`).
    [[nodiscard]] Connection accept() const;

    /// Interrupts any blocked `accept()` and closes the listening socket.
    void close() noexcept;

private:
    explicit Listener(void* raw_handle) noexcept;

    void* handle_{nullptr};
};

/// Processes a single raw server-to-client request message offline using `handler`
/// and returns the encoded KMIP response bytes and how the exchange ended.
struct RespondResult {
    std::vector<std::uint8_t> response{};
    ServeEnd end{ServeEnd::Closed};
};

[[nodiscard]] RespondResult respond(
    const Handler& handler, std::span<const std::uint8_t> request_bytes);

} // namespace kmipkit
