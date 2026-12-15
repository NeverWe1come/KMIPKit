#pragma once

#include <cstdint>
#include <span>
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

} // namespace kmipkit
