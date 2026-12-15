#pragma once

#include <cstddef>
#include <memory>
#include <optional>

#include "kmipkit/client.hpp"
#include "kmipkit/options.hpp"

namespace kmipkit {

/// Thread-safe synchronous connection pool lending RAII `Client` handles.
///
/// A `Client` borrowed from `Pool::get()` or `Pool::try_get()` is automatically
/// returned to the pool when destroyed (or closed).
class Pool {
public:
    Pool(const Pool&) = delete;
    Pool& operator=(const Pool&) = delete;
    Pool(Pool&& other) noexcept;
    Pool& operator=(Pool&& other) noexcept;
    ~Pool() noexcept;

    /// Opens a pool of up to `size` connections using `options`.
    [[nodiscard]] static Pool open(const ClientOptions& options, std::size_t size);

    /// Borrows a client, waiting up to `options.pool_wait` if all connections are busy.
    [[nodiscard]] Client get() const;

    /// Borrows a client immediately if one is idle or capacity remains, else `std::nullopt`.
    [[nodiscard]] std::optional<Client> try_get() const;

    /// Maximum number of connections in the pool.
    [[nodiscard]] std::size_t size() const noexcept;

    /// Number of currently idle connections in the pool.
    [[nodiscard]] std::size_t idle() const noexcept;

    /// Closes the pool and releases idle connections.
    void close() noexcept;

private:
    struct State;
    Pool(void* raw_handle, std::shared_ptr<State> state) noexcept;

    void* handle_{nullptr};
    std::shared_ptr<State> state_;
};

} // namespace kmipkit
