#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

#include "kmipkit/errors.hpp"
#include "kmipkit/logs.hpp"
#include "kmipkit/request_hook.hpp"
#include "kmipkit/transport.hpp"

#include "kmipkit.h"

/// The native handles of the binding. Each is in a state shared by the object of the
/// program and by what came from it (a batch, a lent client, a call in progress), so
/// that none is left with a handle another freed.
namespace kmipkit::detail {

/// Marks, while it lives, that this thread is in a call made with `what`: a function
/// the library calls can then be refused what would wait for that very call.
class Inside {
public:
    explicit Inside(const void* what) noexcept : what_(what), before_(top_) { top_ = this; }
    Inside(const Inside&) = delete;
    Inside& operator=(const Inside&) = delete;
    ~Inside() noexcept { top_ = before_; }

    [[nodiscard]] static bool of(const void* what) noexcept {
        for (const Inside* at = top_; at != nullptr; at = at->before_) {
            if (at->what_ == what) {
                return true;
            }
        }
        return false;
    }

private:
    const void* what_;
    const Inside* before_;
    static inline thread_local const Inside* top_ = nullptr;
};

/// What a thread is `Inside` of while the library calls a trace, a request hook or a logger.
inline constexpr char kCallback = 0;

/// The `kmip_trace_function` of every trace: `user` is the `TraceCallback`.
void trace_trampoline(void* user, const kmip_event* ev);

/// The `kmip_request_hook` of every request hook: `user` is the `RequestHook`.
void request_hook_trampoline(
    void* user, const std::uint8_t* message, std::size_t len, kmip_verdict* verdict);

[[noreturn]] inline void throw_closed(const char* what) {
    throw LibraryError(ErrorKind::InvalidArgument, std::string(what) + " is closed");
}

[[noreturn]] inline void throw_inside(const char* what) {
    throw LibraryError(
        ErrorKind::InvalidArgument,
        std::string(what) +
            " is in a call on this thread: a function the library calls (trace, request "
            "hook, transport, handler, logger) cannot use or close what it runs under");
}

struct PoolState;

struct ClientState {
    static constexpr const char* kName = "Client";
    std::mutex mutex;
    std::atomic<kmip_client*> handle{nullptr};
    std::shared_ptr<PoolState> pool; // of a lent client: freed after it
    TraceCallback trace;
    RequestHook hook;
    std::unique_ptr<CustomTransport> transport;

    ~ClientState() noexcept { kmip_client_free(handle); }
};

struct ConnectionState {
    static constexpr const char* kName = "Connection";
    std::mutex mutex;
    std::atomic<kmip_connection*> handle{nullptr};

    ~ConnectionState() noexcept { kmip_connection_free(handle); }
};

/// The use of a client or a connection by one thread; the others wait.
template <typename State>
class Use {
public:
    explicit Use(std::shared_ptr<State> state) : state_(std::move(state)) {
        if (!state_) {
            throw_closed(State::kName);
        }
        if (Inside::of(state_.get())) {
            throw_inside(State::kName);
        }
        lock_ = std::unique_lock(state_->mutex);
        inside_.emplace(state_.get());
    }

    [[nodiscard]] State* operator->() const noexcept { return state_.get(); }

    /// The handle; throws if it is closed.
    [[nodiscard]] auto* handle() const {
        auto* open = state_->handle.load();
        if (open == nullptr) {
            throw_closed(State::kName);
        }
        return open;
    }

private:
    std::shared_ptr<State> state_;
    std::unique_lock<std::mutex> lock_;
    std::optional<Inside> inside_;
};

/// Closes a client, or gives it back to its pool, once the call another thread makes
/// with it ends.
void close_client(const std::shared_ptr<ClientState>& state);

/// What several threads use at once: they share `mutex`, and whoever frees has it alone.
template <typename Handle>
struct SharedState {
    std::shared_mutex mutex;
    /// Set before waiting for `mutex`, so that no new use holds up the closing.
    std::atomic<bool> closing{false};
    Handle* handle{nullptr};
};

struct PoolState : SharedState<kmip_pool> {
    TraceCallback trace;
    RequestHook hook;
    std::mutex lent_mutex;
    std::vector<std::weak_ptr<ClientState>> lent;

    ~PoolState() noexcept { kmip_pool_free(handle); }
};

struct ListenerState : SharedState<kmip_listener> {
    ~ListenerState() noexcept { kmip_listener_free(handle); }
};

#ifndef KMIP_NO_ASYNC
struct AsyncPoolState : SharedState<kmip_async_pool> {
    TraceCallback trace;
    RequestHook hook;
    std::mutex freeing;

    ~AsyncPoolState() noexcept { kmip_async_pool_free(handle); }
};
#else
struct AsyncPoolState {};
#endif

/// The use of a pool or a listener, shared with other threads.
template <typename State>
class Share {
public:
    explicit Share(std::shared_ptr<State> state)
        : state_(std::move(state)), nested_(Inside::of(state_.get())), inside_(state_.get()) {
        if (state_ && !state_->closing) {
            // A callback of a call this thread makes already shares it.
            if (!nested_) {
                lock_ = std::shared_lock(state_->mutex);
            }
            handle_ = state_->handle;
        }
    }

    /// The handle, or null if it is closed.
    [[nodiscard]] auto* handle() const noexcept { return handle_; }

private:
    std::shared_ptr<State> state_;
    bool nested_;
    Inside inside_;
    std::shared_lock<std::shared_mutex> lock_;
    decltype(State::handle) handle_{nullptr};
};

} // namespace kmipkit::detail
