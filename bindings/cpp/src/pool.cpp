#include "kmipkit/pool.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include <mutex>

#include "kmipkit.h"

namespace kmipkit {

struct Pool::State {
    std::mutex trace_mutex;
    TraceCallback trace;

    static void trace_trampoline(void* user, const kmip_event* ev) {
        if (user == nullptr || ev == nullptr) {
            return;
        }
        auto* state = static_cast<State*>(user);
        TraceCallback cb;
        {
            std::lock_guard<std::mutex> lock(state->trace_mutex);
            cb = state->trace;
        }
        if (!cb) {
            return;
        }
        try {
            cb(detail::event_from_c(*ev));
        } catch (...) {
        }
    }
};

Pool::Pool(void* raw_handle, std::shared_ptr<State> state) noexcept
    : handle_(raw_handle), state_(std::move(state)) {}

Pool::Pool(Pool&& other) noexcept
    : handle_(other.handle_), state_(std::move(other.state_)) {
    other.handle_ = nullptr;
}

Pool& Pool::operator=(Pool&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        state_ = std::move(other.state_);
        other.handle_ = nullptr;
    }
    return *this;
}

Pool::~Pool() noexcept {
    close();
}

void Pool::close() noexcept {
    if (handle_ != nullptr) {
        kmip_pool_free(static_cast<kmip_pool*>(handle_));
        handle_ = nullptr;
    }
    state_.reset();
}

Pool Pool::open(const ClientOptions& options, std::size_t size) {
    check_abi();
    auto state = std::make_shared<State>();
    kmip_trace_function trace_fn = nullptr;
    void* trace_user = nullptr;
    if (options.trace) {
        state->trace = options.trace;
        trace_fn = &State::trace_trampoline;
        trace_user = state.get();
    }
    detail::Arena arena;
    kmip_options c_opts = arena.build_options(options, trace_fn, trace_user);
    kmip_pool* pool = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_pool_new(&c_opts, size, &pool, &err);
    if (st != KMIP_STATUS_OK) {
        if (pool != nullptr) {
            kmip_pool_free(pool);
        }
        detail::throw_error(st, err);
    }
    return Pool(pool, std::move(state));
}

Client Pool::get() const {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Pool is closed");
    }
    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_pool_get(static_cast<const kmip_pool*>(handle_), &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    return Client(client, nullptr, true);
}

std::optional<Client> Pool::try_get() const {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Pool is closed");
    }
    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_pool_try_get(static_cast<const kmip_pool*>(handle_), &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    if (client == nullptr) {
        return std::nullopt;
    }
    return Client(client, nullptr, true);
}

std::size_t Pool::size() const noexcept {
    if (handle_ == nullptr) {
        return 0;
    }
    return kmip_pool_size(static_cast<const kmip_pool*>(handle_));
}

std::size_t Pool::idle() const noexcept {
    if (handle_ == nullptr) {
        return 0;
    }
    return kmip_pool_idle(static_cast<const kmip_pool*>(handle_));
}

} // namespace kmipkit
