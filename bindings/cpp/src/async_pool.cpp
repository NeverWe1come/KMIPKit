#include "kmipkit/async_pool.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <memory>
#include <mutex>
#include <thread>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

namespace detail {
// Generated in src/generated/operations.cpp:
DestroyResponse from_c(const kmip_destroy_response& c);
} // namespace detail

AsyncPool::AsyncPool(std::shared_ptr<detail::AsyncPoolState> state) noexcept
    : state_(std::move(state)) {}

AsyncPool::AsyncPool(AsyncPool&& other) noexcept = default;

AsyncPool& AsyncPool::operator=(AsyncPool&& other) noexcept {
    AsyncPool taken(std::move(other));
    std::swap(state_, taken.state_);
    return *this;
}

AsyncPool::~AsyncPool() noexcept {
    try {
        close();
    } catch (...) {
        // Destroyed by a function the library calls: `let_go` frees it.
    }
}

#ifdef KMIP_NO_ASYNC

// Without the asynchronous pool in the library, none can be opened: what else is here only
// has to link.

namespace {

[[noreturn]] void throw_no_async() {
    throw LibraryError(
        ErrorKind::Configuration,
        "kmipkit_c was built without asynchronous pool support (KMIP_NO_ASYNC)");
}

} // namespace

AsyncPool AsyncPool::open(const ClientOptions&, std::size_t) { throw_no_async(); }
void AsyncPool::close() {}
bool AsyncPool::is_open() const noexcept { return false; }
Version AsyncPool::version() const { throw_no_async(); }
std::size_t AsyncPool::size() const noexcept { return 0; }
std::size_t AsyncPool::idle() const noexcept { return 0; }
std::size_t AsyncPool::in_flight() const noexcept { return 0; }
void AsyncPool::submit_c(
    std::uint32_t,
    const void*,
    const CallOptions&,
    std::stop_token,
    std::function<void(const void*)>,
    std::function<void(std::exception_ptr)>) const {
    throw_no_async();
}
std::future<Item> AsyncPool::send_raw_c(
    std::uint32_t, const void*, const CallOptions&, std::stop_token) const {
    throw_no_async();
}
void AsyncPool::validate_request_c(std::uint32_t, const void*, const CallOptions&) const {
    throw_no_async();
}
std::string AsyncPool::preview_request_c(
    std::uint32_t, const void*, const CallOptions&) const {
    throw_no_async();
}
std::future<DetectedProfile> AsyncPool::detect_profile(std::stop_token) const {
    throw_no_async();
}
std::future<DestroyResponse> AsyncPool::retire(
    std::string_view, std::optional<Item>, std::optional<spec::State>, std::stop_token) const {
    throw_no_async();
}
Batch AsyncPool::batch() const { throw_no_async(); }
std::future<BatchResults> Batch::send_async(std::stop_token) { throw_no_async(); }

#else

namespace {

/// Frees the state. Not on the library's thread, for which freeing waits: on another.
void let_go(detail::AsyncPoolState* state) {
    if (detail::Inside::of(&detail::kCallback)) {
        std::thread([state] { delete state; }).detach();
    } else {
        delete state;
    }
}

struct Completion {
    std::function<void(const void*)> on_ok;
    std::function<void(std::exception_ptr)> on_err;
};

void completion_trampoline(
    void* user, kmip_status status, const void* response, const kmip_error* err) {
    const std::unique_ptr<Completion> completion(static_cast<Completion*>(user));
    if (status == KMIP_STATUS_OK) {
        completion->on_ok(response);
    } else {
        completion->on_err(detail::make_error_ptr(status, err));
    }
}

void batch_completion_trampoline(
    void* user, kmip_status status, const kmip_batch_results* results, const kmip_error* err) {
    completion_trampoline(user, status, results, err);
}

/// Makes the call of `start(pool, user, &error)`, to which the completion belongs only once
/// it succeeded: whatever fails before is told to `on_err`.
template <typename Start>
void launch(
    const std::shared_ptr<detail::AsyncPoolState>& state,
    const std::stop_token& stop,
    std::function<void(const void*)> on_ok,
    std::function<void(std::exception_ptr)> on_err,
    const Start& start) {
    auto completion =
        std::make_unique<Completion>(Completion{std::move(on_ok), std::move(on_err)});
    try {
        if (stop.stop_requested()) {
            std::rethrow_exception(detail::binding_error(
                ErrorKind::Timeout, "the request was cancelled before it was sent"));
        }
        const detail::Share pool(state);
        if (pool.handle() == nullptr) {
            detail::throw_closed("AsyncPool");
        }
        kmip_error* err = nullptr;
        const kmip_status st = start(pool.handle(), completion.get(), &err);
        if (st != KMIP_STATUS_OK) {
            detail::throw_error(st, err);
        }
    } catch (...) {
        completion->on_err(std::current_exception());
        return;
    }
    (void)completion.release();
}

/// `launch` for a promise of what `parse` makes of the response.
template <typename Response, typename Parse, typename Start>
std::future<Response> launch_future(
    const std::shared_ptr<detail::AsyncPoolState>& state,
    const std::stop_token& stop,
    Parse parse,
    const Start& start) {
    auto promise = std::make_shared<std::promise<Response>>();
    auto future = promise->get_future();
    launch(
        state,
        stop,
        [promise, parse = std::move(parse)](const void* raw) {
            try {
                promise->set_value(parse(raw));
            } catch (...) {
                promise->set_exception(std::current_exception());
            }
        },
        [promise](std::exception_ptr ex) { promise->set_exception(std::move(ex)); },
        start);
    return future;
}

} // namespace

void AsyncPool::close() {
    const auto state = state_;
    if (!state) {
        return;
    }
    if (detail::Inside::of(&detail::kCallback)) {
        detail::throw_inside("AsyncPool");
    }
    const std::lock_guard<std::mutex> freeing(state->freeing);
    state->closing = true;
    kmip_async_pool* pool = nullptr;
    {
        const std::unique_lock<std::shared_mutex> lock(state->mutex);
        pool = std::exchange(state->handle, nullptr);
    }
    // Waits for the answers, without the lock.
    kmip_async_pool_free(pool);
    state->trace = nullptr;
    state->hook = nullptr;
}

bool AsyncPool::is_open() const noexcept {
    return detail::Share(state_).handle() != nullptr;
}

AsyncPool AsyncPool::open(const ClientOptions& options, std::size_t size) {
    check_abi();
    std::shared_ptr<detail::AsyncPoolState> state(new detail::AsyncPoolState, &let_go);
    state->trace = options.trace;
    state->hook = options.request_hook;
    detail::Arena arena;
    kmip_options c_opts = arena.build_options(options, state->trace, state->hook);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_pool_new(&c_opts, size, &state->handle, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return AsyncPool(std::move(state));
}

Version AsyncPool::version() const {
    const detail::Share pool(state_);
    if (pool.handle() == nullptr) {
        detail::throw_closed("AsyncPool");
    }
    return static_cast<Version>(kmip_async_pool_version(pool.handle()));
}

std::size_t AsyncPool::size() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_async_pool_size(pool.handle()) : 0;
}

std::size_t AsyncPool::idle() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_async_pool_idle(pool.handle()) : 0;
}

std::size_t AsyncPool::in_flight() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_async_pool_in_flight(pool.handle()) : 0;
}

void AsyncPool::submit_c(
    std::uint32_t op,
    const void* c_request,
    const CallOptions& call,
    std::stop_token stop,
    std::function<void(const void*)> on_ok,
    std::function<void(std::exception_ptr)> on_err) const {
    detail::Arena arena;
    launch(
        state_,
        stop,
        std::move(on_ok),
        std::move(on_err),
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_send_with(
                pool, op, c_request, arena.call_options(call), &completion_trampoline, user, err);
        });
}

std::future<Item> AsyncPool::send_raw_c(
    std::uint32_t op,
    const void* c_request,
    const CallOptions& call,
    std::stop_token stop) const {
    detail::Arena arena;
    return launch_future<Item>(
        state_,
        stop,
        [](const void* raw) { return detail::get_item(static_cast<const kmip_item*>(raw)); },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_send_raw(
                pool, op, c_request, arena.call_options(call), &completion_trampoline, user, err);
        });
}

void AsyncPool::validate_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) const {
    const detail::Share pool(state_);
    if (pool.handle() == nullptr) {
        detail::throw_closed("AsyncPool");
    }
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_request_validate(
        pool.handle(), op, c_request, arena.call_options(call), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

std::string AsyncPool::preview_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) const {
    const detail::Share pool(state_);
    if (pool.handle() == nullptr) {
        detail::throw_closed("AsyncPool");
    }
    detail::Arena arena;
    char* text = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_request_preview(
        pool.handle(), op, c_request, arena.call_options(call), &text, &err);
    if (st != KMIP_STATUS_OK) {
        if (text != nullptr) {
            kmip_string_free(text);
        }
        detail::throw_error(st, err);
    }
    std::string out = text != nullptr ? std::string(text) : std::string{};
    if (text != nullptr) {
        kmip_string_free(text);
    }
    return out;
}

std::future<DetectedProfile> AsyncPool::detect_profile(std::stop_token stop) const {
    return launch_future<DetectedProfile>(
        state_,
        stop,
        [](const void* raw) {
            return detail::detected_from_c(static_cast<const kmip_detected*>(raw));
        },
        [](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_detect_profile(pool, &completion_trampoline, user, err);
        });
}

std::future<DestroyResponse> AsyncPool::retire(
    std::string_view unique_identifier,
    std::optional<Item> revocation_reason,
    std::optional<spec::State> known_state,
    std::stop_token stop) const {
    const Item effective_reason = revocation_reason.has_value()
        ? std::move(*revocation_reason)
        : Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation);
    detail::Arena arena;
    return launch_future<DestroyResponse>(
        state_,
        stop,
        [](const void* raw) {
            return detail::from_c(
                *static_cast<const kmip_destroy_response*>(raw));
        },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_retire(
                pool,
                arena.c_str(unique_identifier),
                arena.item(effective_reason),
                known_state ? spec::to_raw(*known_state) : 0u,
                &completion_trampoline,
                user,
                err);
        });
}

Batch AsyncPool::batch() const {
    const detail::Share pool(state_);
    if (pool.handle() == nullptr) {
        detail::throw_closed("AsyncPool");
    }
    kmip_batch* b = kmip_async_batch_new(pool.handle());
    if (b == nullptr) {
        throw LibraryError(ErrorKind::Internal, "failed to create async Batch");
    }
    return Batch(b, nullptr, state_);
}

std::future<BatchResults> Batch::send_async(std::stop_token stop) {
    auto* batch = static_cast<kmip_batch*>(require_handle());
    if (async_pool_ == nullptr) {
        throw LibraryError(
            ErrorKind::InvalidArgument,
            "this Batch belongs to a synchronous Client; call send() instead");
    }
    const auto state = async_pool_;
    return launch_future<BatchResults>(
        state,
        stop,
        [extractors = extractors_](const void* raw) { return materialize_c(raw, extractors); },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            const kmip_status st =
                kmip_async_batch_send(pool, batch, &batch_completion_trampoline, user, err);
            if (st == KMIP_STATUS_OK) {
                const Batch sent(std::move(*this)); // frees it: C left it empty
            }
            return st;
        });
}

#endif // KMIP_NO_ASYNC

} // namespace kmipkit
