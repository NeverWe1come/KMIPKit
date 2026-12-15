#include "kmipkit/async_pool.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include <atomic>
#include <memory>
#include <mutex>

#include "kmipkit.h"

namespace kmipkit {

struct AsyncPool::State {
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
    static void batch_completion_trampoline(
        void* user,
        kmip_status status,
        const kmip_batch_results* results,
        const kmip_error* err);
};

namespace {

#ifndef KMIP_NO_ASYNC

struct PendingCompletion {
    std::function<void(const void*)> on_ok;
    std::function<void(std::exception_ptr)> on_err;
    std::atomic<bool> completed{false};
};

void completion_trampoline(
    void* user, kmip_status status, const void* response, const kmip_error* err) {
    std::unique_ptr<PendingCompletion> ctx(static_cast<PendingCompletion*>(user));
    if (!ctx || ctx->completed.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    if (status == KMIP_STATUS_OK) {
        ctx->on_ok(response);
    } else {
        ctx->on_err(detail::make_error_ptr(status, err));
    }
}

struct PendingBatchCompletion {
    std::promise<BatchResults> promise;
    std::vector<Batch::Extractor> extractors;
};

#endif // KMIP_NO_ASYNC

} // namespace

#ifndef KMIP_NO_ASYNC
void AsyncPool::State::batch_completion_trampoline(
    void* user,
    kmip_status status,
    const kmip_batch_results* results,
    const kmip_error* err) {
    std::unique_ptr<PendingBatchCompletion> ctx(static_cast<PendingBatchCompletion*>(user));
    if (!ctx) {
        return;
    }
    if (status == KMIP_STATUS_OK) {
        try {
            ctx->promise.set_value(Batch::materialize_c(results, ctx->extractors));
        } catch (...) {
            ctx->promise.set_exception(std::current_exception());
        }
    } else {
        ctx->promise.set_exception(detail::make_error_ptr(status, err));
    }
}
#endif

AsyncPool::AsyncPool(void* raw_handle, std::shared_ptr<State> state) noexcept
    : handle_(raw_handle), state_(std::move(state)) {}

AsyncPool::AsyncPool(AsyncPool&& other) noexcept
    : handle_(other.handle_), state_(std::move(other.state_)) {
    other.handle_ = nullptr;
}

AsyncPool& AsyncPool::operator=(AsyncPool&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        state_ = std::move(other.state_);
        other.handle_ = nullptr;
    }
    return *this;
}

AsyncPool::~AsyncPool() noexcept {
    close();
}

void AsyncPool::close() noexcept {
#ifndef KMIP_NO_ASYNC
    if (handle_ != nullptr) {
        kmip_async_pool_free(static_cast<kmip_async_pool*>(handle_));
        handle_ = nullptr;
    }
#endif
    state_.reset();
}

void* AsyncPool::require_handle() const {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "AsyncPool is closed");
    }
    return handle_;
}

AsyncPool AsyncPool::open(const ClientOptions& options, std::size_t size) {
    check_abi();
#ifdef KMIP_NO_ASYNC
    (void)options;
    (void)size;
    throw LibraryError(
        ErrorKind::Configuration,
        "kmipkit_c was built without asynchronous pool support (KMIP_NO_ASYNC)");
#else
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
    kmip_async_pool* pool = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_pool_new(&c_opts, size, &pool, &err);
    if (st != KMIP_STATUS_OK) {
        if (pool != nullptr) {
            kmip_async_pool_free(pool);
        }
        detail::throw_error(st, err);
    }
    return AsyncPool(pool, std::move(state));
#endif
}

Version AsyncPool::version() const {
#ifdef KMIP_NO_ASYNC
    throw LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support");
#else
    auto* p = static_cast<const kmip_async_pool*>(require_handle());
    return static_cast<Version>(kmip_async_pool_version(p));
#endif
}

std::size_t AsyncPool::size() const noexcept {
#ifdef KMIP_NO_ASYNC
    return 0;
#else
    if (handle_ == nullptr) return 0;
    return kmip_async_pool_size(static_cast<const kmip_async_pool*>(handle_));
#endif
}

std::size_t AsyncPool::idle() const noexcept {
#ifdef KMIP_NO_ASYNC
    return 0;
#else
    if (handle_ == nullptr) return 0;
    return kmip_async_pool_idle(static_cast<const kmip_async_pool*>(handle_));
#endif
}

std::size_t AsyncPool::in_flight() const noexcept {
#ifdef KMIP_NO_ASYNC
    return 0;
#else
    if (handle_ == nullptr) return 0;
    return kmip_async_pool_in_flight(static_cast<const kmip_async_pool*>(handle_));
#endif
}

void AsyncPool::submit_c(
    std::uint32_t op,
    const void* c_request,
    const CallOptions& call,
    std::stop_token stop,
    std::function<void(const void*)> on_ok,
    std::function<void(std::exception_ptr)> on_err) const {
#ifdef KMIP_NO_ASYNC
    (void)op;
    (void)c_request;
    (void)call;
    (void)stop;
    (void)on_ok;
    on_err(std::make_exception_ptr(
        LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support")));
#else
    if (stop.stop_requested()) {
        on_err(std::make_exception_ptr(
            LibraryError(ErrorKind::Timeout, "async operation cancelled before submission")));
        return;
    }
    auto* pool = static_cast<const kmip_async_pool*>(handle_);
    if (pool == nullptr) {
        on_err(std::make_exception_ptr(
            LibraryError(ErrorKind::InvalidArgument, "AsyncPool is closed")));
        return;
    }
    detail::Arena arena;
    auto ctx = std::make_unique<PendingCompletion>();
    ctx->on_ok = std::move(on_ok);
    ctx->on_err = std::move(on_err);
    PendingCompletion* raw_ctx = ctx.release();

    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_send_with(
        pool, op, c_request, arena.call_options(call), &completion_trampoline, raw_ctx, &err);
    if (st != KMIP_STATUS_OK) {
        std::unique_ptr<PendingCompletion> reclaimed(raw_ctx);
        auto ex = detail::make_error_ptr(st, err);
        if (err != nullptr) {
            kmip_error_free(err);
        }
        reclaimed->on_err(std::move(ex));
    }
#endif
}

std::future<Item> AsyncPool::send_raw_c(
    std::uint32_t op,
    const void* c_request,
    const CallOptions& call,
    std::stop_token stop) const {
    auto promise = std::make_shared<std::promise<Item>>();
    auto future = promise->get_future();
#ifdef KMIP_NO_ASYNC
    (void)op;
    (void)c_request;
    (void)call;
    (void)stop;
    promise->set_exception(std::make_exception_ptr(
        LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support")));
    return future;
#else
    if (stop.stop_requested()) {
        promise->set_exception(std::make_exception_ptr(
            LibraryError(ErrorKind::Timeout, "async operation cancelled before submission")));
        return future;
    }
    auto* pool = static_cast<const kmip_async_pool*>(handle_);
    if (pool == nullptr) {
        promise->set_exception(std::make_exception_ptr(
            LibraryError(ErrorKind::InvalidArgument, "AsyncPool is closed")));
        return future;
    }
    detail::Arena arena;
    auto ctx = std::make_unique<PendingCompletion>();
    ctx->on_ok = [promise](const void* raw) {
        try {
            promise->set_value(detail::get_item(static_cast<const kmip_item*>(raw)));
        } catch (...) {
            promise->set_exception(std::current_exception());
        }
    };
    ctx->on_err = [promise](std::exception_ptr ex) { promise->set_exception(std::move(ex)); };
    PendingCompletion* raw_ctx = ctx.release();

    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_send_raw(
        pool, op, c_request, arena.call_options(call), &completion_trampoline, raw_ctx, &err);
    if (st != KMIP_STATUS_OK) {
        std::unique_ptr<PendingCompletion> reclaimed(raw_ctx);
        auto ex = detail::make_error_ptr(st, err);
        if (err != nullptr) {
            kmip_error_free(err);
        }
        reclaimed->on_err(std::move(ex));
    }
    return future;
#endif
}

void AsyncPool::validate_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) const {
#ifdef KMIP_NO_ASYNC
    (void)op;
    (void)c_request;
    (void)call;
    throw LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support");
#else
    auto* pool = static_cast<const kmip_async_pool*>(require_handle());
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_async_request_validate(pool, op, c_request, arena.call_options(call), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
#endif
}

std::string AsyncPool::preview_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) const {
#ifdef KMIP_NO_ASYNC
    (void)op;
    (void)c_request;
    (void)call;
    throw LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support");
#else
    auto* pool = static_cast<const kmip_async_pool*>(require_handle());
    detail::Arena arena;
    char* text = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_async_request_preview(pool, op, c_request, arena.call_options(call), &text, &err);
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
#endif
}

std::future<DetectedProfile> AsyncPool::detect_profile(std::stop_token stop) const {
    auto promise = std::make_shared<std::promise<DetectedProfile>>();
    auto future = promise->get_future();
#ifdef KMIP_NO_ASYNC
    (void)stop;
    promise->set_exception(std::make_exception_ptr(
        LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support")));
    return future;
#else
    if (stop.stop_requested()) {
        promise->set_exception(std::make_exception_ptr(
            LibraryError(ErrorKind::Timeout, "async operation cancelled before submission")));
        return future;
    }
    auto* pool = static_cast<const kmip_async_pool*>(handle_);
    if (pool == nullptr) {
        promise->set_exception(std::make_exception_ptr(
            LibraryError(ErrorKind::InvalidArgument, "AsyncPool is closed")));
        return future;
    }
    auto ctx = std::make_unique<PendingCompletion>();
    ctx->on_ok = [promise](const void* raw) {
        try {
            promise->set_value(detail::detected_from_c(static_cast<const kmip_detected*>(raw)));
        } catch (...) {
            promise->set_exception(std::current_exception());
        }
    };
    ctx->on_err = [promise](std::exception_ptr ex) { promise->set_exception(std::move(ex)); };
    PendingCompletion* raw_ctx = ctx.release();

    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_detect_profile(pool, &completion_trampoline, raw_ctx, &err);
    if (st != KMIP_STATUS_OK) {
        std::unique_ptr<PendingCompletion> reclaimed(raw_ctx);
        auto ex = detail::make_error_ptr(st, err);
        if (err != nullptr) {
            kmip_error_free(err);
        }
        reclaimed->on_err(std::move(ex));
    }
    return future;
#endif
}

std::future<DestroyResponse> AsyncPool::retire(
    std::string_view unique_identifier,
    std::optional<Item> revocation_reason,
    std::optional<spec::State> known_state,
    std::stop_token stop) const {
    auto promise = std::make_shared<std::promise<DestroyResponse>>();
    auto future = promise->get_future();
#ifdef KMIP_NO_ASYNC
    (void)unique_identifier;
    (void)revocation_reason;
    (void)known_state;
    (void)stop;
    promise->set_exception(std::make_exception_ptr(
        LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support")));
    return future;
#else
    if (stop.stop_requested()) {
        promise->set_exception(std::make_exception_ptr(
            LibraryError(ErrorKind::Timeout, "async operation cancelled before submission")));
        return future;
    }
    auto* pool = static_cast<const kmip_async_pool*>(handle_);
    if (pool == nullptr) {
        promise->set_exception(std::make_exception_ptr(
            LibraryError(ErrorKind::InvalidArgument, "AsyncPool is closed")));
        return future;
    }
    detail::Arena arena;
    auto ctx = std::make_unique<PendingCompletion>();
    ctx->on_ok = [promise](const void* raw) {
        try {
            const auto& c_res = *static_cast<const kmip_destroy_response*>(raw);
            DestroyResponse out{};
            out.unique_identifier = detail::get_id(c_res.unique_identifier);
            out.info = detail::get_response_info(
                c_res.raw_ttlv,
                c_res.raw_json,
                c_res.raw_xml,
                c_res.extensions,
                c_res.unread_attributes);
            promise->set_value(std::move(out));
        } catch (...) {
            promise->set_exception(std::current_exception());
        }
    };
    ctx->on_err = [promise](std::exception_ptr ex) { promise->set_exception(std::move(ex)); };
    PendingCompletion* raw_ctx = ctx.release();

    Item effective_reason = revocation_reason.has_value()
        ? std::move(*revocation_reason)
        : Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_retire(
        pool,
        arena.c_str(unique_identifier),
        arena.item(effective_reason),
        known_state ? spec::to_raw(*known_state) : 0u,
        &completion_trampoline,
        raw_ctx,
        &err);
    if (st != KMIP_STATUS_OK) {
        std::unique_ptr<PendingCompletion> reclaimed(raw_ctx);
        auto ex = detail::make_error_ptr(st, err);
        if (err != nullptr) {
            kmip_error_free(err);
        }
        reclaimed->on_err(std::move(ex));
    }
    return future;
#endif
}

Batch AsyncPool::batch() const {
#ifdef KMIP_NO_ASYNC
    throw LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support");
#else
    auto* pool = static_cast<const kmip_async_pool*>(require_handle());
    kmip_batch* b = kmip_async_batch_new(pool);
    if (b == nullptr) {
        throw LibraryError(ErrorKind::Internal, "failed to create async Batch");
    }
    return Batch(b, nullptr, this);
#endif
}

std::future<BatchResults> AsyncPool::send_batch_c(
    void* raw_batch, std::vector<Batch::Extractor> extractors, std::stop_token stop) const {
    auto ctx = std::make_unique<PendingBatchCompletion>();
    ctx->extractors = std::move(extractors);
    auto future = ctx->promise.get_future();
#ifdef KMIP_NO_ASYNC
    (void)stop;
    kmip_batch_free(static_cast<kmip_batch*>(raw_batch));
    ctx->promise.set_exception(std::make_exception_ptr(
        LibraryError(ErrorKind::Configuration, "kmipkit_c has no async pool support")));
    return future;
#else
    if (stop.stop_requested()) {
        kmip_batch_free(static_cast<kmip_batch*>(raw_batch));
        ctx->promise.set_exception(std::make_exception_ptr(
            LibraryError(ErrorKind::Timeout, "async batch cancelled before submission")));
        return future;
    }
    auto* pool = static_cast<const kmip_async_pool*>(handle_);
    if (pool == nullptr) {
        kmip_batch_free(static_cast<kmip_batch*>(raw_batch));
        ctx->promise.set_exception(std::make_exception_ptr(
            LibraryError(ErrorKind::InvalidArgument, "AsyncPool is closed")));
        return future;
    }
    PendingBatchCompletion* raw_ctx = ctx.release();
    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_batch_send(
        pool,
        static_cast<kmip_batch*>(raw_batch),
        &State::batch_completion_trampoline,
        raw_ctx,
        &err);
    if (st != KMIP_STATUS_OK) {
        std::unique_ptr<PendingBatchCompletion> reclaimed(raw_ctx);
        auto ex = detail::make_error_ptr(st, err);
        if (err != nullptr) {
            kmip_error_free(err);
        }
        reclaimed->promise.set_exception(std::move(ex));
    }
    return future;
#endif
}

} // namespace kmipkit
