#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include <cstring>
#include <mutex>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

struct Client::State {
    std::mutex trace_mutex;
    TraceCallback trace;
    std::unique_ptr<CustomTransport> transport;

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
            // Never allow C++ exceptions to unwind across C callbacks.
        }
    }

    static void transport_exchange_trampoline(
        void* user, const std::uint8_t* data, std::size_t len, kmip_reply* reply) {
        auto* state = static_cast<State*>(user);
        if (state == nullptr || !state->transport) {
            kmip_reply_fail(reply, "custom transport is not available");
            return;
        }
        try {
            auto response = state->transport->exchange(std::span<const std::uint8_t>(data, len));
            kmip_reply_set(reply, response.data(), response.size());
        } catch (const std::exception& ex) {
            kmip_reply_fail(reply, ex.what());
        } catch (...) {
            kmip_reply_fail(reply, "custom transport threw an unknown exception");
        }
    }

    static void transport_close_trampoline(void* user) {
        auto* state = static_cast<State*>(user);
        if (state != nullptr && state->transport) {
            state->transport->close();
        }
    }
};

Client::Client(void* raw_handle, std::shared_ptr<State> state, bool pooled) noexcept
    : handle_(raw_handle),
      pooled_(pooled),
      state_(std::move(state)),
      mutex_(std::make_unique<std::mutex>()) {}

Client::Client(Client&& other) noexcept
    : handle_(other.handle_),
      pooled_(other.pooled_),
      state_(std::move(other.state_)),
      mutex_(std::move(other.mutex_)) {
    other.handle_ = nullptr;
    other.pooled_ = false;
}

Client& Client::operator=(Client&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        pooled_ = other.pooled_;
        state_ = std::move(other.state_);
        mutex_ = std::move(other.mutex_);
        other.handle_ = nullptr;
        other.pooled_ = false;
    }
    return *this;
}

Client::~Client() noexcept {
    close();
}

void Client::close() noexcept {
    if (handle_ == nullptr) {
        return;
    }
    if (mutex_) {
        std::lock_guard<std::mutex> lock(*mutex_);
        if (handle_ != nullptr) {
            kmip_client_free(static_cast<kmip_client*>(handle_));
            handle_ = nullptr;
        }
    } else {
        kmip_client_free(static_cast<kmip_client*>(handle_));
        handle_ = nullptr;
    }
    state_.reset();
}

void* Client::require_handle() const {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Client is closed");
    }
    return handle_;
}

Client Client::connect(const ClientOptions& options) {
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
    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_connect(&c_opts, &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    return Client(client, std::move(state), false);
}

Client Client::over(std::unique_ptr<CustomTransport> transport, Version version) {
    check_abi();
    if (!transport) {
        throw LibraryError(ErrorKind::InvalidArgument, "CustomTransport must not be null");
    }
    auto state = std::make_shared<State>();
    state->transport = std::move(transport);

    kmip_transport c_transport = {};
    c_transport.size = sizeof(c_transport);
    c_transport.user = state.get();
    c_transport.exchange = &State::transport_exchange_trampoline;
    c_transport.close = &State::transport_close_trampoline;

    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_client_over(&c_transport, static_cast<std::uint32_t>(version), &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    return Client(client, std::move(state), false);
}

Version Client::version() const {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    return static_cast<Version>(kmip_client_version(c));
}

Settings Client::settings() const {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    kmip_settings cs = {};
    cs.size = sizeof(cs);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_settings(c, &cs, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_settings(cs);
}

void Client::set_settings(const Settings& s) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_set_settings(c, arena.settings(s), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Client::set_unreadable_attributes(UnreadableAttributes mode) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_client_set_unreadable_attributes(c, static_cast<std::uint32_t>(mode), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Client::set_trace(TraceCallback callback) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    if (!state_) {
        state_ = std::make_shared<State>();
    }
    kmip_error* err = nullptr;
    kmip_status st = KMIP_STATUS_OK;
    if (callback) {
        {
            std::lock_guard<std::mutex> tlock(state_->trace_mutex);
            state_->trace = std::move(callback);
        }
        st = kmip_client_set_trace(c, &State::trace_trampoline, state_.get(), &err);
    } else {
        st = kmip_client_set_trace(c, nullptr, nullptr, &err);
        std::lock_guard<std::mutex> tlock(state_->trace_mutex);
        state_->trace = {};
    }
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Client::add_credential(const Item& credential) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_add_credential(c, arena.item(credential), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

bool Client::remove_credential(const Item& credential) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    bool removed = false;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_client_remove_credential(c, arena.item(credential), &removed, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return removed;
}

void Client::add_vendor(const Vendor& vendor) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    kmip_vendor cv = {};
    cv.size = sizeof(cv);
    cv.product = arena.c_str(vendor.product);
    cv.versioned = vendor.versioned;
    cv.major = vendor.major;
    cv.minor = vendor.minor;
    cv.patch = vendor.patch;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_add_vendor(c, &cv, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

DetectedProfile Client::detect_profile() {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    kmip_detected* detected = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_detect(c, &detected, &err);
    if (st != KMIP_STATUS_OK) {
        if (detected != nullptr) {
            kmip_detected_free(detected);
        }
        detail::throw_error(st, err);
    }
    DetectedProfile out = detail::detected_from_c(detected);
    kmip_detected_free(detected);
    return out;
}

Batch Client::batch() {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    kmip_batch* b = kmip_batch_new(c);
    if (b == nullptr) {
        throw LibraryError(ErrorKind::Internal, "failed to create Batch");
    }
    return Batch(b, this, nullptr);
}

DestroyResponse Client::retire(
    std::string_view unique_identifier,
    std::optional<Item> revocation_reason,
    std::optional<spec::State> known_state) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    kmip_destroy_response c_res = {};
    c_res.size = sizeof(c_res);
    detail::ResponseGuard guard(&c_res);
    kmip_error* err = nullptr;
    Item effective_reason = revocation_reason.has_value()
        ? std::move(*revocation_reason)
        : Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation);
    const kmip_status st = kmip_retire(
        c,
        arena.c_str(unique_identifier),
        arena.item(effective_reason),
        known_state ? spec::to_raw(*known_state) : 0u,
        &c_res,
        &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    DestroyResponse out{};
    out.unique_identifier = detail::get_id(c_res.unique_identifier);
    out.info = detail::get_response_info(
        c_res.raw_ttlv,
        c_res.raw_json,
        c_res.raw_xml,
        c_res.extensions,
        c_res.unread_attributes);
    return out;
}

void Client::send_c(
    std::uint32_t op, const void* c_request, void* c_response, const CallOptions& call) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_send_with(c, op, c_request, arena.call_options(call), c_response, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

Item Client::send_raw_c(std::uint32_t op, const void* c_request, const CallOptions& call) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    kmip_item* raw_item = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_send_raw(c, op, c_request, arena.call_options(call), &raw_item, &err);
    if (st != KMIP_STATUS_OK) {
        if (raw_item != nullptr) {
            kmip_item_free(raw_item);
        }
        detail::throw_error(st, err);
    }
    Item out = detail::get_item(raw_item);
    kmip_item_free(raw_item);
    return out;
}

void Client::validate_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_request_validate(c, op, c_request, arena.call_options(call), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

std::string Client::preview_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    detail::Arena arena;
    char* text = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_request_preview(c, op, c_request, arena.call_options(call), &text, &err);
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

} // namespace kmipkit
