#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <cstring>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

namespace detail {
// Generated in src/generated/operations.cpp:
DestroyResponse from_c(const kmip_destroy_response& c);
} // namespace detail

namespace {

void transport_exchange_trampoline(
    void* user, const std::uint8_t* data, std::size_t len, kmip_reply* reply) {
    auto* transport = static_cast<CustomTransport*>(user);
    try {
        auto response = transport->exchange(std::span<const std::uint8_t>(data, len));
        kmip_reply_set(reply, response.data(), response.size());
        secure_erase(response);
    } catch (const std::exception& ex) {
        kmip_reply_fail(reply, ex.what());
    } catch (...) {
        kmip_reply_fail(reply, "custom transport threw an unknown exception");
    }
}

void transport_close_trampoline(void* user) {
    static_cast<CustomTransport*>(user)->close();
}

} // namespace

void detail::close_client(const std::shared_ptr<ClientState>& state) {
    if (!state) {
        return;
    }
    const Use client(state);
    kmip_client_free(client->handle.exchange(nullptr));
    client->trace = nullptr;
    client->hook = nullptr;
    client->transport.reset();
    client->pool.reset();
}

Client::Client(std::shared_ptr<detail::ClientState> state) noexcept : state_(std::move(state)) {}

Client::Client(Client&& other) noexcept = default;

Client& Client::operator=(Client&& other) noexcept {
    Client taken(std::move(other));
    std::swap(state_, taken.state_);
    return *this;
}

Client::~Client() noexcept {
    try {
        close();
    } catch (...) {
        // Destroyed by a function its own call runs: that call frees it when it ends.
    }
}

void Client::close() {
    detail::close_client(state_);
}

bool Client::is_open() const noexcept {
    return state_ && state_->handle != nullptr;
}

Client Client::connect(const ClientOptions& options) {
    check_abi();
    auto state = std::make_shared<detail::ClientState>();
    state->trace = options.trace;
    state->hook = options.request_hook;
    detail::Arena arena;
    kmip_options c_opts = arena.build_options(options, state->trace, state->hook);
    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_connect(&c_opts, &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    state->handle = client;
    return Client(std::move(state));
}

Client Client::over(std::unique_ptr<CustomTransport> transport, std::optional<Version> version) {
    check_abi();
    if (!transport) {
        throw LibraryError(ErrorKind::InvalidArgument, "CustomTransport must not be null");
    }
    auto state = std::make_shared<detail::ClientState>();
    state->transport = std::move(transport);

    kmip_transport c_transport = {};
    c_transport.size = sizeof(c_transport);
    c_transport.user = state->transport.get();
    c_transport.exchange = &transport_exchange_trampoline;
    c_transport.close = &transport_close_trampoline;

    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_over(
        &c_transport, version ? static_cast<std::uint32_t>(*version) : 0u, &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    state->handle = client;
    return Client(std::move(state));
}

Version Client::version() const {
    const detail::Use use(state_);
    auto* c = use.handle();
    return static_cast<Version>(kmip_client_version(c));
}

Secret Client::key_bytes(const Item& object) const {
    return Structures::key_bytes(object, version());
}

Item Client::unique_identifier(Tag tag, std::string_view text) const {
    detail::Arena arena;
    return detail::owned_item(
        kmip_item_unique_identifier(
            spec::to_raw(tag), arena.c_str(text), static_cast<std::uint32_t>(version())),
        "the identifier");
}

Settings Client::settings() const {
    const detail::Use use(state_);
    auto* c = use.handle();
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
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_set_settings(c, arena.settings(s), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Client::set_unreadable_attributes(UnreadableAttributes mode) {
    const detail::Use use(state_);
    auto* c = use.handle();
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_client_set_unreadable_attributes(c, static_cast<std::uint32_t>(mode), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Client::set_trace(TraceCallback callback) {
    const detail::Use use(state_);
    auto* c = use.handle();
    use->trace = std::move(callback);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_set_trace(
        c, use->trace ? &detail::trace_trampoline : nullptr, &use->trace, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Client::set_request_hook(RequestHook hook) {
    const detail::Use use(state_);
    auto* c = use.handle();
    use->hook = std::move(hook);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_set_request_hook(
        c, use->hook ? &detail::request_hook_trampoline : nullptr, &use->hook, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

std::optional<TlsDetails> Client::tls_details() const {
    const detail::Use use(state_);
    auto* c = use.handle();
    const auto text_of = [c](std::uint32_t which) -> std::optional<std::string> {
        const std::unique_ptr<char, decltype(&kmip_string_free)> text(
            kmip_client_copy_tls_detail(c, which), &kmip_string_free);
        return text ? std::optional<std::string>(text.get()) : std::nullopt;
    };
    auto version = text_of(KMIP_TLS_DETAIL_VERSION);
    if (!version) {
        return std::nullopt;
    }
    return TlsDetails{
        std::move(*version),
        text_of(KMIP_TLS_DETAIL_CIPHER_SUITE),
        text_of(KMIP_TLS_DETAIL_GROUP)};
}

void Client::add_credential(const Item& credential) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_add_credential(c, arena.item(credential), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

bool Client::remove_credential(const Item& credential) {
    const detail::Use use(state_);
    auto* c = use.handle();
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
    const detail::Use use(state_);
    auto* c = use.handle();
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
    const detail::Use use(state_);
    auto* c = use.handle();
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
    const detail::Use use(state_);
    auto* c = use.handle();
    kmip_batch* b = kmip_batch_new(c);
    if (b == nullptr) {
        throw LibraryError(ErrorKind::Internal, "failed to create Batch");
    }
    return Batch(b, state_, nullptr);
}

DestroyResponse Client::retire(
    std::string_view unique_identifier,
    std::optional<Item> revocation_reason,
    std::optional<spec::State> known_state) {
    const detail::Use use(state_);
    auto* c = use.handle();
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
    return detail::from_c(c_res);
}

void Client::send_c(
    std::uint32_t op, const void* c_request, void* c_response, const CallOptions& call) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_send_with(c, op, c_request, arena.call_options(call), c_response, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

Item Client::send_raw_c(std::uint32_t op, const void* c_request, const CallOptions& call) {
    const detail::Use use(state_);
    auto* c = use.handle();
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
    const detail::Use use(state_);
    auto* c = use.handle();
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
    const detail::Use use(state_);
    auto* c = use.handle();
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
