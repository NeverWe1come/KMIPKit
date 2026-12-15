#include "kmipkit/server_requests.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include <memory>

#include "kmipkit.h"

namespace kmipkit {

namespace detail {
// Generated in src/generated/operations.cpp:
PutRequest from_c(const kmip_put_request& c);
NotifyRequest from_c(const kmip_notify_request& c);
QueryRequest from_c(const kmip_query_request& c);
} // namespace detail

namespace {

constexpr const char* kRedactedHandlerError = "the client failed to handle the request";

struct HandlerContext {
    const Handler* handler;
    // Arena kept alive for the QueryResponse returned to C until callback returns?
    // Wait: kmip_handler.on_query fills `kmip_query_response*` which C reads immediately
    // after on_query returns, so we hold an Arena inside HandlerContext and reset it
    // on each on_query call so buffers stay valid until the next call or serve() end.
    std::unique_ptr<detail::Arena> query_arena;
};

std::uint32_t on_put_trampoline(
    void* user, const kmip_put_request* req, kmip_refusal* refusal) {
    auto* ctx = static_cast<HandlerContext*>(user);
    if (ctx == nullptr || ctx->handler == nullptr || !ctx->handler->on_put) {
        return spec::to_raw(spec::ResultReason::OperationNotSupported);
    }
    try {
        ctx->handler->on_put(detail::from_c(*req));
        return 0u;
    } catch (const Refusal& ref) {
        if (!ref.refusal_message().empty()) {
            kmip_refusal_set_message(refusal, ref.refusal_message().c_str());
        }
        return spec::to_raw(ref.reason());
    } catch (...) {
        kmip_refusal_set_message(refusal, kRedactedHandlerError);
        return spec::to_raw(spec::ResultReason::GeneralFailure);
    }
}

std::uint32_t on_notify_trampoline(
    void* user, const kmip_notify_request* req, kmip_refusal* refusal) {
    auto* ctx = static_cast<HandlerContext*>(user);
    if (ctx == nullptr || ctx->handler == nullptr || !ctx->handler->on_notify) {
        return spec::to_raw(spec::ResultReason::OperationNotSupported);
    }
    try {
        ctx->handler->on_notify(detail::from_c(*req));
        return 0u;
    } catch (const Refusal& ref) {
        if (!ref.refusal_message().empty()) {
            kmip_refusal_set_message(refusal, ref.refusal_message().c_str());
        }
        return spec::to_raw(ref.reason());
    } catch (...) {
        kmip_refusal_set_message(refusal, kRedactedHandlerError);
        return spec::to_raw(spec::ResultReason::GeneralFailure);
    }
}

std::uint32_t on_query_trampoline(
    void* user,
    const kmip_query_request* req,
    std::uint32_t version,
    kmip_query_response* out,
    kmip_refusal* refusal) {
    auto* ctx = static_cast<HandlerContext*>(user);
    if (ctx == nullptr || ctx->handler == nullptr || !ctx->handler->on_query) {
        return spec::to_raw(spec::ResultReason::OperationNotSupported);
    }
    try {
        QueryResponse res = ctx->handler->on_query(
            detail::from_c(*req), static_cast<Version>(version));
        ctx->query_arena = std::make_unique<detail::Arena>();
        auto& a = *ctx->query_arena;
        out->operations = a.u32_list(res.operations);
        out->object_types = a.u32_list(res.object_types);
        out->vendor_identification = a.optional_text(res.vendor_identification);
        out->server_information = a.optional_item(res.server_information);
        out->application_namespaces = a.texts(res.application_namespaces);
        out->extension_information = a.items(res.extension_information);
        out->attestation_types = a.u32_list(res.attestation_types);
        out->rng_parameters = a.items(res.rng_parameters);
        out->profile_information = a.items(res.profile_information);
        out->validation_information = a.items(res.validation_information);
        out->capability_information = a.items(res.capability_information);
        out->client_registration_methods = a.u32_list(res.client_registration_methods);
        out->defaults_information = a.optional_item(res.defaults_information);
        out->protection_storage_masks = a.u32_list(res.protection_storage_masks);
        return 0u;
    } catch (const Refusal& ref) {
        if (!ref.refusal_message().empty()) {
            kmip_refusal_set_message(refusal, ref.refusal_message().c_str());
        }
        return spec::to_raw(ref.reason());
    } catch (...) {
        kmip_refusal_set_message(refusal, kRedactedHandlerError);
        return spec::to_raw(spec::ResultReason::GeneralFailure);
    }
}

void on_message_trampoline(void* user, std::uint32_t op) {
    auto* ctx = static_cast<HandlerContext*>(user);
    if (ctx == nullptr || ctx->handler == nullptr || !ctx->handler->on_message) {
        return;
    }
    try {
        ctx->handler->on_message(static_cast<spec::Operation>(op));
    } catch (...) {
    }
}

kmip_handler make_c_handler(HandlerContext& ctx) {
    kmip_handler c = {};
    c.size = sizeof(c);
    c.user = &ctx;
    if (ctx.handler->on_put) c.on_put = &on_put_trampoline;
    if (ctx.handler->on_notify) c.on_notify = &on_notify_trampoline;
    if (ctx.handler->on_query) c.on_query = &on_query_trampoline;
    if (ctx.handler->on_message) c.on_message = &on_message_trampoline;
    return c;
}

} // namespace

ServeEnd Client::serve(const Handler& handler) {
    std::lock_guard<std::mutex> lock(*mutex_);
    auto* c = static_cast<kmip_client*>(require_handle());
    HandlerContext ctx{&handler, nullptr};
    kmip_handler c_handler = make_c_handler(ctx);
    std::uint32_t end = KMIP_SERVE_END_CLOSED;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_serve(c, &c_handler, &end, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return static_cast<ServeEnd>(end);
}

Connection::Connection(void* raw_handle) noexcept : handle_(raw_handle) {}

Connection::Connection(Connection&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
}

Connection& Connection::operator=(Connection&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        other.handle_ = nullptr;
    }
    return *this;
}

Connection::~Connection() noexcept {
    close();
}

void Connection::close() noexcept {
    if (handle_ != nullptr) {
        kmip_connection_free(static_cast<kmip_connection*>(handle_));
        handle_ = nullptr;
    }
}

std::string Connection::peer() const {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Connection is closed");
    }
    char* text = kmip_connection_peer(static_cast<kmip_connection*>(handle_));
    if (text == nullptr) {
        return {};
    }
    std::string out(text);
    kmip_string_free(text);
    return out;
}

std::vector<std::uint8_t> Connection::peer_certificate() const {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Connection is closed");
    }
    kmip_buffer buf = {};
    buf.size = sizeof(buf);
    kmip_connection_peer_certificate(static_cast<kmip_connection*>(handle_), &buf);
    std::vector<std::uint8_t> out;
    if (buf.data != nullptr && buf.len > 0) {
        out.assign(buf.data, buf.data + buf.len);
    }
    kmip_buffer_free(&buf);
    return out;
}

ServeEnd Connection::serve(const Handler& handler) {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Connection is closed");
    }
    HandlerContext ctx{&handler, nullptr};
    kmip_handler c_handler = make_c_handler(ctx);
    std::uint32_t end = KMIP_SERVE_END_CLOSED;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_connection_serve(static_cast<kmip_connection*>(handle_), &c_handler, &end, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return static_cast<ServeEnd>(end);
}

Listener::Listener(void* raw_handle) noexcept : handle_(raw_handle) {}

Listener::Listener(Listener&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
}

Listener& Listener::operator=(Listener&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        other.handle_ = nullptr;
    }
    return *this;
}

Listener::~Listener() noexcept {
    close();
}

Listener Listener::bind(const ListenerOptions& options) {
    check_abi();
    detail::Arena arena;
    kmip_listener_options c_opts = arena.build_listener_options(options);
    kmip_listener* listener = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_listener_bind(&c_opts, &listener, &err);
    if (st != KMIP_STATUS_OK) {
        if (listener != nullptr) {
            kmip_listener_free(listener);
        }
        detail::throw_error(st, err);
    }
    return Listener(listener);
}

std::uint16_t Listener::port() const noexcept {
    if (handle_ == nullptr) {
        return 0;
    }
    return kmip_listener_port(static_cast<const kmip_listener*>(handle_));
}

Connection Listener::accept() const {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::ListenerClosed, "Listener is closed");
    }
    kmip_connection* conn = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_listener_accept(static_cast<const kmip_listener*>(handle_), &conn, &err);
    if (st != KMIP_STATUS_OK) {
        if (conn != nullptr) {
            kmip_connection_free(conn);
        }
        detail::throw_error(st, err);
    }
    return Connection(conn);
}

void Listener::close() noexcept {
    if (handle_ != nullptr) {
        auto* l = static_cast<kmip_listener*>(handle_);
        handle_ = nullptr;
        kmip_listener_close(l);
        kmip_listener_free(l);
    }
}

RespondResult respond(const Handler& handler, std::span<const std::uint8_t> request_bytes) {
    check_abi();
    HandlerContext ctx{&handler, nullptr};
    kmip_handler c_handler = make_c_handler(ctx);
    kmip_bytes in{request_bytes.data(), request_bytes.size()};
    kmip_buffer out_buf = {};
    out_buf.size = sizeof(out_buf);
    std::uint32_t end = KMIP_SERVE_END_CLOSED;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_respond(&c_handler, in, &out_buf, &end, &err);
    if (st != KMIP_STATUS_OK) {
        kmip_buffer_free(&out_buf);
        detail::throw_error(st, err);
    }
    RespondResult result{};
    if (out_buf.data != nullptr && out_buf.len > 0) {
        result.response.assign(out_buf.data, out_buf.data + out_buf.len);
    }
    result.end = static_cast<ServeEnd>(end);
    kmip_buffer_free(&out_buf);
    return result;
}

} // namespace kmipkit
