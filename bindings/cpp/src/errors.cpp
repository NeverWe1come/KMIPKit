#include "kmipkit/errors.hpp"
#include "detail/convert.hpp"

#include <cctype>
#include <string>

#include "kmipkit.h"

namespace kmipkit {

namespace {

std::string format_what(const Error::Fields& f) {
    std::string out = f.message;
    if (!f.hint.empty()) {
        if (!out.empty()) {
            out += " (hint: ";
            out += f.hint;
            out += ')';
        } else {
            out = f.hint;
        }
    }
    return out;
}

bool is_ident_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

} // namespace

Error::Error(Fields fields)
    : std::runtime_error(format_what(fields)), fields_(std::move(fields)) {}

namespace {

Error::Fields make_library_fields(ErrorKind kind, const std::string& message, std::string hint) {
    Error::Fields f{};
    f.kind = kind;
    f.origin = ErrorOrigin::Library;
    f.message = "KMIPKit: " + message; // As every message of the library.
    f.hint = std::move(hint);
    f.nothing_was_sent = kind == ErrorKind::InvalidArgument || kind == ErrorKind::ListenerClosed;
    return f;
}

} // namespace

LibraryError::LibraryError(ErrorKind kind, const std::string& message, std::string hint)
    : Error(make_library_fields(kind, message, std::move(hint))) {}

namespace detail {

std::string translate_c_names(std::string_view text) {
    if (text.empty()) {
        return {};
    }
    const auto table = generated_c_names();
    std::string out(text);
    for (const auto& entry : table) {
        const std::string_view needle(entry.c_name);
        const std::string_view repl(entry.cpp_name);
        if (needle.empty() || needle == repl) {
            continue;
        }
        std::size_t pos = 0;
        while ((pos = out.find(needle, pos)) != std::string::npos) {
            const bool left_ok = (pos == 0) || !is_ident_char(out[pos - 1]);
            const std::size_t end = pos + needle.size();
            const bool right_ok = (end == out.size()) || !is_ident_char(out[end]);
            if (left_ok && right_ok) {
                out.replace(pos, needle.size(), repl);
                pos += repl.size();
            } else {
                pos = end;
            }
        }
    }
    return out;
}

namespace {

Error::Fields build_error_fields(kmip_status status, const kmip_error* err) {
    Error::Fields fields{};
    fields.kind = static_cast<ErrorKind>(err != nullptr ? kmip_error_status(err) : status);
    const std::uint32_t raw_origin =
        err != nullptr ? kmip_error_origin(err) : kmip_status_origin(status);
    fields.origin = raw_origin == KMIP_ORIGIN_SERVER ? ErrorOrigin::Server : ErrorOrigin::Library;

    if (err != nullptr) {
        if (const char* msg = kmip_error_message(err); msg != nullptr) {
            // A server's is as it is: the names in it, if any, are its own words.
            fields.message =
                fields.origin == ErrorOrigin::Server ? std::string(msg) : translate_c_names(msg);
        }
        if (const char* det = kmip_error_detail(err); det != nullptr) {
            fields.detail = det;
        }
        if (const char* h = kmip_error_hint(err); h != nullptr) {
            fields.hint = translate_c_names(h);
        }
        if (const std::uint32_t rs = kmip_error_result_status(err); rs != 0u) {
            fields.result_status = static_cast<spec::ResultStatus>(rs);
        }
        if (const std::uint32_t rr = kmip_error_result_reason(err); rr != 0u) {
            fields.result_reason = static_cast<spec::ResultReason>(rr);
        }
        if (const char* rm = kmip_error_result_message(err); rm != nullptr) {
            fields.result_message = rm;
        }
        fields.correlation_value = get_bytes(kmip_error_correlation_value(err));
        fields.nothing_was_sent = kmip_error_nothing_was_sent(err);
        fields.connection_failure = kmip_error_is_connection_failure(err);
        fields.not_in_version = kmip_error_is_not_in_version(err);

        const kmip_bytes unread = kmip_error_unread_answer(err);
        const std::size_t orig_len = kmip_error_unread_answer_length(err);
        if (unread.data != nullptr || orig_len > 0) {
            const char* unread_txt = kmip_error_unread_answer_text(err);
            fields.unread_answer.emplace(
                std::span(unread.data, unread.data != nullptr ? unread.len : 0),
                orig_len,
                static_cast<Encoding>(kmip_error_unread_answer_encoding(err)),
                unread_txt != nullptr ? std::string_view(unread_txt) : std::string_view{});
        }
    }

    if (fields.message.empty()) {
        const char* sname = kmip_status_name(static_cast<kmip_status>(fields.kind));
        fields.message = sname != nullptr ? std::string(sname) : "KMIPKit error";
    }
    return fields;
}

[[noreturn]] void throw_fields(Error::Fields fields) {
    switch (fields.kind) {
    case ErrorKind::Configuration: throw ConfigurationError(std::move(fields));
    case ErrorKind::Connection: throw ConnectionError(std::move(fields));
    case ErrorKind::Timeout: throw TimeoutError(std::move(fields));
    case ErrorKind::Tls: throw TlsError(std::move(fields));
    case ErrorKind::Http: throw HttpError(std::move(fields));
    case ErrorKind::InvalidRequest: throw InvalidRequestError(std::move(fields));
    case ErrorKind::InvalidResponse: throw InvalidResponseError(std::move(fields));
    case ErrorKind::Server: throw ServerError(std::move(fields));
    case ErrorKind::Pending: throw PendingError(std::move(fields));
    case ErrorKind::NotPerformed: throw NotPerformedError(std::move(fields));
    case ErrorKind::PoolTimeout: throw PoolTimeoutError(std::move(fields));
    case ErrorKind::NoCommonVersion: throw NoCommonVersionError(std::move(fields));
    case ErrorKind::ListenerClosed: throw ListenerClosedError(std::move(fields));
    case ErrorKind::Refused: throw RefusedError(std::move(fields));
    case ErrorKind::Integrity: throw IntegrityError(std::move(fields));
    case ErrorKind::InvalidArgument: throw InvalidArgumentError(std::move(fields));
    case ErrorKind::Internal:
    case ErrorKind::Ok:
    default: throw InternalError(std::move(fields));
    }
}

} // namespace

[[noreturn]] void throw_error(kmip_status status, kmip_error* err) {
    const Owned<kmip_error, kmip_error_free> owned(err);
    throw_fields(build_error_fields(status, err));
}

std::exception_ptr make_error_ptr(kmip_status status, const kmip_error* err) {
    try {
        throw_fields(build_error_fields(status, err));
    } catch (...) {
        return std::current_exception();
    }
}

void throw_argument(const std::string& message) {
    throw_fields(make_library_fields(ErrorKind::InvalidArgument, message, {}));
}

std::exception_ptr binding_error(ErrorKind kind, const std::string& message, std::string hint) {
    try {
        throw_fields(make_library_fields(kind, message, std::move(hint)));
    } catch (...) {
        return std::current_exception();
    }
}

std::exception_ptr cancelled_error() {
    try {
        auto fields = make_library_fields(
            ErrorKind::Timeout, "the request was cancelled before it was sent", {});
        fields.nothing_was_sent = true;
        throw_fields(std::move(fields));
    } catch (...) {
        return std::current_exception();
    }
}

} // namespace detail

} // namespace kmipkit
