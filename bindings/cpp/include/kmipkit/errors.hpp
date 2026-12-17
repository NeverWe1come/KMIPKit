#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/constants.hpp"
#include "kmipkit/secret.hpp"

namespace kmipkit {

/// Raw bytes of a response the library could not read, kept when
/// `keep_unread_answer` is enabled for diagnosis.
class UnreadAnswer {
public:
    static constexpr std::size_t kMaxBytes = 1048576u;

    UnreadAnswer() = default;

    UnreadAnswer(
        std::vector<std::uint8_t> bytes,
        std::size_t original_length,
        Encoding encoding,
        std::string text)
        : bytes_(std::move(bytes)),
          original_length_(original_length),
          encoding_(encoding),
          text_(std::move(text)) {}

    /// Copies them: what was copied is erased if the rest cannot be.
    UnreadAnswer(
        std::span<const std::uint8_t> bytes,
        std::size_t original_length,
        Encoding encoding,
        std::string_view text)
        : UnreadAnswer() {
        original_length_ = original_length;
        encoding_ = encoding;
        bytes_.assign(bytes.begin(), bytes.end());
        text_ = text;
    }

    UnreadAnswer(const UnreadAnswer& other)
        : UnreadAnswer(other.bytes_, other.original_length_, other.encoding_, other.text_) {}
    UnreadAnswer(UnreadAnswer&&) noexcept = default;
    /// The bytes and text it had are erased with `other`.
    UnreadAnswer& operator=(UnreadAnswer other) noexcept {
        std::swap(bytes_, other.bytes_);
        std::swap(original_length_, other.original_length_);
        std::swap(encoding_, other.encoding_);
        std::swap(text_, other.text_);
        return *this;
    }

    ~UnreadAnswer() noexcept { erase(); }

    /// Overwrites the kept bytes and formatted text with zeros in place.
    void erase() noexcept {
        secure_zero(bytes_.data(), bytes_.size());
        secure_erase(text_);
    }

    [[nodiscard]] const std::vector<std::uint8_t>& bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::size_t length() const noexcept { return original_length_; }
    [[nodiscard]] bool truncated() const noexcept { return original_length_ > bytes_.size(); }
    [[nodiscard]] Encoding encoding() const noexcept { return encoding_; }
    [[nodiscard]] const std::string& text() const noexcept { return text_; }

private:
    std::vector<std::uint8_t> bytes_;
    std::size_t original_length_{0};
    Encoding encoding_{Encoding::Ttlv};
    std::string text_;
};

/// Base exception thrown for all KMIPKit errors.
class Error : public std::runtime_error {
public:
    struct Fields {
        ErrorKind kind{ErrorKind::Internal};
        ErrorOrigin origin{ErrorOrigin::Library};
        std::string message;
        std::string detail;
        std::string hint;
        std::optional<spec::ResultStatus> result_status;
        std::optional<spec::ResultReason> result_reason;
        std::string result_message;
        std::vector<std::uint8_t> correlation_value;
        bool nothing_was_sent{false};
        bool connection_failure{false};
        bool not_in_version{false};
        std::optional<UnreadAnswer> unread_answer;
    };

    explicit Error(Fields fields);

    [[nodiscard]] ErrorKind kind() const noexcept { return fields_.kind; }
    [[nodiscard]] ErrorOrigin origin() const noexcept { return fields_.origin; }
    [[nodiscard]] bool from_server() const noexcept { return fields_.origin == ErrorOrigin::Server; }
    [[nodiscard]] bool from_library() const noexcept { return fields_.origin == ErrorOrigin::Library; }
    [[nodiscard]] const std::string& message() const noexcept { return fields_.message; }
    [[nodiscard]] const std::string& detail() const noexcept { return fields_.detail; }
    [[nodiscard]] const std::string& hint() const noexcept { return fields_.hint; }
    [[nodiscard]] std::optional<spec::ResultStatus> result_status() const noexcept {
        return fields_.result_status;
    }
    [[nodiscard]] std::optional<spec::ResultReason> result_reason() const noexcept {
        return fields_.result_reason;
    }
    [[nodiscard]] const std::string& result_message() const noexcept {
        return fields_.result_message;
    }
    [[nodiscard]] const std::vector<std::uint8_t>& correlation_value() const noexcept {
        return fields_.correlation_value;
    }
    [[nodiscard]] bool nothing_was_sent() const noexcept { return fields_.nothing_was_sent; }
    [[nodiscard]] bool is_connection_failure() const noexcept { return fields_.connection_failure; }
    [[nodiscard]] bool is_not_in_version() const noexcept { return fields_.not_in_version; }
    [[nodiscard]] const std::optional<UnreadAnswer>& unread_answer() const noexcept {
        return fields_.unread_answer;
    }
    [[nodiscard]] std::optional<UnreadAnswer>& unread_answer() noexcept {
        return fields_.unread_answer;
    }

private:
    Fields fields_;
};

class ConfigurationError : public Error {
public:
    using Error::Error;
};

class ConnectionError : public Error {
public:
    using Error::Error;
};

class TimeoutError : public Error {
public:
    using Error::Error;
};

class TlsError : public Error {
public:
    using Error::Error;
};

class HttpError : public Error {
public:
    using Error::Error;
};

class InvalidRequestError : public Error {
public:
    using Error::Error;
};

class InvalidResponseError : public Error {
public:
    using Error::Error;
};

class ServerError : public Error {
public:
    using Error::Error;
};

class PendingError : public Error {
public:
    using Error::Error;
};

class NotPerformedError : public Error {
public:
    using Error::Error;
};

class PoolTimeoutError : public Error {
public:
    using Error::Error;
};

class NoCommonVersionError : public Error {
public:
    using Error::Error;
};

class ListenerClosedError : public Error {
public:
    using Error::Error;
};

/// The request hook (`ClientOptions::request_hook`) refused the request, or gave back one that
/// changes what the program wrote. Nothing was sent; the message carries the hook's reason.
class RefusedError : public Error {
public:
    using Error::Error;
};

/// Sealed data of an `Envelope` does not open: it was changed, or the context or the key is not
/// the one it was sealed with, or it is not sealed data. One message for all. From 1.1.0 on.
class IntegrityError : public Error {
public:
    using Error::Error;
};

class InvalidArgumentError : public Error {
public:
    using Error::Error;
};

class InternalError : public Error {
public:
    using Error::Error;
};

/// Thrown when the C++ binding itself cannot load or match `kmipkit_c` or a handle is misused.
class LibraryError : public Error {
public:
    LibraryError(ErrorKind kind, const std::string& message, std::string hint = {});
};

} // namespace kmipkit
