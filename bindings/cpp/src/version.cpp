#include "kmipkit/version.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/secret.hpp"

#include <atomic>
#include <cstdint>
#include <string>

#include "kmipkit.h"

namespace kmipkit {

void secure_zero(void* ptr, std::size_t len) noexcept {
    if (ptr == nullptr || len == 0) {
        return;
    }
    volatile auto* p = static_cast<volatile std::uint8_t*>(ptr);
    for (std::size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

bool Secret::constant_time_equals(std::span<const std::uint8_t> other) const noexcept {
    if (data_.size() != other.size()) {
        return false;
    }
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < data_.size(); ++i) {
        diff |= static_cast<std::uint8_t>(data_[i] ^ other[i]);
    }
    return diff == 0;
}

std::uint32_t abi_version() noexcept {
    return kmip_abi_version();
}

void check_abi() {
    static std::atomic<bool> checked{false};
    if (checked.load(std::memory_order_acquire)) {
        return;
    }
    const std::uint32_t actual = kmip_abi_version();
    if (actual != kExpectedAbiVersion) {
        throw LibraryError(
            ErrorKind::Internal,
            "kmipkit_c ABI version mismatch: expected " + std::to_string(kExpectedAbiVersion) +
                ", loaded " + std::to_string(actual),
            "rebuild or install a matching kmipkit_c shared library");
    }
    checked.store(true, std::memory_order_release);
}

bool has_async() noexcept {
#ifdef KMIP_NO_ASYNC
    return false;
#else
    return true;
#endif
}

bool has_probe() noexcept {
#ifdef KMIP_NO_PROBE
    return false;
#else
    return true;
#endif
}

std::string tag_name(Tag tag) {
    const char* name = kmip_tag_name(spec::to_raw(tag));
    return name != nullptr ? std::string(name) : std::string{};
}

bool tag_in_version(Tag tag, Version version) noexcept {
    return kmip_tag_in_version(spec::to_raw(tag), static_cast<std::uint32_t>(version));
}

std::string value_name(Tag tag, std::uint32_t value) {
    const char* name = kmip_value_name(spec::to_raw(tag), value);
    return name != nullptr ? std::string(name) : std::string{};
}

std::string version_name(Version version) {
    const char* name = kmip_version_name(static_cast<std::uint32_t>(version));
    return name != nullptr ? std::string(name) : std::string{};
}

std::string vendor_product(std::string_view vendor) {
    std::string key(vendor);
    const char* name = kmip_vendor_product(key.c_str());
    return name != nullptr ? std::string(name) : std::string{};
}

std::vector<std::string> vendor_products() {
    const std::size_t count = kmip_vendor_product_count();
    std::vector<std::string> out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (const char* name = kmip_vendor_product_at(i); name != nullptr) {
            out.emplace_back(name);
        }
    }
    return out;
}

std::uint32_t vendor_tag(std::string_view vendor, std::string_view name) {
    std::string v(vendor);
    std::string n(name);
    return kmip_vendor_tag(v.c_str(), n.c_str());
}

std::uint32_t vendor_value(std::string_view vendor, Tag tag, std::string_view name) {
    std::string v(vendor);
    std::string n(name);
    return kmip_vendor_value(v.c_str(), spec::to_raw(tag), n.c_str());
}

std::string_view to_string(ErrorKind kind) noexcept {
    switch (kind) {
    case ErrorKind::Ok: return "ok";
    case ErrorKind::Configuration: return "configuration";
    case ErrorKind::Connection: return "connection";
    case ErrorKind::Timeout: return "timeout";
    case ErrorKind::Tls: return "tls";
    case ErrorKind::InvalidRequest: return "invalid_request";
    case ErrorKind::InvalidResponse: return "invalid_response";
    case ErrorKind::Server: return "server";
    case ErrorKind::Pending: return "pending";
    case ErrorKind::NotPerformed: return "not_performed";
    case ErrorKind::PoolTimeout: return "pool_timeout";
    case ErrorKind::NoCommonVersion: return "no_common_version";
    case ErrorKind::Http: return "http";
    case ErrorKind::ListenerClosed: return "listener_closed";
    case ErrorKind::InvalidArgument: return "invalid_argument";
    case ErrorKind::Internal: return "internal";
    }
    return "unknown";
}

std::string_view to_string(ErrorOrigin origin) noexcept {
    switch (origin) {
    case ErrorOrigin::Library: return "library";
    case ErrorOrigin::Server: return "server";
    }
    return "unknown";
}

std::string_view to_string(Encoding encoding) noexcept {
    switch (encoding) {
    case Encoding::Ttlv: return "TTLV";
    case Encoding::Json: return "JSON";
    case Encoding::Xml: return "XML";
    }
    return "unknown";
}

std::string_view to_string(Version version) noexcept {
    switch (version) {
    case Version::V2_0: return "2.0";
    case Version::V2_1: return "2.1";
    case Version::V3_0: return "3.0";
    }
    return "unknown";
}

} // namespace kmipkit
