#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kmipkit {

/// Overwrites `len` bytes at `ptr` with zeros in a way the compiler may not optimize away.
void secure_zero(void* ptr, std::size_t len) noexcept;

/// Overwrites `bytes` with zeros and empties it.
inline void secure_erase(std::vector<std::uint8_t>& bytes) noexcept {
    secure_zero(bytes.data(), bytes.size());
    bytes.clear();
}

/// Overwrites `text` with zeros, with what a short string it held before left behind, and
/// empties it.
inline void secure_erase(std::string& text) noexcept {
    text.resize(text.capacity());
    secure_zero(text.data(), text.size());
    text.clear();
}

/// Byte buffer holding sensitive material (keys, plaintexts, passwords) that
/// wipes its contents in place when destroyed, reassigned, or cleared.
class Secret {
public:
    Secret() = default;

    explicit Secret(std::vector<std::uint8_t> bytes) noexcept : data_(std::move(bytes)) {}

    explicit Secret(std::span<const std::uint8_t> bytes) : data_(bytes.begin(), bytes.end()) {}

    explicit Secret(std::string_view text)
        : data_(reinterpret_cast<const std::uint8_t*>(text.data()),
                reinterpret_cast<const std::uint8_t*>(text.data()) + text.size()) {}

    Secret(std::initializer_list<std::uint8_t> bytes) : data_(bytes) {}

    Secret(const Secret& other) : data_(other.data_) {}

    Secret(Secret&& other) noexcept : data_(std::move(other.data_)) {}

    Secret& operator=(const Secret& other) {
        if (this != &other) {
            wipe();
            data_ = other.data_;
        }
        return *this;
    }

    Secret& operator=(Secret&& other) noexcept {
        if (this != &other) {
            wipe();
            data_ = std::move(other.data_);
        }
        return *this;
    }

    ~Secret() noexcept { wipe(); }

    /// Overwrites the underlying buffer with zeros and resets its size to 0.
    void wipe() noexcept {
        if (!data_.empty()) {
            secure_zero(data_.data(), data_.size());
            data_.clear();
        }
    }

    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_.data(); }
    [[nodiscard]] std::uint8_t* data() noexcept { return data_.data(); }
    [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }
    [[nodiscard]] bool empty() const noexcept { return data_.empty(); }

    [[nodiscard]] std::span<const std::uint8_t> span() const noexcept { return data_; }
    [[nodiscard]] std::span<std::uint8_t> mutable_span() noexcept { return data_; }
    [[nodiscard]] const std::vector<std::uint8_t>& bytes() const noexcept { return data_; }

    /// Copies the raw bytes into a plain `std::string`.
    [[nodiscard]] std::string to_utf8() const {
        return std::string(reinterpret_cast<const char*>(data_.data()), data_.size());
    }

    /// Constant-time equality comparison so secret comparisons do not leak timing.
    [[nodiscard]] bool constant_time_equals(std::span<const std::uint8_t> other) const noexcept;
    [[nodiscard]] bool constant_time_equals(const Secret& other) const noexcept {
        return constant_time_equals(other.span());
    }

    bool operator==(const Secret& other) const noexcept { return constant_time_equals(other); }
    bool operator!=(const Secret& other) const noexcept { return !(*this == other); }

private:
    std::vector<std::uint8_t> data_;
};

} // namespace kmipkit
