#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/generated/constants.hpp"
#include "kmipkit/item.hpp"

namespace kmipkit {

/// Collection of KMIP object attributes, usable both as a fluent builder for
/// requests (`Create`, `CreateKeyPair`, `Register`, `Locate`, `ReKey`, ...) and
/// as a reader for responses (`GetAttributes`, `Create`, ...).
class Attributes {
public:
    Attributes() = default;
    explicit Attributes(std::vector<Item> items) : items_(std::move(items)) {}

    // ---- Fluent builders ----

    Attributes& cryptographic_algorithm(spec::CryptographicAlgorithm algorithm);
    Attributes& cryptographic_length(std::int32_t bits);
    Attributes& usage(spec::CryptographicUsageMask mask);
    Attributes& object_type(spec::ObjectType type);
    Attributes& name(std::string_view value,
                     spec::NameType type = spec::NameType::UninterpretedTextString);
    Attributes& object_group(std::string_view group);
    Attributes& sensitive(bool value);
    Attributes& always_sensitive(bool value);
    Attributes& extractable(bool value);
    Attributes& never_extractable(bool value);
    Attributes& activation_date(std::int64_t unix_seconds);
    Attributes& activation_date(std::chrono::system_clock::time_point tp);
    Attributes& deactivation_date(std::int64_t unix_seconds);
    Attributes& process_start_date(std::int64_t unix_seconds);
    Attributes& protect_stop_date(std::int64_t unix_seconds);
    Attributes& lease_time(std::uint32_t seconds);
    Attributes& state(spec::State value);
    Attributes& unique_identifier(std::string_view id);
    Attributes& cryptographic_domain_parameters(
        spec::RecommendedCurve curve, std::int32_t q_length = 0);
    Attributes& cryptographic_parameters(Item params);
    Attributes& link(spec::LinkType type, std::string_view linked_object_identifier);
    Attributes& custom(std::string_view name, std::string_view value);
    Attributes& add_integer(Tag tag, std::int32_t value);
    Attributes& add_long_integer(Tag tag, std::int64_t value);
    Attributes& add_enumeration(Tag tag, std::uint32_t value);
    Attributes& add_mask(Tag tag, std::uint32_t value);
    Attributes& add_boolean(Tag tag, bool value);
    Attributes& add_text(Tag tag, std::string_view value);
    Attributes& add_bytes(Tag tag, std::span<const std::uint8_t> value);
    Attributes& add_date_time(Tag tag, std::int64_t unix_seconds);
    Attributes& add_interval(Tag tag, std::uint32_t seconds);
    Attributes& add_item(Item item);
    Attributes& add_raw(Item raw_attribute);

    // ---- Readers ----

    [[nodiscard]] bool empty() const noexcept { return items_.empty(); }
    [[nodiscard]] std::size_t size() const noexcept { return items_.size(); }
    [[nodiscard]] const std::vector<Item>& items() const noexcept { return items_; }
    [[nodiscard]] const Item& at(std::size_t index) const { return items_.at(index); }

    /// Finds the first attribute item matching `tag`, or `nullptr` if absent.
    [[nodiscard]] const Item* get(Tag tag) const noexcept;

    /// Returns the first `Name` attribute's text value, if present.
    [[nodiscard]] std::optional<std::string> name() const;
    [[nodiscard]] std::optional<spec::CryptographicAlgorithm> cryptographic_algorithm() const noexcept;
    [[nodiscard]] std::optional<std::int32_t> cryptographic_length() const noexcept;
    [[nodiscard]] std::optional<spec::CryptographicUsageMask> usage() const noexcept;
    [[nodiscard]] std::optional<spec::State> state() const noexcept;
    [[nodiscard]] std::optional<spec::ObjectType> object_type() const noexcept;
    [[nodiscard]] std::optional<std::string> unique_identifier() const;

    [[nodiscard]] bool is_raw(std::size_t index) const noexcept {
        return index < raw_flags_.size() && raw_flags_[index];
    }

    /// Overwrites sensitive attribute values recursively with zeros.
    void wipe() noexcept;

private:
    std::vector<Item> items_;
    std::vector<bool> raw_flags_;
};

} // namespace kmipkit
