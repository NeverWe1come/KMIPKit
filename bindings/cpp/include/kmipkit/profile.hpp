#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

/// Explanation for why a server compatibility profile sets a specific value.
struct ProfileNote {
    std::string date{};
    std::string change{};
    std::string reason{};
    std::string standard{};
    std::string tested{};
};

/// One setting configured by a server compatibility profile.
struct ProfileEntry {
    std::string setting{};
    std::uint32_t value{0};
    std::string value_name{};
    std::string since{};
    std::string until{};
    ProfileNote note{};
};

/// Rules by which a profile recognizes a server from its `Query` response.
struct ProfileIdentity {
    std::string vendor_identification{};
    std::string server_name{};
    std::string product_name{};
    VersionFrom version_from{VersionFrom::None};
};

/// A server compatibility profile (built in or loaded from YAML).
class Profile {
public:
    Profile() = default;

    /// Returns all built-in and loaded server compatibility profiles.
    [[nodiscard]] static std::vector<Profile> all();

    /// Looks up a profile by product name and optional version; throws if not found.
    [[nodiscard]] static Profile find(
        std::string_view product, std::optional<std::string_view> version = std::nullopt);

    /// Checks whether a profile exists for `product` and optional `version`; throws if not.
    static void check(
        std::string_view product, std::optional<std::string_view> version = std::nullopt);

    /// Loads a profile for `version` (optional) from a YAML profile file.
    [[nodiscard]] static Profile from_file(
        std::string_view path, std::optional<std::string_view> version = std::nullopt);

    /// Parses a profile for `version` (optional) from YAML text.
    [[nodiscard]] static Profile from_string(
        std::string_view yaml, std::optional<std::string_view> version = std::nullopt);

    /// Registers a YAML profile file into the process-wide profile registry.
    static Profile load(
        std::string_view path, std::optional<std::string_view> version = std::nullopt);

    /// Registers a YAML profile string into the process-wide profile registry.
    static Profile load_text(
        std::string_view yaml, std::optional<std::string_view> version = std::nullopt);

    /// Validates YAML profile text without registering it; throws on error.
    static void validate(std::string_view yaml);

    /// Identifies which profile matches an already-received `QueryResponse`.
    [[nodiscard]] static struct DetectedProfile identify(const QueryResponse& answer);

    [[nodiscard]] const std::string& product() const noexcept { return product_; }
    [[nodiscard]] const std::string& version() const noexcept { return version_; }
    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] const std::string& vendor() const noexcept { return vendor_; }
    [[nodiscard]] const std::string& source() const noexcept { return source_; }
    [[nodiscard]] bool built_in() const noexcept { return built_in_; }
    [[nodiscard]] const std::optional<ProfileIdentity>& identifies() const noexcept {
        return identifies_;
    }
    [[nodiscard]] const std::vector<ProfileEntry>& entries() const noexcept { return entries_; }
    [[nodiscard]] const Settings& settings() const noexcept { return settings_; }
    [[nodiscard]] std::optional<Negotiation> negotiation() const noexcept { return negotiation_; }

private:
    friend class Client;
    friend class AsyncPool;
    friend Profile profile_from_c_impl(const void* c_profile);

    std::string product_{};
    std::string version_{};
    std::string name_{};
    std::string vendor_{};
    std::string source_{};
    bool built_in_{false};
    std::optional<ProfileIdentity> identifies_{};
    std::vector<ProfileEntry> entries_{};
    Settings settings_{};
    std::optional<Negotiation> negotiation_{};
};

/// Result of identifying a server's product and matching compatibility profile.
struct DetectedProfile {
    std::string product{};
    std::string version{};
    std::string vendor_identification{};
    std::string server_name{};
    std::string product_name{};
    std::string server_version{};
    std::string text{};
    std::vector<Profile> profiles{};
    std::optional<Profile> nearest{};
};

} // namespace kmipkit
