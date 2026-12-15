#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/logs.hpp"
#include "kmipkit/profile.hpp"
#include "kmipkit/secret.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

/// Configuration for opening a `Client`, `Pool`, or `AsyncPool`.
///
/// Supports both C++20 designated initializers and fluent builder methods.
struct ClientOptions {
    std::string host{};
    std::uint16_t port{5696};

    std::optional<std::string> ca_file{};
    std::vector<std::uint8_t> ca_pem{};
    std::optional<std::string> certificate_file{};
    std::optional<std::string> key_file{};
    std::vector<std::uint8_t> certificate_pem{};
    Secret key_pem{};
    std::optional<Secret> key_passphrase{};
    Secret pkcs12{};
    std::optional<Secret> pkcs12_password{};

    std::optional<std::string> server_name{};
    bool insecure_skip_verification{false};
    std::optional<std::string> cipher_list{};
    std::optional<std::string> cipher_suites{};
    std::optional<TlsVersion> minimum_tls_version{};
    std::optional<TlsVersion> maximum_tls_version{};

    bool https{false};
    std::optional<std::string> https_path{};
    Encoding encoding{Encoding::Ttlv};
    std::vector<Version> versions{};

    std::optional<std::chrono::milliseconds> timeout{};
    std::optional<std::chrono::milliseconds> connect_timeout{};
    std::optional<std::chrono::milliseconds> exchange_timeout{};
    std::optional<std::chrono::milliseconds> pool_wait{};
    std::size_t max_message_size{0};
    std::size_t max_depth{0};

    std::optional<std::string> username{};
    std::optional<Secret> password{};

    std::vector<Vendor> vendors{};
    std::optional<ConnectionMode> connection{};
    std::optional<RetryPolicy> retry{};
    std::optional<RetryPolicy> connect_retry{};
    TraceCallback trace{};

    std::optional<std::string> profile_product{};
    std::optional<std::string> profile_version{};

    std::optional<TagNames> tag_names{};
    std::optional<EnumerationNames> enumeration_names{};
    std::optional<MaskNames> mask_names{};
    std::optional<ExtensionNames> extension_names{};
    std::optional<JsonNumbers> json_numbers{};
    std::optional<JsonDateTimes> json_date_times{};
    std::optional<StructureTypes> structure_types{};
    std::optional<XmlNamespace> xml_namespace{};
    std::optional<TextReading> text_reading{};
    std::optional<UnreadableAttributes> unreadable_attributes{};
    std::optional<Negotiation> negotiation{};
    std::optional<std::int64_t> keep_unread_answer{};
    std::optional<IdentifierCheck> identifier_check{};

    /// Applies a `Profile` (product and optional version) to these options.
    ClientOptions& with_profile(const Profile& p) {
        profile_product = p.product();
        if (!p.version().empty()) {
            profile_version = p.version();
        }
        return *this;
    }

    /// Applies a `Settings` bundle to these options (set fields override existing ones).
    ClientOptions& with_settings(const Settings& s) noexcept {
        if (s.tag_names) tag_names = s.tag_names;
        if (s.enumeration_names) enumeration_names = s.enumeration_names;
        if (s.mask_names) mask_names = s.mask_names;
        if (s.extension_names) extension_names = s.extension_names;
        if (s.json_numbers) json_numbers = s.json_numbers;
        if (s.json_date_times) json_date_times = s.json_date_times;
        if (s.structure_types) structure_types = s.structure_types;
        if (s.xml_namespace) xml_namespace = s.xml_namespace;
        if (s.text_reading) text_reading = s.text_reading;
        if (s.unreadable_attributes) unreadable_attributes = s.unreadable_attributes;
        if (s.keep_unread_answer) keep_unread_answer = s.keep_unread_answer;
        if (s.identifier_check) identifier_check = s.identifier_check;
        return *this;
    }

    /// Overwrites secrets (private key PEM, passphrases, PKCS#12, passwords) with zeros.
    void wipe() noexcept {
        key_pem.wipe();
        if (key_passphrase) key_passphrase->wipe();
        pkcs12.wipe();
        if (pkcs12_password) pkcs12_password->wipe();
        if (password) password->wipe();
    }
};

/// Configuration for binding a server-request `Listener`.
struct ListenerOptions {
    std::string address{"127.0.0.1:0"};
    std::optional<std::string> certificate_file{};
    std::optional<std::string> key_file{};
    std::vector<std::uint8_t> certificate_pem{};
    Secret key_pem{};
    std::optional<Secret> key_passphrase{};
    Secret pkcs12{};
    std::optional<Secret> pkcs12_password{};
    std::optional<std::string> ca_file{};
    std::vector<std::uint8_t> ca_pem{};
    bool insecure_accept_anyone{false};
    Encoding encoding{Encoding::Ttlv};
    bool https{false};
    std::optional<std::string> https_path{};
    std::optional<std::chrono::milliseconds> timeout{};
    std::optional<std::chrono::milliseconds> accept_timeout{};
    std::size_t max_message_size{0};
    std::size_t max_depth{0};
    std::optional<Naming> naming{};

    void wipe() noexcept {
        key_pem.wipe();
        if (key_passphrase) key_passphrase->wipe();
        pkcs12.wipe();
        if (pkcs12_password) pkcs12_password->wipe();
    }
};

} // namespace kmipkit
