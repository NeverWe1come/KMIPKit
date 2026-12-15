#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <kmipkit/enums.hpp>

namespace kmipkit::agility {

/// How a store connects to a KMIP server or a central server: a connection of the store's own,
/// apart from the program's clients. Every connection is mutual TLS: `certificate_file` and
/// `key_file` are required.
struct Connection {
    /// The server's host name.
    std::string host{};
    /// The port; 0 for 5696.
    std::uint16_t port{0};
    /// The authority that signed the server's certificate, a PEM file; none for the system's.
    std::optional<std::string> ca_file{};
    /// The client's certificate, a PEM file.
    std::string certificate_file{};
    /// Its key, a PEM file.
    std::string key_file{};
    /// The KMIP version; none for the library's default.
    std::optional<Version> version{};
    /// A server profile (docs/profiles.md): the product (`"Cosmian KMS"`); none for standard
    /// KMIP. The library has its own profiles: see `load_profile`.
    std::optional<std::string> profile_product{};
    /// The version of the product (`"5.30.0"`).
    std::optional<std::string> profile_version{};
    /// How long a request may take; zero for 30 seconds.
    std::chrono::milliseconds timeout{0};
};

/// Loads the server profile in the file `path` (docs/profiles/format.md) into the agility
/// library, for `Connection::profile_product`. Each library has its own: a profile loaded with
/// the core's `Profile::load` is not seen here, so a program that needs one in both loads it in
/// both. Throws `Status::InvalidArgument`, and why, if it cannot be read or is refused.
void load_profile(std::string_view path);

/// Loads a server profile from its text, as `load_profile` does from a file.
void load_profile_text(std::string_view text);

} // namespace kmipkit::agility
