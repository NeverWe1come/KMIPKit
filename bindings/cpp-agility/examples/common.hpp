#pragma once

// What the examples share: how to connect to the server the environment names, as the examples of
// the core do (KMIP_HOST, KMIP_PORT, KMIP_CA, KMIP_CERT, KMIP_KEY), a unique name, and how to
// leave nothing behind.

#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

#include <kmipkit/agility/agility.hpp>
#include <kmipkit/kmipkit.hpp>

namespace examples {

/// A variable of the environment; none if it is not set or is empty.
inline std::optional<std::string> variable(const char* name) {
    const char* value = std::getenv(name);
    return value != nullptr && *value != '\0' ? std::optional<std::string>(value) : std::nullopt;
}

/// A variable that must be set.
inline std::string required(const char* name) {
    const auto value = variable(name);
    if (!value) {
        throw std::runtime_error(std::string(name) + " is not set");
    }
    return *value;
}

inline std::uint16_t port(std::uint16_t otherwise) {
    const auto value = variable("KMIP_PORT");
    if (!value) {
        return otherwise;
    }
    std::uint16_t number = 0;
    const char* end = value->data() + value->size();
    if (const auto read = std::from_chars(value->data(), end, number);
        read.ec != std::errc{} || read.ptr != end || number == 0) {
        throw std::runtime_error("KMIP_PORT is not a port");
    }
    return number;
}

/// How to connect to the server the environment names.
inline kmipkit::ClientOptions options() {
    kmipkit::ClientOptions options{};
    options.host = variable("KMIP_HOST").value_or("localhost");
    options.port = port(5696);
    options.ca_file = variable("KMIP_CA");
    options.certificate_file = variable("KMIP_CERT");
    options.key_file = variable("KMIP_KEY");
    return options;
}

/// `text` with all but printable ASCII escaped: text of another program or of a KMS may hold
/// anything, and it goes to a terminal.
inline std::string escaped(std::string_view text) {
    static constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    for (const char found : text) {
        const auto byte = static_cast<unsigned char>(found);
        if (byte < 0x20 || byte > 0x7e) {
            out += "\\x";
            out += kDigits[byte >> 4];
            out += kDigits[byte & 0xf];
        } else {
            out += found;
        }
    }
    return out;
}

/// A name no other run of the example has.
inline std::string unique_name(std::string_view what) {
#ifdef _WIN32
    const int process = _getpid();
#else
    const int process = getpid();
#endif
    return "kmipkit-example-" + std::string(what) + "-" + std::to_string(process);
}

/// A symmetric key of `algorithm`, written by the program, not by a recipe.
inline kmipkit::CreateRequest symmetric_key(
    kmipkit::spec::CryptographicAlgorithm algorithm, std::int32_t length) {
    kmipkit::CreateRequest create{};
    create.object_type = kmipkit::spec::ObjectType::SymmetricKey;
    create.attributes.cryptographic_algorithm(algorithm).cryptographic_length(length);
    return create;
}

/// Removes an object from the server whatever state it is in.
inline void retire(kmipkit::Client& client, const std::string& identifier) {
    try {
        client.retire(
            identifier,
            kmipkit::Structures::revocation_reason(
                kmipkit::spec::RevocationReasonCode::CessationOfOperation));
    } catch (const kmipkit::Error& error) {
        std::cerr << "could not destroy " << escaped(identifier) << ": " << escaped(error.what()) << '\n';
    }
}

inline std::string read_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("cannot read " + path.string());
    }
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

/// Puts `text` in `folder` as payments.yaml, as a whole: written apart, then renamed over the old
/// one.
inline void write_policy(const std::filesystem::path& folder, std::string_view text) {
    const auto temporary = folder / ".payments.yaml.new";
    std::ofstream file(temporary, std::ios::binary | std::ios::trunc);
    file << text;
    file.close();
    if (!file) {
        throw std::runtime_error("cannot write " + temporary.string());
    }
    std::filesystem::rename(temporary, folder / "payments.yaml");
}

/// `text` with the first `from` changed to `to`.
inline std::string replaced(std::string text, std::string_view from, std::string_view to) {
    const std::size_t at = text.find(from);
    if (at == std::string::npos) {
        throw std::runtime_error("the policy does not have \"" + std::string(from) + "\"");
    }
    return text.replace(at, from.size(), to);
}

/// Runs an example: what it throws is told, and is a failure.
template <typename Example>
int run(Example&& example) {
    try {
        return example();
    } catch (const std::exception& error) {
        std::cerr << "error: " << escaped(error.what()) << '\n';
        return 1;
    }
}

} // namespace examples
