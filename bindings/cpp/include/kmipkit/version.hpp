#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/constants.hpp"

namespace kmipkit {

/// Version of the KMIPKit C++ binding.
inline constexpr std::string_view kBindingVersion = "0.1.0";

/// Expected C ABI version of `kmipkit_c` that this binding was built against.
inline constexpr std::uint32_t kExpectedAbiVersion = 1u;

/// Returns the ABI version reported by the loaded `kmipkit_c` library.
std::uint32_t abi_version() noexcept;

/// Verifies that the loaded `kmipkit_c` library matches `kExpectedAbiVersion`.
/// Throws `LibraryError` if the ABI version differs.
void check_abi();

/// Returns whether the loaded `kmipkit_c` library was built with asynchronous pool support.
bool has_async() noexcept;

/// Returns whether the loaded `kmipkit_c` library was built with probe support.
bool has_probe() noexcept;

/// Returns the specification name of a KMIP tag, or empty string if unknown.
std::string tag_name(Tag tag);

/// Returns whether a KMIP tag exists in the given KMIP protocol version.
bool tag_in_version(Tag tag, Version version) noexcept;

/// Returns the specification name of a value in the enumeration associated with `tag`,
/// or empty string if unknown.
std::string value_name(Tag tag, std::uint32_t value);

/// Returns the display name of a KMIP protocol version (e.g. `"2.1"`).
std::string version_name(Version version);

/// Returns the display name of a vendor product by its table key (e.g. `"cosmian"`).
std::string vendor_product(std::string_view vendor);

/// Returns all built-in vendor table keys known to the library.
std::vector<std::string> vendor_products();

/// Looks up a vendor-specific tag by product key and tag name; returns 0 if unknown.
std::uint32_t vendor_tag(std::string_view vendor, std::string_view name);

/// Looks up a vendor-specific enumeration value by product key, tag and value name;
/// returns 0 if unknown.
std::uint32_t vendor_value(std::string_view vendor, Tag tag, std::string_view name);

} // namespace kmipkit
