#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "verify.hpp"

namespace kmipkit::verify::kit {

std::string unique_name(std::string_view prefix);

std::string create_symmetric(
    Session& s,
    kmipkit::spec::CryptographicAlgorithm alg,
    std::int32_t bits,
    kmipkit::spec::CryptographicUsageMask usage,
    bool activate = true);

std::pair<std::string, std::string> create_key_pair(
    Session& s,
    kmipkit::spec::CryptographicAlgorithm alg,
    std::int32_t bits,
    std::optional<kmipkit::spec::RecommendedCurve> curve,
    kmipkit::spec::CryptographicUsageMask priv_usage,
    kmipkit::spec::CryptographicUsageMask pub_usage,
    bool activate = true);

std::string register_symmetric(
    Session& s,
    kmipkit::spec::CryptographicAlgorithm alg,
    std::span<const std::uint8_t> raw_bytes,
    kmipkit::spec::CryptographicUsageMask usage,
    bool activate = true);

} // namespace kmipkit::verify::kit
