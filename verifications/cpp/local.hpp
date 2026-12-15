#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace kmipkit::verify::local {

std::vector<std::uint8_t> random_bytes(std::size_t count);

std::vector<std::uint8_t> digest(std::string_view openssl_md_name, std::span<const std::uint8_t> data);

std::vector<std::uint8_t> hmac(
    std::string_view openssl_md_name,
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> data);

std::vector<std::uint8_t> self_signed_x509_der();

std::vector<std::uint8_t> pkcs10_csr_der();

} // namespace kmipkit::verify::local
