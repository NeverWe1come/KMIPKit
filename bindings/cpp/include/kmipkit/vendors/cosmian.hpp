#pragma once

#include <optional>
#include <string>

#include "kmipkit/generated/constants.hpp"
#include "kmipkit/item.hpp"

namespace kmipkit::vendors::cosmian {

/// Helper for constructing the Cosmian KMS `CertificateAttributes` vendor extension item.
struct CertificateAttributes {
    std::optional<std::string> subject_cn{};
    std::optional<std::string> subject_o{};
    std::optional<std::string> subject_ou{};
    std::optional<std::string> subject_email{};
    std::optional<std::string> subject_c{};
    std::optional<std::string> subject_st{};
    std::optional<std::string> subject_l{};
    std::optional<std::string> subject_uid{};
    std::optional<std::string> subject_serial_number{};
    std::optional<std::string> subject_title{};
    std::optional<std::string> subject_dc{};
    std::optional<std::string> subject_dn_qualifier{};
    std::optional<std::string> issuer_cn{};
    std::optional<std::string> issuer_o{};
    std::optional<std::string> issuer_ou{};
    std::optional<std::string> issuer_email{};
    std::optional<std::string> issuer_c{};
    std::optional<std::string> issuer_st{};
    std::optional<std::string> issuer_l{};
    std::optional<std::string> issuer_uid{};
    std::optional<std::string> issuer_serial_number{};
    std::optional<std::string> issuer_title{};
    std::optional<std::string> issuer_dc{};
    std::optional<std::string> issuer_dn_qualifier{};

    /// Builds the Cosmian vendor `Item` representing these certificate attributes.
    [[nodiscard]] Item to_item() const;
};

} // namespace kmipkit::vendors::cosmian
