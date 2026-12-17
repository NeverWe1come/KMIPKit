/*
 * What the files of checks share with each other: the steps one of them has
 * and another needs. Each is defined in the file named, as in ../c/checks.h.
 */

#pragma once

#include "kit.hpp"

namespace kmipkit::verify {

// ---- checks_operations.cpp ----

/// An item that may be absent, as Rust prints an Option: Some(...) or None.
[[nodiscard]] std::string maybe_line(const Item& item);
/// An enumeration value that may be absent, the same way.
template <typename Enum>
[[nodiscard]] std::string maybe_enum(std::optional<Enum> value) {
    return value ? std::format("Some({})", to_string(*value)) : "None";
}
/// The parameters of AES in GCM.
[[nodiscard]] Item gcm();

/// AES-GCM with an IV the server chooses: some servers refuse to choose the parameters, or the
/// IV, without being asked.
[[nodiscard]] Item gcm_random_iv();
/// Create: an AES key that Encrypts and Decrypts, with `name` (empty: none) and one more
/// attribute (empty: none). The attributes go in the order the Rust verifier sends them.
std::string create_aes(
    Session& s, std::int32_t bits, const std::string& name, const Item& extra = {});
/// Query with these functions.
QueryResponse query(
    Session& s, const std::string& step, const std::vector<QueryFunction>& functions);
/// Locate the objects that have these attributes.
LocateResponse locate(
    Session& s,
    const Attributes& attributes,
    std::optional<std::int32_t> maximum_items = {},
    std::optional<std::int32_t> offset_items = {});
/// Re-key, with an Offset and attributes or without: the new key, which must be another object.
std::string re_key(
    Session& s,
    const std::string& old,
    std::optional<std::uint32_t> offset = {},
    const std::optional<Attributes>& attributes = {});
/// Set Constraints; nothing clears them.
void set_constraints(Session& s, const std::string& step, const std::optional<Item>& constraints);
/// Set Constraints with none, so that the server does not keep those of a check: as the test
/// cases TC-MD-22 to 24 do (no Constraints), and, if a server refuses that, with an empty
/// Constraints (2.1 Table 325 has the field REQUIRED).
void clear_constraints(Session& s);
/// Set Defaults; nothing returns the server to its own.
void set_defaults(Session& s, const std::string& step, const std::optional<Item>& defaults);
/// Defaults Information with a Cryptographic Length of 256 for symmetric keys.
[[nodiscard]] Item length_defaults();
/// Registers and activates a password as Secret Data to derive keys from.
std::string register_password(Session& s, const Bytes& password);
/// Fails unless `from` has a Link of `type` to `to`.
void expect_link(Session& s, const std::string& from, LinkType type, const std::string& to);

/// Settles a verification that must not say Valid: the server may answer Invalid or refuse.
/// `verify` is the request; its Validity Indicator is checked if it is answered.
template <std::invocable Verify>
void expect_invalid(Session& s, const std::string& what, const Verify& verify) {
    std::optional<ValidityIndicator> indicator;
    try {
        indicator = verify();
    } catch (const Fail& f) {
        s.note(std::format("{}: refused with {} instead of answering Invalid", what, f.refusal()));
        return;
    }
    ensure(indicator == ValidityIndicator::Invalid, [&] {
        return std::format("{} gives {}, expected Invalid", what, maybe_enum(indicator));
    });
}

/// A certificate made by Certify, and its key pair.
struct Certified {
    std::string certificate;
    std::string private_id;
    std::string public_id;
};

/// Certify a new RSA public key, self-signed. The subject is given as the attributes KMIP
/// defines, or, against Cosmian KMS (--vendor cosmian), the way it reads it.
Certified self_signed(Session& s, const std::string& common_name);
/// A certificate the server issued, for a check that needs one and does not care how it was
/// asked for: self_signed(), and if the server refuses to certify a public key from attributes,
/// a PKCS#10 request made here, which the server signs with an authority of its own.
std::string issued(Session& s, const std::string& common_name);

/// A certificate of the server, parsed, which the session keeps, and as it came.
struct StoredCertificate {
    X509* parsed;
    Bytes der;
};

/// Get of a certificate.
StoredCertificate get_certificate(Session& s, const std::string& id);

// ---- checks_objects.cpp ----

/// The OpenSSL private key a key block holds, read as its format says, whose numbers must fit
/// together; kept by the session.
EVP_PKEY* private_of(Session& s, const Item& block);
/// The same for a public key.
EVP_PKEY* public_of(Session& s, const Item& block);
/// A Certificate object with an X.509 certificate.
[[nodiscard]] Item certificate_object(const Bytes& der);
/// Registers and activates the RSA key pair of the run (local_rsa).
kit::Pair register_rsa(Session& s);
/// Registers and activates the EC key pair of the run on `curve` (an OpenSSL NID, as local_ec
/// takes).
kit::Pair register_ec(Session& s, int curve);

// ---- checks_versions.cpp ----

/// A Create the server left pending: the name of its key and its Asynchronous Correlation Value.
struct Pending {
    std::string name;
    Bytes correlation;
};

/// What the private and the public key of an encapsulation are for. KMIP has no usage of its own
/// for it; these are those of agreeing on a key.
inline constexpr auto kem_private_usage =
    CryptographicUsageMask::UnwrapKey | CryptographicUsageMask::Decrypt;
inline constexpr auto kem_public_usage =
    CryptographicUsageMask::WrapKey | CryptographicUsageMask::Encrypt;

/// Waits for a pending Create with Poll and tracks its key, found by its name, whatever Poll
/// says. The last answer must be that of the Create (KMIP 2.1 section 6.1.38), with the same
/// key. Returns how many times Poll said it was still pending.
int finish(Session& s, const Pending& create);

} // namespace kmipkit::verify
