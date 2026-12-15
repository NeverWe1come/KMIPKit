#include "local.hpp"

#include <memory>
#include <stdexcept>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

namespace kmipkit::verify::local {

std::vector<std::uint8_t> random_bytes(std::size_t count) {
    std::vector<std::uint8_t> out(count);
    if (count > 0 && RAND_bytes(out.data(), static_cast<int>(count)) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    return out;
}

std::vector<std::uint8_t> digest(
    std::string_view openssl_md_name, std::span<const std::uint8_t> data) {
    std::string name(openssl_md_name);
    const EVP_MD* md = EVP_get_digestbyname(name.c_str());
    if (md == nullptr) {
        throw std::runtime_error("unknown OpenSSL digest: " + name);
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(
        EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    std::vector<std::uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int out_len = 0;
    if (EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), out.data(), &out_len) != 1) {
        throw std::runtime_error("OpenSSL digest failed");
    }
    out.resize(out_len);
    return out;
}

std::vector<std::uint8_t> hmac(
    std::string_view openssl_md_name,
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> data) {
    std::string name(openssl_md_name);
    const EVP_MD* md = EVP_get_digestbyname(name.c_str());
    if (md == nullptr) {
        throw std::runtime_error("unknown OpenSSL digest: " + name);
    }
    std::vector<std::uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int out_len = 0;
    if (HMAC(
            md,
            key.data(),
            static_cast<int>(key.size()),
            data.data(),
            data.size(),
            out.data(),
            &out_len) == nullptr) {
        throw std::runtime_error("OpenSSL HMAC failed");
    }
    out.resize(out_len);
    return out;
}

namespace {

std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> generate_ec_p256() {
    EVP_PKEY* raw = EVP_EC_gen("P-256");
    if (raw == nullptr) {
        throw std::runtime_error("OpenSSL EVP_EC_gen failed");
    }
    return {raw, &EVP_PKEY_free};
}

} // namespace

std::vector<std::uint8_t> self_signed_x509_der() {
    auto key = generate_ec_p256();
    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), &X509_free);
    if (!cert) {
        throw std::runtime_error("X509_new failed");
    }
    X509_set_version(cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 365 * 24 * 3600L);
    X509_set_pubkey(cert.get(), key.get());

    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(
        name,
        "CN",
        MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("kmipkit-verify-cpp"),
        -1,
        -1,
        0);
    X509_set_issuer_name(cert.get(), name);
    if (X509_sign(cert.get(), key.get(), EVP_sha256()) == 0) {
        throw std::runtime_error("X509_sign failed");
    }
    int len = i2d_X509(cert.get(), nullptr);
    if (len <= 0) {
        throw std::runtime_error("i2d_X509 failed");
    }
    std::vector<std::uint8_t> der(static_cast<std::size_t>(len));
    unsigned char* p = der.data();
    i2d_X509(cert.get(), &p);
    return der;
}

std::vector<std::uint8_t> pkcs10_csr_der() {
    auto key = generate_ec_p256();
    std::unique_ptr<X509_REQ, decltype(&X509_REQ_free)> req(X509_REQ_new(), &X509_REQ_free);
    if (!req) {
        throw std::runtime_error("X509_REQ_new failed");
    }
    X509_REQ_set_version(req.get(), 0);
    X509_REQ_set_pubkey(req.get(), key.get());
    X509_NAME* name = X509_REQ_get_subject_name(req.get());
    X509_NAME_add_entry_by_txt(
        name,
        "CN",
        MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("kmipkit-verify-cpp"),
        -1,
        -1,
        0);
    if (X509_REQ_sign(req.get(), key.get(), EVP_sha256()) == 0) {
        throw std::runtime_error("X509_REQ_sign failed");
    }
    int len = i2d_X509_REQ(req.get(), nullptr);
    if (len <= 0) {
        throw std::runtime_error("i2d_X509_REQ failed");
    }
    std::vector<std::uint8_t> der(static_cast<std::size_t>(len));
    unsigned char* p = der.data();
    i2d_X509_REQ(req.get(), &p);
    return der;
}

} // namespace kmipkit::verify::local
