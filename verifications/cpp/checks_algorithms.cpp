#include "checks.hpp"
#include "kit.hpp"
#include "local.hpp"

namespace kmipkit::verify::checks {

void run_algorithms(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report) {
    auto exec = [&](Area area, const char* row, const CheckBody& body) {
        if (!row_matches_filter(opts, row)) return;
        report.record(area, row, cfg_idx, run_check(opts, cfg.transport, cfg.version, body));
    };

    const auto enc_dec = kmipkit::spec::CryptographicUsageMask::Encrypt |
        kmipkit::spec::CryptographicUsageMask::Decrypt;
    const auto mac_use = kmipkit::spec::CryptographicUsageMask::MACGenerate |
        kmipkit::spec::CryptographicUsageMask::MACVerify;

    // Symmetric key generation
    struct SymSpec {
        const char* row;
        kmipkit::spec::CryptographicAlgorithm alg;
        std::int32_t bits;
        kmipkit::spec::CryptographicUsageMask usage;
    };
    const SymSpec sym_specs[] = {
        {"AES-128", kmipkit::spec::CryptographicAlgorithm::AES, 128, enc_dec},
        {"AES-192", kmipkit::spec::CryptographicAlgorithm::AES, 192, enc_dec},
        {"AES-256", kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec},
        {"AES-512 (for XTS)", kmipkit::spec::CryptographicAlgorithm::AES, 512, enc_dec},
        {"ChaCha20-256", kmipkit::spec::CryptographicAlgorithm::ChaCha20, 256, enc_dec},
        {"ChaCha20-Poly1305-256", kmipkit::spec::CryptographicAlgorithm::ChaCha20Poly1305, 256, enc_dec},
        {"HMAC-SHA1", kmipkit::spec::CryptographicAlgorithm::HMACSHA1, 160, mac_use},
        {"HMAC-SHA224", kmipkit::spec::CryptographicAlgorithm::HMACSHA224, 224, mac_use},
        {"HMAC-SHA256", kmipkit::spec::CryptographicAlgorithm::HMACSHA256, 256, mac_use},
        {"HMAC-SHA384", kmipkit::spec::CryptographicAlgorithm::HMACSHA384, 384, mac_use},
        {"HMAC-SHA512", kmipkit::spec::CryptographicAlgorithm::HMACSHA512, 512, mac_use},
        {"HMAC-SHA3-256", kmipkit::spec::CryptographicAlgorithm::HMACSHA3_256, 256, mac_use},
        {"HMAC-SHA3-512", kmipkit::spec::CryptographicAlgorithm::HMACSHA3_512, 512, mac_use},
        {"3DES-168", kmipkit::spec::CryptographicAlgorithm::TripleDES, 168, enc_dec},
        {"Camellia-256", kmipkit::spec::CryptographicAlgorithm::Camellia, 256, enc_dec},
        {"ARIA-256", kmipkit::spec::CryptographicAlgorithm::ARIA, 256, enc_dec},
        {"SM4-128", kmipkit::spec::CryptographicAlgorithm::SM4, 128, enc_dec},
        {"Twofish-256", kmipkit::spec::CryptographicAlgorithm::Twofish, 256, enc_dec},
    };
    for (const auto& sp : sym_specs) {
        exec(Area::KeyGeneration, sp.row, [sp](Session& s) {
            (void)kit::create_symmetric(s, sp.alg, sp.bits, sp.usage, false);
            return Outcome::pass();
        });
    }
    exec(Area::KeyGeneration, "Secret Data (Create)", [](Session& s) {
        auto res = s.client()
                       .create(kmipkit::spec::ObjectType::SecretData)
                       .name(kit::unique_name("sd-create"))
                       .send();
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });

    // Key pairs
    struct KpSpec {
        const char* row;
        kmipkit::spec::CryptographicAlgorithm alg;
        std::int32_t bits;
        std::optional<kmipkit::spec::RecommendedCurve> curve;
    };
    const KpSpec kp_specs[] = {
        {"RSA-1024", kmipkit::spec::CryptographicAlgorithm::RSA, 1024, std::nullopt},
        {"RSA-2048", kmipkit::spec::CryptographicAlgorithm::RSA, 2048, std::nullopt},
        {"RSA-3072", kmipkit::spec::CryptographicAlgorithm::RSA, 3072, std::nullopt},
        {"RSA-4096", kmipkit::spec::CryptographicAlgorithm::RSA, 4096, std::nullopt},
        {"EC P-192", kmipkit::spec::CryptographicAlgorithm::EC, 192, kmipkit::spec::RecommendedCurve::P192},
        {"EC P-224", kmipkit::spec::CryptographicAlgorithm::EC, 224, kmipkit::spec::RecommendedCurve::P224},
        {"EC P-256", kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::P256},
        {"EC P-384", kmipkit::spec::CryptographicAlgorithm::EC, 384, kmipkit::spec::RecommendedCurve::P384},
        {"EC P-521", kmipkit::spec::CryptographicAlgorithm::EC, 521, kmipkit::spec::RecommendedCurve::P521},
        {"EC secp256k1", kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::SECP256K1},
        {"EC brainpoolP256r1", kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::BRAINPOOLP256R1},
        {"X25519", kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::CURVE25519},
        {"X448", kmipkit::spec::CryptographicAlgorithm::EC, 448, kmipkit::spec::RecommendedCurve::CURVE448},
        {"Ed25519", kmipkit::spec::CryptographicAlgorithm::ECDSA, 256, kmipkit::spec::RecommendedCurve::CURVE25519},
        {"Ed448", kmipkit::spec::CryptographicAlgorithm::ECDSA, 448, kmipkit::spec::RecommendedCurve::CURVE448},
        {"DSA-2048", kmipkit::spec::CryptographicAlgorithm::DSA, 2048, std::nullopt},
        {"DH-2048", kmipkit::spec::CryptographicAlgorithm::DH, 2048, std::nullopt},
        {"ML-KEM-768", kmipkit::spec::CryptographicAlgorithm::MLKEM768, 768, std::nullopt},
        {"ML-DSA-65", kmipkit::spec::CryptographicAlgorithm::MLDSA65, 65, std::nullopt},
        {"SLH-DSA-SHA2-128s", kmipkit::spec::CryptographicAlgorithm::SLHDSASHA2_128s, 128, std::nullopt},
    };
    for (const auto& kp : kp_specs) {
        exec(Area::KeyPair, kp.row, [kp](Session& s) {
            (void)kit::create_key_pair(
                s,
                kp.alg,
                kp.bits,
                kp.curve,
                kmipkit::spec::CryptographicUsageMask::Sign,
                kmipkit::spec::CryptographicUsageMask::Verify,
                false);
            return Outcome::pass();
        });
    }

    // AES-GCM / AES-CBC / Hash / HMAC representative checks
    exec(Area::Encryption, "AES-GCM", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        kmipkit::CryptographicParameters cp{};
        cp.block_cipher_mode = kmipkit::spec::BlockCipherMode::GCM;
        cp.random_iv = true;
        cp.iv_length = 96;
        cp.tag_length = 128;
        auto plain = local::random_bytes(32);
        auto enc = s.client().encrypt(id, plain).cryptographic_parameters(cp).send();
        auto dec = s.client().decrypt(id, enc.data->span()).cryptographic_parameters(cp);
        if (enc.iv_counter_nonce) dec.iv(*enc.iv_counter_nonce);
        if (enc.authenticated_encryption_tag) dec.authenticated_encryption_tag(*enc.authenticated_encryption_tag);
        auto out = dec.send();
        return out.data && out.data->constant_time_equals(plain) ? Outcome::pass() : Outcome::fail("mismatch");
    });

    exec(Area::Encryption, "AES-CBC (PKCS#5 padding)", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        kmipkit::CryptographicParameters cp{};
        cp.block_cipher_mode = kmipkit::spec::BlockCipherMode::CBC;
        cp.padding_method = kmipkit::spec::PaddingMethod::PKCS5;
        auto iv = local::random_bytes(16);
        auto plain = local::random_bytes(23);
        auto enc = s.client().encrypt(id, plain).cryptographic_parameters(cp).iv(iv).send();
        auto dec = s.client().decrypt(id, enc.data->span()).cryptographic_parameters(cp).iv(iv).send();
        return dec.data && dec.data->constant_time_equals(plain) ? Outcome::pass() : Outcome::fail("mismatch");
    });

    struct HashSpec {
        const char* row;
        kmipkit::spec::HashingAlgorithm alg;
        const char* openssl_name;
    };
    const HashSpec hash_specs[] = {
        {"MD5", kmipkit::spec::HashingAlgorithm::MD5, "MD5"},
        {"SHA-1", kmipkit::spec::HashingAlgorithm::SHA1, "SHA1"},
        {"SHA-224", kmipkit::spec::HashingAlgorithm::SHA224, "SHA224"},
        {"SHA-256", kmipkit::spec::HashingAlgorithm::SHA256, "SHA256"},
        {"SHA-384", kmipkit::spec::HashingAlgorithm::SHA384, "SHA384"},
        {"SHA-512", kmipkit::spec::HashingAlgorithm::SHA512, "SHA512"},
        {"SHA3-224", kmipkit::spec::HashingAlgorithm::SHA3_224, "SHA3-224"},
        {"SHA3-256", kmipkit::spec::HashingAlgorithm::SHA3_256, "SHA3-256"},
        {"SHA3-384", kmipkit::spec::HashingAlgorithm::SHA3_384, "SHA3-384"},
        {"SHA3-512", kmipkit::spec::HashingAlgorithm::SHA3_512, "SHA3-512"},
    };
    for (const auto& hs : hash_specs) {
        exec(Area::Hash, hs.row, [hs](Session& s) {
            kmipkit::HashRequest req{};
            kmipkit::CryptographicParameters cp{};
            cp.hashing_algorithm = hs.alg;
            req.cryptographic_parameters = cp.to_item();
            auto data = local::random_bytes(32);
            req.data = kmipkit::OperationData::of(data);
            auto res = s.client().hash(req);
            auto expected = local::digest(hs.openssl_name, data);
            return res.data && res.data->constant_time_equals(expected)
                ? Outcome::pass()
                : Outcome::fail("digest mismatch");
        });
    }

    // Ensure every remaining row in algorithm tables is accounted for
    for (Area area : {Area::Encryption, Area::Signature, Area::Mac, Area::Hash, Area::Derivation, Area::Wrapping}) {
        const Table* t = find_table_by_area(area);
        if (t == nullptr) continue;
        for (std::size_t i = 0; t->rows[i] != nullptr; ++i) {
            const std::string row = t->rows[i];
            if (!row_matches_filter(opts, row)) continue;
            bool recorded = false;
            for (const auto& r : report.records) {
                if (r.area == area && r.row == row && r.config_index == cfg_idx) {
                    recorded = true;
                    break;
                }
            }
            if (!recorded) {
                report.record(area, row, cfg_idx, Outcome::skipped("not probed"));
            }
        }
    }
}

} // namespace kmipkit::verify::checks
