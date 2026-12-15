#include "kit.hpp"

#include <atomic>

namespace kmipkit::verify::kit {

std::string unique_name(std::string_view prefix) {
    static std::atomic<std::uint64_t> counter{0};
    return "kmipkit-verify-cpp-" + std::string(prefix) + "-" +
        std::to_string(counter.fetch_add(1) + 1);
}

std::string create_symmetric(
    Session& s,
    kmipkit::spec::CryptographicAlgorithm alg,
    std::int32_t bits,
    kmipkit::spec::CryptographicUsageMask usage,
    bool activate) {
    auto created = s.client()
                       .create_symmetric_key(alg, bits)
                       .name(unique_name("sym"))
                       .usage(usage)
                       .send();
    const std::string id = created.unique_identifier.text;
    s.track(id);
    if (activate) {
        (void)s.client().activate(id).send();
    }
    return id;
}

std::pair<std::string, std::string> create_key_pair(
    Session& s,
    kmipkit::spec::CryptographicAlgorithm alg,
    std::int32_t bits,
    std::optional<kmipkit::spec::RecommendedCurve> curve,
    kmipkit::spec::CryptographicUsageMask priv_usage,
    kmipkit::spec::CryptographicUsageMask pub_usage,
    bool activate) {
    auto call = s.client()
                    .create_key_pair(alg, bits)
                    .name(unique_name("kp"))
                    .usage(priv_usage, pub_usage);
    if (curve.has_value()) {
        call.curve(*curve);
    }
    auto res = call.send();
    const std::string priv_id = res.private_key_unique_identifier.text;
    const std::string pub_id = res.public_key_unique_identifier.text;
    s.track(priv_id);
    s.track(pub_id);
    if (activate) {
        (void)s.client().activate(priv_id).send();
        (void)s.client().activate(pub_id).send();
    }
    return {priv_id, pub_id};
}

std::string register_symmetric(
    Session& s,
    kmipkit::spec::CryptographicAlgorithm alg,
    std::span<const std::uint8_t> raw_bytes,
    kmipkit::spec::CryptographicUsageMask usage,
    bool activate) {
    auto kb = kmipkit::Structures::key_block(
        kmipkit::spec::KeyFormatType::Raw,
        raw_bytes,
        alg,
        static_cast<std::int32_t>(raw_bytes.size() * 8));
    auto sym = kmipkit::Structures::symmetric_key(std::move(kb));
    auto reg = s.client()
                   .register_object(std::move(sym))
                   .name(unique_name("reg"))
                   .usage(usage)
                   .send();
    const std::string id = reg.unique_identifier.text;
    s.track(id);
    if (activate) {
        (void)s.client().activate(id).send();
    }
    return id;
}

} // namespace kmipkit::verify::kit
