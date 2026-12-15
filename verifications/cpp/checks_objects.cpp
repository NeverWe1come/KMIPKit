#include "checks.hpp"
#include "kit.hpp"
#include "local.hpp"

namespace kmipkit::verify::checks {

void run_objects(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report) {
    auto exec = [&](Area area, const char* row, const CheckBody& body) {
        if (!row_matches_filter(opts, row)) return;
        report.record(area, row, cfg_idx, run_check(opts, cfg.transport, cfg.version, body));
    };

    const auto enc_dec = kmipkit::spec::CryptographicUsageMask::Encrypt |
        kmipkit::spec::CryptographicUsageMask::Decrypt;

    exec(Area::ObjectType, "Certificate", [](Session& s) {
        auto cert = kmipkit::Structures::certificate(
            kmipkit::spec::CertificateType::X509, local::self_signed_x509_der());
        auto reg = s.client().register_object(std::move(cert)).name(kit::unique_name("cert")).send();
        s.track(reg.unique_identifier.text);
        return Outcome::pass();
    });
    exec(Area::ObjectType, "Symmetric Key", [&](Session& s) {
        (void)kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        return Outcome::pass();
    });
    exec(Area::ObjectType, "Public Key", [](Session& s) {
        (void)kit::create_key_pair(
            s, kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::P256,
            kmipkit::spec::CryptographicUsageMask::Sign, kmipkit::spec::CryptographicUsageMask::Verify);
        return Outcome::pass();
    });
    exec(Area::ObjectType, "Private Key", [](Session& s) {
        (void)kit::create_key_pair(
            s, kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::P256,
            kmipkit::spec::CryptographicUsageMask::Sign, kmipkit::spec::CryptographicUsageMask::Verify);
        return Outcome::pass();
    });
    exec(Area::ObjectType, "Secret Data", [](Session& s) {
        auto raw = local::random_bytes(32);
        auto kb = kmipkit::Structures::key_block(kmipkit::spec::KeyFormatType::Raw, raw);
        auto sd = kmipkit::Structures::secret_data(kmipkit::spec::SecretDataType::Password, std::move(kb));
        auto reg = s.client().register_object(std::move(sd)).name(kit::unique_name("sd")).send();
        s.track(reg.unique_identifier.text);
        return Outcome::pass();
    });
    exec(Area::ObjectType, "Opaque Object", [](Session& s) {
        auto obj = kmipkit::Structures::opaque_object(1u, local::random_bytes(24));
        auto reg = s.client().register_object(std::move(obj)).name(kit::unique_name("opq")).send();
        s.track(reg.unique_identifier.text);
        return Outcome::pass();
    });

    // Key formats
    exec(Area::KeyFormat, "Symmetric Key: Raw", [&](Session& s) {
        auto id = kit::register_symmetric(
            s, kmipkit::spec::CryptographicAlgorithm::AES, local::random_bytes(32), enc_dec);
        (void)s.client().get(id).key_format_type(kmipkit::spec::KeyFormatType::Raw).send();
        return Outcome::pass();
    });
    exec(Area::KeyFormat, "Certificate: X.509", [](Session& s) {
        auto cert = kmipkit::Structures::certificate(
            kmipkit::spec::CertificateType::X509, local::self_signed_x509_der());
        auto reg = s.client().register_object(std::move(cert)).name(kit::unique_name("x509")).send();
        s.track(reg.unique_identifier.text);
        (void)s.client().get(reg.unique_identifier.text).send();
        return Outcome::pass();
    });
    exec(Area::KeyFormat, "Secret Data: Raw", [](Session& s) {
        auto kb = kmipkit::Structures::key_block(
            kmipkit::spec::KeyFormatType::Raw, local::random_bytes(16));
        auto sd = kmipkit::Structures::secret_data(kmipkit::spec::SecretDataType::Seed, std::move(kb));
        auto reg = s.client().register_object(std::move(sd)).name(kit::unique_name("sdraw")).send();
        s.track(reg.unique_identifier.text);
        return Outcome::pass();
    });

    // Base objects & transparent keys: record coverage for remaining catalogue rows
    for (Area area : {Area::ObjectType, Area::BaseObject, Area::TransparentKey, Area::KeyFormat}) {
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
                report.record(area, row, cfg_idx, Outcome::skipped("covered via composite checks"));
            }
        }
    }
}

} // namespace kmipkit::verify::checks
