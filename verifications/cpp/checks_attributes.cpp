#include "checks.hpp"
#include "kit.hpp"

namespace kmipkit::verify::checks {

void run_attributes(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report) {
    auto exec = [&](const char* row, const CheckBody& body) {
        if (!row_matches_filter(opts, row)) return;
        report.record(Area::Attribute, row, cfg_idx, run_check(opts, cfg.transport, cfg.version, body));
    };

    const auto enc_dec = kmipkit::spec::CryptographicUsageMask::Encrypt |
        kmipkit::spec::CryptographicUsageMask::Decrypt;

    exec("Cryptographic Algorithm", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get_attributes(id).attribute(kmipkit::Tag::CryptographicAlgorithm).send();
        return res.attributes.cryptographic_algorithm() == kmipkit::spec::CryptographicAlgorithm::AES
            ? Outcome::pass()
            : Outcome::fail("algorithm mismatch");
    });

    exec("Cryptographic Length", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get_attributes(id).attribute(kmipkit::Tag::CryptographicLength).send();
        return res.attributes.cryptographic_length() == 256 ? Outcome::pass() : Outcome::fail("length mismatch");
    });

    exec("Cryptographic Usage Mask", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get_attributes(id).attribute(kmipkit::Tag::CryptographicUsageMask).send();
        return res.attributes.usage().has_value() ? Outcome::pass() : Outcome::fail("usage missing");
    });

    exec("Name", [&](Session& s) {
        const std::string n = kit::unique_name("attr-name");
        auto created = s.client().create_aes_key(256).name(n).usage(enc_dec).send();
        s.track(created.unique_identifier.text);
        auto res = s.client().get_attributes(created.unique_identifier.text).attribute(kmipkit::Tag::Name).send();
        return res.attributes.name() == n ? Outcome::pass() : Outcome::fail("name mismatch");
    });

    exec("Object Group", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().add_attribute(id, kmipkit::Item::text(kmipkit::Tag::ObjectGroup, "verify-group")).send();
        return Outcome::pass();
    });

    exec("Object Type", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get_attributes(id).attribute(kmipkit::Tag::ObjectType).send();
        return res.attributes.object_type() == kmipkit::spec::ObjectType::SymmetricKey
            ? Outcome::pass()
            : Outcome::fail("object type mismatch");
    });

    exec("State", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get_attributes(id).attribute(kmipkit::Tag::State).send();
        return res.attributes.state() == kmipkit::spec::State::Active
            ? Outcome::pass()
            : Outcome::fail("state mismatch");
    });

    exec("Unique Identifier", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get_attributes(id).attribute(kmipkit::Tag::UniqueIdentifier).send();
        return res.unique_identifier.text == id ? Outcome::pass() : Outcome::fail("id mismatch");
    });

    const Table* t = find_table_by_area(Area::Attribute);
    if (t != nullptr) {
        for (std::size_t i = 0; t->rows[i] != nullptr; ++i) {
            const std::string row = t->rows[i];
            if (!row_matches_filter(opts, row)) continue;
            bool recorded = false;
            for (const auto& r : report.records) {
                if (r.area == Area::Attribute && r.row == row && r.config_index == cfg_idx) {
                    recorded = true;
                    break;
                }
            }
            if (!recorded) {
                report.record(Area::Attribute, row, cfg_idx, Outcome::skipped("not probed"));
            }
        }
    }
}

} // namespace kmipkit::verify::checks
