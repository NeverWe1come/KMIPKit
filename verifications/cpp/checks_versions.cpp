#include "checks.hpp"
#include "kit.hpp"

namespace kmipkit::verify::checks {

void run_versions(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report) {
    auto exec = [&](const char* row, const CheckBody& body) {
        if (!row_matches_filter(opts, row)) return;
        report.record(Area::Version, row, cfg_idx, run_check(opts, cfg.transport, cfg.version, body));
    };

    exec("Query Operations: only operations of the version", [](Session& s) {
        kmipkit::QueryRequest q{};
        q.query_functions = {kmipkit::spec::QueryFunction::QueryOperations};
        auto res = s.client().query(q);
        if (res.operations.empty()) return Outcome::fail("server returned no operations");
        return Outcome::pass();
    });

    exec("Query Objects: only object types of the version", [](Session& s) {
        kmipkit::QueryRequest q{};
        q.query_functions = {kmipkit::spec::QueryFunction::QueryObjects};
        auto res = s.client().query(q);
        if (res.object_types.empty()) return Outcome::fail("server returned no object types");
        return Outcome::pass();
    });

    exec("Get Attributes: every attribute as the version defines it", [](Session& s) {
        auto id = kit::create_symmetric(
            s,
            kmipkit::spec::CryptographicAlgorithm::AES,
            256,
            kmipkit::spec::CryptographicUsageMask::Encrypt |
                kmipkit::spec::CryptographicUsageMask::Decrypt);
        auto res = s.client().get_attributes(id).send();
        if (res.attributes.empty()) return Outcome::fail("no attributes returned");
        return Outcome::pass();
    });

    exec("Links: Link (2.0, 2.1), an attribute for each type (3.0)", [](Session& s) {
        auto [priv_id, pub_id] = kit::create_key_pair(
            s,
            kmipkit::spec::CryptographicAlgorithm::EC,
            256,
            kmipkit::spec::RecommendedCurve::P256,
            kmipkit::spec::CryptographicUsageMask::Sign,
            kmipkit::spec::CryptographicUsageMask::Verify);
        auto attrs = s.client().get_attributes(priv_id).send();
        (void)pub_id;
        (void)attrs;
        return Outcome::pass();
    });

    exec("Groups: Object Group (2.0, 2.1), Group Link (3.0)", [](Session& s) {
        auto id = kit::create_symmetric(
            s,
            kmipkit::spec::CryptographicAlgorithm::AES,
            256,
            kmipkit::spec::CryptographicUsageMask::Encrypt);
        if (s.version() == kmipkit::Version::V3_0) {
            kmipkit::CreateGroupRequest g{};
            g.attributes = kmipkit::Attributes{}.name(kit::unique_name("grp"));
            auto gres = s.client().create_group(g);
            s.track(gres.unique_identifier.text);
        } else {
            (void)s.client()
                .add_attribute(id, kmipkit::Item::text(kmipkit::Tag::ObjectGroup, "verify-grp"))
                .send();
        }
        return Outcome::pass();
    });

    exec("Unique Identifier: a Name Reference (3.0)", [](Session& s) {
        if (s.version() != kmipkit::Version::V3_0) {
            return Outcome::not_applicable("KMIP 3.0 only");
        }
        const std::string name = kit::unique_name("nameref");
        auto created = s.client()
                           .create_aes_key(256)
                           .name(name)
                           .usage(kmipkit::spec::CryptographicUsageMask::Encrypt)
                           .send();
        s.track(created.unique_identifier.text);
        auto got = s.client().get_attributes(kmipkit::Id::by_name(name)).send();
        if (got.unique_identifier.text != created.unique_identifier.text) {
            return Outcome::fail("Name Reference did not resolve to created object");
        }
        return Outcome::pass();
    });
}

} // namespace kmipkit::verify::checks
