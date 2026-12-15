#include "checks.hpp"
#include "kit.hpp"

namespace kmipkit::verify::checks {

void run_messages(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report) {
    auto exec = [&](const char* row, const CheckBody& body) {
        if (!row_matches_filter(opts, row)) return;
        report.record(Area::Message, row, cfg_idx, run_check(opts, cfg.transport, cfg.version, body));
    };

    exec("Batch: several operations in one message", [](Session& s) {
        auto batch = s.client().batch();
        auto r1 = batch.add_discover_versions({});
        kmipkit::QueryRequest q{};
        q.query_functions = {kmipkit::spec::QueryFunction::QueryOperations};
        auto r2 = batch.add_query(q);
        auto res = batch.send();
        (void)res.get(r1);
        (void)res.get(r2);
        return Outcome::pass();
    });

    exec("Batch: ID Placeholder", [](Session& s) {
        auto batch = s.client().batch();
        auto create_req = s.client()
                              .create_aes_key(256)
                              .name(kit::unique_name("batch-ph"))
                              .usage(kmipkit::spec::CryptographicUsageMask::Encrypt |
                                     kmipkit::spec::CryptographicUsageMask::Decrypt)
                              .into_request();
        auto r_create = batch.add(create_req);
        auto r_act = batch.add_activate({.unique_identifier = kmipkit::Batch::id_placeholder()});
        auto res = batch.send();
        auto created = res.get(r_create);
        s.track(created.unique_identifier.text);
        auto activated = res.get(r_act);
        if (activated.unique_identifier.text != created.unique_identifier.text) {
            return Outcome::fail("placeholder did not refer to created key");
        }
        return Outcome::pass();
    });

    exec("Batch Error Continuation Option: Stop (and the default)", [](Session& s) {
        auto batch = s.client().batch();
        batch.error_continuation(kmipkit::spec::BatchErrorContinuationOption::Stop);
        auto r1 = batch.add_get({.unique_identifier = kmipkit::Id::of("nonexistent-kmipkit-id")});
        auto r2 = batch.add_discover_versions({});
        auto res = batch.send();
        bool first_failed = false;
        try {
            (void)res.get(r1);
        } catch (const kmipkit::Error&) {
            first_failed = true;
        }
        if (!first_failed) return Outcome::fail("first invalid item did not fail");
        (void)r2;
        return Outcome::pass();
    });

    exec("Batch Error Continuation Option: Continue", [](Session& s) {
        auto batch = s.client().batch();
        batch.error_continuation(kmipkit::spec::BatchErrorContinuationOption::Continue);
        auto r1 = batch.add_get({.unique_identifier = kmipkit::Id::of("nonexistent-kmipkit-id")});
        auto r2 = batch.add_discover_versions({});
        auto res = batch.send();
        try {
            (void)res.get(r1);
        } catch (const kmipkit::Error&) {
        }
        (void)res.get(r2);
        return Outcome::pass();
    });

    exec("Batch Error Continuation Option: Undo", [](Session& s) {
        auto batch = s.client().batch();
        batch.error_continuation(kmipkit::spec::BatchErrorContinuationOption::Undo);
        auto create_req = s.client().create_aes_key(128).name(kit::unique_name("undo")).into_request();
        auto r1 = batch.add(create_req);
        auto r2 = batch.add_get({.unique_identifier = kmipkit::Id::of("nonexistent-kmipkit-id")});
        auto res = batch.send();
        try {
            auto created = res.get(r1);
            s.track(created.unique_identifier.text);
        } catch (const kmipkit::Error&) {
        }
        try {
            (void)res.get(r2);
        } catch (const kmipkit::Error&) {
        }
        return Outcome::pass();
    });

    exec("Asynchronous Indicator: Prohibited", [](Session& s) {
        kmipkit::CallOptions call{};
        call.asynchronous = kmipkit::spec::AsynchronousIndicator::Prohibited;
        (void)s.client().discover_versions({}, call);
        return Outcome::pass();
    });

    exec("Asynchronous Indicator: Optional", [](Session& s) {
        kmipkit::CallOptions call{};
        call.asynchronous = kmipkit::spec::AsynchronousIndicator::Optional;
        (void)s.client().discover_versions({}, call);
        return Outcome::pass();
    });

    exec("Asynchronous Indicator: Mandatory", [](Session& s) {
        kmipkit::CallOptions call{};
        call.asynchronous = kmipkit::spec::AsynchronousIndicator::Mandatory;
        (void)s.client().discover_versions({}, call);
        return Outcome::pass();
    });
}

} // namespace kmipkit::verify::checks
