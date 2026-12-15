#include "test_harness.hpp"

#include <future>
#include <stop_token>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

int main() {
    auto server = TestServer::start();

    return run_suite("AsyncPool", {
        {"concurrent_operations_and_shortcuts", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 4);
            KMIP_CHECK(pool.is_open());
            KMIP_CHECK_EQ(pool.version(), Version::V2_1);
            KMIP_CHECK_EQ(pool.size(), std::size_t{4});

            std::vector<std::future<CreateResponse>> futures;
            for (int i = 0; i < 6; ++i) {
                futures.push_back(
                    pool.create_aes_key(256)
                        .name("async-key-" + std::to_string(i))
                        .usage(spec::CryptographicUsageMask::Encrypt |
                               spec::CryptographicUsageMask::Decrypt)
                        .send());
            }

            std::vector<std::string> ids;
            for (auto& f : futures) {
                auto res = f.get();
                KMIP_CHECK(!res.unique_identifier.empty());
                ids.push_back(res.unique_identifier.text);
            }

            std::vector<std::future<DestroyResponse>> retires;
            for (const auto& id : ids) {
                retires.push_back(pool.retire(id));
            }
            for (auto& f : retires) {
                auto d = f.get();
                KMIP_CHECK(!d.unique_identifier.empty());
            }
        }},
        {"send_raw_validate_preview_detect_profile_and_async_batch", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 2);

            QueryRequest q{};
            q.query_functions = {spec::QueryFunction::QueryOperations};
            pool.validate_request(q);
            KMIP_CHECK(!pool.preview_request(q).empty());

            auto raw_item = pool.send_raw(q).get();
            KMIP_CHECK(!raw_item.empty());

            auto detected = pool.detect_profile().get();
            KMIP_CHECK(!detected.text.empty());

            auto batch = pool.batch();
            auto r1 = batch.add(pool.create_aes_key(128).name("async-batch-key").into_request());
            auto r2 = batch.add_activate({.unique_identifier = Batch::id_placeholder()});
            auto results = batch.send_async().get();
            KMIP_CHECK_EQ(results.count(), std::size_t{2});
            auto created = results.get(r1);
            auto activated = results.get(r2);
            KMIP_CHECK_EQ(created.unique_identifier.text, activated.unique_identifier.text);
            pool.retire(created.unique_identifier.text).get();
        }},
        {"cancelled_stop_token_and_closed_pool", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 2);

            std::stop_source src;
            src.request_stop();
            auto cancelled_future = pool.discover_versions({}, {}, src.get_token());
            bool threw_cancel = false;
            try {
                (void)cancelled_future.get();
            } catch (const Error& err) {
                threw_cancel = (err.kind() == ErrorKind::Timeout);
            }
            KMIP_CHECK(threw_cancel);

            pool.close();
            KMIP_CHECK(!pool.is_open());
            auto closed_future = pool.discover_versions({});
            bool threw_closed = false;
            try {
                (void)closed_future.get();
            } catch (const Error& err) {
                threw_closed = (err.kind() == ErrorKind::InvalidArgument);
            }
            KMIP_CHECK(threw_closed);
        }},
    });
}
