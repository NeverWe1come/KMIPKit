#include "test_harness.hpp"

#include <atomic>
#include <thread>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

class RecordingTransport : public CustomTransport {
public:
    struct State {
        std::atomic<int> requests_seen{0};
        std::atomic<bool> closed{false};
        std::vector<std::uint8_t> last_request{};
    };

    RecordingTransport(std::vector<std::uint8_t> canned_response, std::shared_ptr<State> state)
        : response_(std::move(canned_response)), state_(std::move(state)) {}

    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        state_->requests_seen.fetch_add(1);
        state_->last_request.assign(request.begin(), request.end());
        return response_;
    }

    void close() noexcept override { state_->closed.store(true); }

private:
    std::vector<std::uint8_t> response_;
    std::shared_ptr<State> state_;
};

} // namespace

int main() {
    auto server = TestServer::start();

    return run_suite("Client", {
        {"tls_lifecycle_and_operations", [&] {
            auto client = Client::connect(server.tls_options());
            KMIP_CHECK(client.is_open());
            KMIP_CHECK_EQ(client.version(), Version::V2_1);

            CreateRequest req{};
            req.object_type = spec::ObjectType::SymmetricKey;
            req.attributes
                .cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
                .cryptographic_length(256)
                .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
                .name("cpp-test-key");

            auto created = client.create(req);
            KMIP_CHECK(!created.unique_identifier.empty());

            auto activated = client.activate({.unique_identifier = created.unique_identifier});
            KMIP_CHECK_EQ(activated.unique_identifier.text, created.unique_identifier.text);

            const std::vector<std::uint8_t> plain = {'h', 'e', 'l', 'l', 'o', ' ', 'c', '+', '+'};
            EncryptRequest enc_req{};
            enc_req.unique_identifier = created.unique_identifier;
            enc_req.data = OperationData::of(plain);
            auto enc_res = client.encrypt(enc_req);
            KMIP_CHECK(enc_res.data.has_value());

            DecryptRequest dec_req{};
            dec_req.unique_identifier = created.unique_identifier;
            dec_req.data = OperationData::of(enc_res.data->span());
            dec_req.iv_counter_nonce = enc_res.iv_counter_nonce;
            auto dec_res = client.decrypt(dec_req);
            KMIP_CHECK(dec_res.data.has_value());
            KMIP_CHECK(dec_res.data->constant_time_equals(plain));

            auto retired = client.retire(
                created.unique_identifier.text,
                Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation));
            KMIP_CHECK_EQ(retired.unique_identifier.text, created.unique_identifier.text);
        }},
        {"https_kmip30_all_encodings", [&] {
            for (Encoding enc : {Encoding::Ttlv, Encoding::Json, Encoding::Xml}) {
                auto client = Client::connect(server.https_options(enc));
                KMIP_CHECK_EQ(client.version(), Version::V3_0);

                QueryRequest q{};
                q.query_functions = {spec::QueryFunction::QueryOperations};
                auto res = client.query(q);
                KMIP_CHECK(!res.operations.empty());
            }
        }},
        {"in_memory_pem_encrypted_key_and_pkcs12", [&] {
            // In-memory PEM + encrypted private key
            {
                ClientOptions opts{};
                opts.host = "127.0.0.1";
                opts.port = server.port;
                opts.server_name = "localhost";
                opts.ca_pem = read_file_bytes(server.dir / "ca.pem");
                opts.certificate_pem = read_file_bytes(server.dir / "client.pem");
                opts.key_pem = Secret(read_file_bytes(server.dir / "client-encrypted.key"));
                opts.key_passphrase = Secret("kmipkit test passphrase");
                auto client = Client::connect(opts);
                auto dv = client.discover_versions({});
                KMIP_CHECK(!dv.protocol_versions.empty());
                opts.wipe();
            }
            // In-memory unencrypted PEM
            {
                ClientOptions opts{};
                opts.host = "127.0.0.1";
                opts.port = server.port;
                opts.server_name = "localhost";
                opts.ca_pem = read_file_bytes(server.dir / "ca.pem");
                opts.certificate_pem = read_file_bytes(server.dir / "client.pem");
                opts.key_pem = Secret(read_file_bytes(server.dir / "client.key"));
                auto client = Client::connect(opts);
                auto dv = client.discover_versions({});
                KMIP_CHECK(!dv.protocol_versions.empty());
                opts.wipe();
            }
        }},
        {"batch_and_placeholders", [&] {
            auto client = Client::connect(server.tls_options());
            auto batch = client.batch();
            batch.error_continuation(spec::BatchErrorContinuationOption::Stop);
            Settings bs{};
            bs.unreadable_attributes = UnreadableAttributes::Keep;
            batch.settings(bs);

            auto create_req = client.create_aes_key(256)
                .name("batch-key")
                .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
                .into_request();
            auto r_create = batch.add(create_req);
            auto r_act = batch.add_activate({.unique_identifier = Batch::id_placeholder()});
            auto r_attrs = batch.add_get_attributes({
                .unique_identifier = Batch::id_placeholder(),
                .attribute_references = {Structures::attribute_reference(Tag::State)},
            });

            auto results = batch.send();
            KMIP_CHECK_EQ(results.count(), std::size_t{3});
            auto created = results.get(r_create);
            auto activated = results.get(r_act);
            auto attrs = results.get(r_attrs);
            KMIP_CHECK_EQ(created.unique_identifier.text, activated.unique_identifier.text);
            KMIP_CHECK(attrs.attributes.state().has_value());
            KMIP_CHECK_EQ(*attrs.attributes.state(), spec::State::Active);

            client.retire(created.unique_identifier.text);
        }},
        {"pool_threads_and_try_get", [&] {
            auto pool = Pool::open(server.tls_options(), 2);
            KMIP_CHECK_EQ(pool.size(), std::size_t{2});

            auto c1 = pool.get();
            auto c2 = pool.try_get();
            KMIP_CHECK(c2.has_value());
            auto c3 = pool.try_get();
            KMIP_CHECK(!c3.has_value());

            auto dv1 = c1.discover_versions({});
            auto dv2 = c2->discover_versions({});
            KMIP_CHECK(!dv1.protocol_versions.empty());
            KMIP_CHECK(!dv2.protocol_versions.empty());

            c2.reset();
            auto c4 = pool.try_get();
            KMIP_CHECK(c4.has_value());
        }},
        {"send_raw_validate_preview_settings_and_trace", [&] {
            std::atomic<int> req_events{0};
            std::atomic<int> res_events{0};
            auto opts = server.tls_options();
            opts.trace = [&](const TraceEvent& ev) {
                if (ev.kind == EventKind::Request) req_events.fetch_add(1);
                if (ev.kind == EventKind::Response) res_events.fetch_add(1);
            };
            auto client = Client::connect(opts);

            QueryRequest q{};
            q.query_functions = {spec::QueryFunction::QueryOperations};
            client.validate_request(q);
            const std::string preview = client.preview_request(q);
            KMIP_CHECK(!preview.empty());

            auto raw = client.send_raw(q);
            KMIP_CHECK(!raw.empty());

            Settings s{};
            s.unreadable_attributes = UnreadableAttributes::Keep;
            client.set_settings(s);
            auto current = client.settings();
            KMIP_CHECK(current.unreadable_attributes == UnreadableAttributes::Keep);

            KMIP_CHECK(req_events.load() >= 1);
            KMIP_CHECK(res_events.load() >= 1);
        }},
        {"custom_transport_closes_on_dispose", [&] {
            auto state = std::make_shared<RecordingTransport::State>();
            auto transport = std::make_unique<RecordingTransport>(
                std::vector<std::uint8_t>{0x00, 0x01}, state);
            {
                auto client = Client::over(std::move(transport), Version::V2_1);
                bool threw = false;
                try {
                    (void)client.discover_versions({});
                } catch (const Error&) {
                    threw = true;
                }
                KMIP_CHECK(threw);
                KMIP_CHECK_EQ(state->requests_seen.load(), 1);
                KMIP_CHECK(!state->last_request.empty());
                KMIP_CHECK(!state->closed.load());
                client.close();
                KMIP_CHECK(state->closed.load());
            }
        }},
    });
}
