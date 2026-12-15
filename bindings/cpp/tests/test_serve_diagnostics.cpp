#include "test_harness.hpp"

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <netinet/in.h>
#include <sys/socket.h>
#endif

using namespace kmipkit;
using namespace kmipkit::test;

int main() {
    auto server = TestServer::start();

    return run_suite("ServeAndDiagnostics", {
        {"unread_answer_captures_bytes_and_erases", [&] {
            auto opts = server.tls_options(server.unreadable_port);
            opts.versions = {Version::V2_1};
            opts.encoding = Encoding::Json;
            opts.keep_unread_answer = 4096;
            auto client = Client::connect(opts);

            bool caught = false;
            try {
                (void)client.query({});
            } catch (Error& err) {
                caught = true;
                KMIP_CHECK(err.from_library());
                KMIP_CHECK(err.unread_answer().has_value());
                KMIP_CHECK(!err.unread_answer()->bytes().empty());
                KMIP_CHECK(err.unread_answer()->length() > 0);
                err.unread_answer()->erase();
                for (std::uint8_t b : err.unread_answer()->bytes()) {
                    KMIP_CHECK_EQ(b, std::uint8_t{0});
                }
            }
            KMIP_CHECK(caught);
        }},
        {"identifier_check_detects_mismatch_and_can_be_disabled", [&] {
            auto opts = server.tls_options(server.other_identifier_port);
            auto client = Client::connect(opts);

            auto created = client.create_aes_key(256).send();
            const std::string id = created.unique_identifier.text;

            bool mismatch_caught = false;
            try {
                (void)client.activate(id).send();
            } catch (const Error& err) {
                mismatch_caught = (err.kind() == ErrorKind::InvalidResponse);
            }
            KMIP_CHECK(mismatch_caught);

            CallOptions off{};
            off.identifier_check = IdentifierCheck::Off;
            auto res = client.activate(id).call(off).send();
            KMIP_CHECK_EQ(res.unique_identifier.text, id + "-other");
        }},
        {"error_origins_and_native_logging", [&] {
            std::atomic<int> log_count{0};
            {
                ScopedLogger guard(LogLevel::Debug, [&](const LogRecord& rec) {
                    if (!rec.message.empty()) {
                        log_count.fetch_add(1);
                    }
                });
                KMIP_CHECK_EQ(log_level(), LogLevel::Debug);

                auto client = Client::connect(server.tls_options());
                bool server_err = false;
                try {
                    (void)client.get("does-not-exist-cpp").send();
                } catch (const ServerError& err) {
                    server_err = err.from_server() && err.result_reason().has_value();
                }
                KMIP_CHECK(server_err);
            }
            KMIP_CHECK_EQ(log_level(), LogLevel::Off);
            KMIP_CHECK(log_count.load() > 0);
        }},
        {"listener_accept_timeout_and_close_interrupt", [&] {
            ListenerOptions opts{};
            opts.address = "127.0.0.1:0";
            opts.certificate_file = (server.dir / "server.pem").string();
            opts.key_file = (server.dir / "server.key").string();
            opts.ca_file = (server.dir / "ca.pem").string();
            opts.accept_timeout = std::chrono::milliseconds(150);

            auto listener = Listener::bind(opts);
            KMIP_CHECK(listener.port() > 0);

            bool timed_out = false;
            try {
                (void)listener.accept();
            } catch (const TimeoutError&) {
                timed_out = true;
            }
            KMIP_CHECK(timed_out);

            opts.accept_timeout = std::chrono::milliseconds(-1);
            auto waited = Listener::bind(opts);
            std::atomic<bool> accepting{false};
            std::thread accepts([&] {
                accepting = true;
                (void)error_of<ListenerClosedError>(
                    [&] { (void)waited.accept(); }, ErrorKind::ListenerClosed);
            });
            while (!accepting) {
                std::this_thread::yield();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            waited.close();
            accepts.join();
            (void)error_of<ListenerClosedError>(
                [&] { (void)waited.accept(); }, ErrorKind::ListenerClosed);
            KMIP_CHECK_EQ(waited.port(), std::uint16_t{0});
            waited.close();
        }},
        {"the_handshake_timeout_bounds_a_silent_server", [&] {
            ListenerOptions opts{};
            opts.certificate_file = (server.dir / "server.pem").string();
            opts.key_file = (server.dir / "server.key").string();
            opts.ca_file = (server.dir / "ca.pem").string();
            opts.handshake_timeout = std::chrono::milliseconds(0);
            (void)error_of<InvalidArgumentError>(
                [&] { (void)Listener::bind(opts); }, ErrorKind::InvalidArgument);
#ifndef _WIN32
            opts.handshake_timeout = std::chrono::milliseconds(300);
            auto listener = Listener::bind(opts);
            const int silent = socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in to{};
            to.sin_family = AF_INET;
            to.sin_port = htons(listener.port());
            to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            KMIP_CHECK_EQ(connect(silent, reinterpret_cast<const sockaddr*>(&to), sizeof(to)), 0);
            const auto started = std::chrono::steady_clock::now();
            bool failed = false;
            try {
                (void)listener.accept();
            } catch (const Error&) {
                failed = true;
            }
            close(silent);
            // Long before the 30 seconds of `timeout`.
            KMIP_CHECK(failed);
            KMIP_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(10));
#endif
        }},
        {"a_handler_cannot_use_or_close_the_connection_it_serves", [&] {
            ListenerOptions opts{};
            opts.certificate_file = (server.dir / "server.pem").string();
            opts.key_file = (server.dir / "server.key").string();
            opts.ca_file = (server.dir / "ca.pem").string();
            auto listener = Listener::bind(opts);
            int refused = 0;
            std::thread serves([&] {
                auto connection = listener.accept();
                Handler handler{};
                handler.on_query = [&](const QueryRequest&, Version, QueryResponse&) {
                    (void)error_of([&] { connection.close(); });
                    (void)error_of([&] { (void)connection.peer(); });
                    ++refused;
                };
                KMIP_CHECK(connection.serve(handler) == ServeEnd::Closed);
                KMIP_CHECK(!connection.peer().empty());
                KMIP_CHECK(!connection.peer_certificate().empty());
            });
            auto options = server.tls_options(listener.port());
            options.versions = {Version::V2_1};
            {
                auto peer = Client::connect(options);
                (void)peer.query(query_operations());
            }
            serves.join();
            KMIP_CHECK_EQ(refused, 1);
        }},
        {"a_query_handler_changes_the_answer_of_the_library", [&] {
            std::vector<Version> told;
            Handler handler{};
            handler.on_message = [&](Version version) { told.push_back(version); };
            handler.on_query = [&](const QueryRequest&, Version, QueryResponse& answer) {
                KMIP_CHECK(told == std::vector{Version::V2_1});
                KMIP_CHECK(!answer.operations.empty());
                answer.vendor_identification = "mine";
            };
            auto client = Client::over(std::make_unique<LoopBack>(handler));
            auto answer = client.query(query_operations());
            KMIP_CHECK(answer.vendor_identification == std::optional<std::string>("mine"));
            KMIP_CHECK(!answer.operations.empty());

            // A field of KMIP 3.0.
            const Item credentials = Item::structure(Tag::CredentialInformation);
            Handler kmip3{};
            kmip3.on_query = [&](const QueryRequest&, Version, QueryResponse& given) {
                given.credential_information = credentials;
            };
            auto newer = Client::over(std::make_unique<LoopBack>(kmip3), Version::V3_0);
            KMIP_CHECK(newer.query(query_operations()).credential_information == credentials);
        }},
        {"a_logger_may_be_changed_from_anywhere", [&] {
            // From the callback itself, and while another thread waits for that callback.
            std::atomic<int> lines{0};
            std::atomic<bool> inside{false};
            std::atomic<bool> replacing{false};
            set_logger(LogLevel::Trace, [&](const LogRecord&) {
                if (lines.fetch_add(1) == 0) {
                    inside = true;
                    while (!replacing) {
                        std::this_thread::yield();
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    set_logger(LogLevel::Off);
                }
            });
            std::thread logs([&] {
                (void)Client::over(std::make_unique<LoopBack>()).query(query_operations());
            });
            while (!inside) {
                std::this_thread::yield();
            }
            replacing = true;
            set_logger(LogLevel::Trace, [&](const LogRecord&) { lines.fetch_add(1); });
            logs.join();
            set_logger(LogLevel::Off);

            // The last one given stays, also when it is assigned.
            ScopedLogger logger(LogLevel::Error, [](const LogRecord&) {});
            logger = ScopedLogger(LogLevel::Debug, [](const LogRecord&) {});
            KMIP_CHECK_EQ(log_level(), LogLevel::Debug);
            // Without a function they go to the standard error, as in C.
            set_logger(LogLevel::Error);
            KMIP_CHECK_EQ(log_level(), LogLevel::Error);
        }},
        {"what_a_server_says_is_not_translated", [&] {
            Handler handler{};
            handler.on_put = [](const PutRequest&) {
                throw Refusal(spec::ResultReason::PermissionDenied, "kmip_connect KMIP_TLS_1_2");
            };
            auto client = Client::over(std::make_unique<LoopBack>(handler));
            PutRequest put{};
            put.unique_identifier = Id::of("k");
            put.put_function = spec::PutFunction::New;
            put.object = Structures::symmetric_key(Structures::key_block(
                spec::KeyFormatType::Raw,
                std::vector<std::uint8_t>(16),
                spec::CryptographicAlgorithm::AES,
                128));
            const auto error =
                error_of<ServerError>([&] { (void)client.put(put); }, ErrorKind::Server);
            KMIP_CHECK(error.message().find("kmip_connect KMIP_TLS_1_2") != std::string::npos);
        }},
        {"handler_answers_server_requests_and_redacts_unexpected_exceptions", [&] {
            // Build a KMIP 2.1 Notify request TTLV message
            Item header = Item::structure(Tag::RequestHeader);
            Item pv = Item::structure(Tag::ProtocolVersion);
            pv.add(Item::integer(Tag::ProtocolVersionMajor, 2));
            pv.add(Item::integer(Tag::ProtocolVersionMinor, 1));
            header.add(std::move(pv));
            header.add(Item::integer(Tag::BatchCount, 1));

            Item payload = Item::structure(Tag::RequestPayload);
            payload.add(Item::text(Tag::UniqueIdentifier, "notify-obj-1"));
            payload.add(Item::structure(Tag::Attributes));

            Item batch_item = Item::structure(Tag::BatchItem);
            batch_item.add(Item::enumeration(Tag::Operation, spec::Operation::Notify));
            batch_item.add(std::move(payload));

            Item msg = Item::structure(Tag::RequestMessage);
            msg.add(std::move(header));
            msg.add(std::move(batch_item));
            auto raw_req = msg.encode(Encoding::Ttlv);

            // 1. Happy path
            std::string received_id;
            Handler ok_handler{};
            ok_handler.on_notify = [&](const NotifyRequest& req) {
                received_id = req.unique_identifier.text;
            };
            auto ok_res = respond(ok_handler, raw_req);
            KMIP_CHECK_EQ(received_id, std::string("notify-obj-1"));
            KMIP_CHECK(!ok_res.response.empty());
            KMIP_CHECK(ok_res.role == spec::EndpointRole::Server);

            msg.children()[1] = Item::structure(
                Tag::BatchItem,
                {Item::enumeration(Tag::Operation, spec::Operation::SetEndpointRole),
                 Item::structure(
                     Tag::RequestPayload,
                     {Item::enumeration(Tag::EndpointRole, spec::EndpointRole::Client)})});
            KMIP_CHECK(
                respond(ok_handler, msg.encode(Encoding::Ttlv)).role ==
                spec::EndpointRole::Client);

            // 2. Unexpected exception must be redacted (never leak secret message)
            Handler fail_handler{};
            fail_handler.on_notify = [](const NotifyRequest&) {
                throw std::runtime_error("TOP-SECRET-INTERNAL-DB-PASSWORD");
            };
            auto fail_res = respond(fail_handler, raw_req);
            auto decoded = Item::decode(Encoding::Ttlv, fail_res.response);
            const Item* rmsg = decoded.find(Tag::ResultMessage);
            KMIP_CHECK(rmsg != nullptr);
            auto txt = rmsg->as_text().value_or(std::string_view{});
            KMIP_CHECK(txt.find("TOP-SECRET") == std::string_view::npos);
            KMIP_CHECK(txt.find("failed to handle") != std::string_view::npos);

            // 3. Explicit Refusal message is preserved
            Handler refuse_handler{};
            refuse_handler.on_notify = [](const NotifyRequest&) {
                throw Refusal(spec::ResultReason::PermissionDenied, "explicit refusal");
            };
            auto ref_res = respond(refuse_handler, raw_req);
            auto ref_decoded = Item::decode(Encoding::Ttlv, ref_res.response);
            const Item* ref_msg = ref_decoded.find(Tag::ResultMessage);
            KMIP_CHECK(ref_msg != nullptr);
            KMIP_CHECK_EQ(
                std::string(ref_msg->as_text().value_or(std::string_view{})),
                std::string("explicit refusal"));
        }},
    });
}
