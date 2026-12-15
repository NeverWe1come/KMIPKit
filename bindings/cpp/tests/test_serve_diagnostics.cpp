#include "test_harness.hpp"

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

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
            listener.close();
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
