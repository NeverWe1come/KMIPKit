#include "test_harness.hpp"

using namespace kmipkit;
using namespace kmipkit::test;

int main() {
    auto server = TestServer::start();

    return run_suite("ProfilesAndProbe", {
        {"built_in_profiles_and_detection", [&] {
            auto all = Profile::all();
            KMIP_CHECK(!all.empty());

            auto cosmian = Profile::find("Cosmian KMS", "5.30.0");
            KMIP_CHECK_EQ(cosmian.product(), std::string("Cosmian KMS"));
            KMIP_CHECK(cosmian.built_in());
            KMIP_CHECK(!cosmian.entries().empty());

            Profile::check("Cosmian KMS", "5.30.0");

            // Identity server 0 advertises Cosmian KMS 5.30.0
            auto client = Client::connect(server.tls_options(server.identity_ports.at(0)));
            auto detected = client.detect_profile();
            KMIP_CHECK_EQ(detected.server_name, std::string("Cosmian KMS"));
            KMIP_CHECK_EQ(detected.server_version, std::string("5.30.0"));
            KMIP_CHECK(!detected.profiles.empty());
        }},
        {"profile_validation_and_echo_wire_settings", [&] {
            bool threw = false;
            try {
                Profile::validate("not: [valid: profile");
            } catch (const Error&) {
                threw = true;
            }
            KMIP_CHECK(threw);

            auto opts = server.tls_options(server.echo_port);
            opts.versions = {Version::V2_1};
            opts.encoding = Encoding::Json;
            opts.mask_names = MaskNames::Number;
            auto client = Client::connect(opts);
            std::string echoed;
            try {
                (void)client.create_aes_key(256)
                    .usage(spec::CryptographicUsageMask::Encrypt)
                    .send();
            } catch (const ServerError& err) {
                echoed = err.result_message();
            }
            KMIP_CHECK(!echoed.empty());
            KMIP_CHECK(echoed.find("CryptographicUsageMask") != std::string::npos);
        }},
        {"probe_command_help_and_read_only_run", [&] {
            KMIP_CHECK(has_probe());
            const std::int32_t help_rc = Probe::command({"--help"});
            KMIP_CHECK_EQ(help_rc, 0);

            ProbeOptions opts{};
            opts.connection = server.tls_options();
            opts.tls_port = server.port;
            opts.connection.port = 0;
            opts.transports = {ProbeTransport::TtlvTls};
            opts.read_only = true;
            opts.product = "test-kms";
            opts.product_version = "1.0.0";
            opts.product_vendor = "KMIPKit";
            auto report = Probe::run(opts);
            KMIP_CHECK(!report.report_markdown.empty());
            KMIP_CHECK(!report.run_id.empty());

            // A probe has no trace and no request hook: the library says so, instead of nothing being called.
            opts.connection.trace = [](const TraceEvent&) {};
            (void)error_of<Error>([&] { (void)Probe::run(opts); }, ErrorKind::InvalidArgument);
            opts.connection.trace = {};
            opts.connection.request_hook = [](const Item&) { return Verdict::send(); };
            const auto refused =
                error_of<Error>([&] { (void)Probe::run(opts); }, ErrorKind::InvalidArgument);
            KMIP_CHECK(
                refused.message().find("connection.request_hook is not for a probe") !=
                std::string::npos);
        }},
    });
}
