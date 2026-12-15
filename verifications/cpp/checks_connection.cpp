#include "checks.hpp"

namespace kmipkit::verify::checks {

void run_connection(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report) {
    auto exec = [&](const char* row, const CheckBody& body) {
        if (!row_matches_filter(opts, row)) return;
        report.record(Area::Connection, row, cfg_idx, run_check(opts, cfg.transport, cfg.version, body));
    };

    exec("TLS 1.2", [](Session& s) {
        auto o = s.make_client_options();
        o.minimum_tls_version = kmipkit::TlsVersion::Tls1_2;
        o.maximum_tls_version = kmipkit::TlsVersion::Tls1_2;
        auto c = kmipkit::Client::connect(o);
        (void)c.discover_versions({});
        return Outcome::pass();
    });

    exec("TLS 1.3", [](Session& s) {
        auto o = s.make_client_options();
        o.minimum_tls_version = kmipkit::TlsVersion::Tls1_3;
        o.maximum_tls_version = kmipkit::TlsVersion::Tls1_3;
        auto c = kmipkit::Client::connect(o);
        (void)c.discover_versions({});
        return Outcome::pass();
    });

    exec("IPv6", [](Session& s) {
        if (!s.options().ipv6_host.has_value()) {
            return Outcome::skipped("no --ipv6-host configured");
        }
        auto o = s.make_client_options();
        o.host = *s.options().ipv6_host;
        auto c = kmipkit::Client::connect(o);
        (void)c.discover_versions({});
        return Outcome::pass();
    });
}

} // namespace kmipkit::verify::checks
