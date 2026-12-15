#include "checks.hpp"
#include "verify.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>

int main(int argc, char** argv) {
    using namespace kmipkit::verify;

    Options opts{};
    if (auto err = parse_options(argc, argv, opts)) {
        std::cerr << "kmipkit-verify-cpp: " << *err << '\n';
        return 1;
    }
    if (opts.help) {
        std::cout << options_usage();
        return 0;
    }

    RunReport report{};
    if (opts.loaded_profile) {
        report.profile_label =
            opts.loaded_profile->product() + " " + opts.loaded_profile->version();
    }
    if (opts.claims_path) {
        try {
            report.claims = Claims::load_file(*opts.claims_path);
        } catch (const std::exception& ex) {
            std::cerr << "kmipkit-verify-cpp: " << ex.what() << '\n';
            return 1;
        }
    }

    // Determine versions via Discover Versions if not specified
    std::vector<kmipkit::Version> versions = opts.versions;
    if (versions.empty()) {
        try {
            Session probe(opts, opts.transports.front(), kmipkit::Version::V2_1, Way::Flexible);
            auto conn_opts = probe.make_client_options();
            conn_opts.versions.clear();
            auto client = kmipkit::Client::connect(conn_opts);
            auto dv = client.discover_versions({});
            for (const auto& pv_item : dv.protocol_versions) {
                if (auto pv = pv_item.as_protocol_version()) {
                    if (pv->major == 2 && pv->minor == 0) versions.push_back(kmipkit::Version::V2_0);
                    else if (pv->major == 2 && pv->minor == 1) versions.push_back(kmipkit::Version::V2_1);
                    else if (pv->major == 3 && pv->minor == 0) versions.push_back(kmipkit::Version::V3_0);
                }
            }
            auto detected = client.detect_profile();
            report.vendor_id = detected.vendor_identification;
            report.server_name = detected.server_name;
            report.server_version = detected.server_version;
        } catch (const std::exception& ex) {
            std::cerr << "kmipkit-verify-cpp: cannot connect over "
                      << transport_label(opts.transports.front()) << ": " << ex.what() << '\n';
            return 1;
        }
    }
    if (versions.empty()) {
        versions.push_back(kmipkit::Version::V2_1);
    }

    // Verify connectivity on every requested transport/version
    for (Transport t : opts.transports) {
        for (kmipkit::Version v : versions) {
            Config cfg{};
            cfg.transport = t;
            cfg.version = v;
            cfg.label = transport_label(t) + " " + kmipkit::version_name(v);
            report.configs.push_back(std::move(cfg));
        }
    }

    try {
        Session check_conn(opts, report.configs.front().transport, report.configs.front().version, Way::Flexible);
        auto detected = check_conn.client().detect_profile();
        if (report.vendor_id.empty()) report.vendor_id = detected.vendor_identification;
        if (report.server_name.empty()) report.server_name = detected.server_name;
        if (report.server_version.empty()) report.server_version = detected.server_version;
    } catch (const std::exception& ex) {
        std::cerr << "kmipkit-verify-cpp: cannot connect over "
                  << transport_label(report.configs.front().transport) << ": " << ex.what()
                  << '\n';
        return 1;
    }

    std::string report_name = opts.name.value_or(
        !report.server_name.empty() ? (report.server_name + "-" + report.server_version)
                                    : opts.host);
    report.server_title = report_name;

    for (std::size_t ci = 0; ci < report.configs.size(); ++ci) {
        const auto& cfg = report.configs[ci];
        checks::run_connection(opts, ci, cfg, report);
        checks::run_messages(opts, ci, cfg, report);
        checks::run_operations(opts, ci, cfg, report);
        checks::run_objects(opts, ci, cfg, report);
        checks::run_algorithms(opts, ci, cfg, report);
        checks::run_attributes(opts, ci, cfg, report);
        checks::run_versions(opts, ci, cfg, report);
    }

    if (!opts.only.has_value()) {
        std::filesystem::create_directories(opts.output_dir);
        auto out_path = std::filesystem::path(opts.output_dir) / (report_name + "-results.md");
        std::ofstream out(out_path);
        if (!out) {
            std::cerr << "kmipkit-verify-cpp: cannot write " << out_path << '\n';
            return 1;
        }
        out << report.render_markdown();
        std::cout << "wrote " << out_path << '\n';
    }

    return 0;
}
