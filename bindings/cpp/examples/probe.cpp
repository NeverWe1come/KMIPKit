#include "common.hpp"

#include <iostream>
#include <utility>

int main() {
    using namespace kmipkit;
    ProbeOptions opts{};
    opts.connection = examples::options_from_env();
    opts.tls_port = std::exchange(opts.connection.port, 0); // the probe has its own ports
    opts.transports = {ProbeTransport::TtlvTls};
    opts.read_only = true;
    opts.progress = [](std::uint64_t step, std::string_view text) {
        std::cerr << "[" << step << "] " << text << '\n';
    };

    auto report = Probe::run(opts);
    std::cout << "Probe run " << report.run_id << " finished with "
              << report.findings.size() << " findings\n";
    std::cout << report.report_markdown << '\n';
    return 0;
}
