#include "common.hpp"

#include <iostream>

int main() {
    using namespace kmipkit;
    auto opts = examples::options_from_env();
    opts.versions = {Version::V3_0, Version::V2_1, Version::V2_0};

    auto client = Client::connect(opts);
    std::cout << "Connected using KMIP " << version_name(client.version()) << '\n';

    auto dv = client.discover_versions({});
    std::cout << "Server supports " << dv.protocol_versions.size() << " protocol version(s)\n";

    QueryRequest q{};
    q.query_functions = {
        spec::QueryFunction::QueryOperations,
        spec::QueryFunction::QueryServerInformation,
    };
    auto info = client.query(q);
    std::cout << "Operations reported: " << info.operations.size() << '\n';
    if (info.vendor_identification) {
        std::cout << "Vendor: " << *info.vendor_identification << '\n';
    }
    return 0;
}
