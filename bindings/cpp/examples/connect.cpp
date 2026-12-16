#include "common.hpp"

#include <iostream>

int main() {
    using namespace kmipkit;
    auto opts = examples::options_from_env();
    opts.versions = {Version::V3_0, Version::V2_1, Version::V2_0};

    auto client = Client::connect(opts);
    std::cout << "Connected using KMIP " << version_name(client.version()) << '\n';
    // `opts.groups = "X25519MLKEM768:x25519"` offers a post-quantum key exchange first.
    if (const auto tls = client.tls_details()) {
        std::cout << tls->version << ", key exchange group " << tls->group.value_or("none") << '\n';
    }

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
        std::cout << "Vendor: " << examples::escaped(*info.vendor_identification) << '\n';
    }
    return 0;
}
