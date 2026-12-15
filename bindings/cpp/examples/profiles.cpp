#include "common.hpp"

#include <iostream>

int main() {
    using namespace kmipkit;

    for (const auto& p : Profile::all()) {
        std::cout << "Profile: " << p.product() << " (" << p.version() << "), "
                  << p.entries().size() << " entries\n";
    }

    auto opts = examples::options_from_env();
    auto cosmian = Profile::find("Cosmian KMS", "5.30.0");
    opts.with_profile(cosmian);

    auto client = Client::connect(opts);
    auto detected = client.detect_profile();
    std::cout << "Detected: " << detected.text << '\n';

    CallOptions per_call{};
    per_call.mask_names = MaskNames::Number;
    QueryRequest q{};
    q.query_functions = {spec::QueryFunction::QueryOperations};
    auto res = client.query(q, per_call);
    std::cout << "Operations: " << res.operations.size() << '\n';
    return 0;
}
