#include "common.hpp"

#include <future>
#include <iostream>
#include <vector>

int main() {
    using namespace kmipkit;
    auto pool = AsyncPool::open(examples::options_from_env(), 4);
    std::cout << "Opened async pool (KMIP " << version_name(pool.version()) << ")\n";

    std::vector<std::future<CreateResponse>> pending;
    for (int i = 0; i < 4; ++i) {
        pending.push_back(
            pool.create_aes_key(256)
                .name("async-example-" + std::to_string(i))
                .usage(spec::CryptographicUsageMask::Encrypt |
                       spec::CryptographicUsageMask::Decrypt)
                .send());
    }

    std::vector<std::future<DestroyResponse>> cleanups;
    for (auto& f : pending) {
        auto created = f.get();
        std::cout << "Created asynchronously: " << examples::escaped(created.unique_identifier.text) << '\n';
        cleanups.push_back(pool.retire(created.unique_identifier.text));
    }
    for (auto& f : cleanups) {
        (void)f.get();
    }
    return 0;
}
