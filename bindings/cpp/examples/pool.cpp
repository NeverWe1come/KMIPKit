#include "common.hpp"

#include <iostream>
#include <thread>
#include <vector>

int main() {
    using namespace kmipkit;
    auto pool = Pool::open(examples::options_from_env(), 4);
    std::cout << "Opened synchronous pool of size " << pool.size() << '\n';

    std::vector<std::thread> workers;
    for (int i = 0; i < 4; ++i) {
        workers.emplace_back([&pool, i] {
            auto client = pool.get();
            auto dv = client.discover_versions({});
            std::cout << "Worker " << i << " saw " << dv.protocol_versions.size()
                      << " versions\n";
        });
    }
    for (auto& t : workers) {
        t.join();
    }
    return 0;
}
