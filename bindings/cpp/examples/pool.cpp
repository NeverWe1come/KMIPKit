#include "common.hpp"

#include <future>
#include <iostream>
#include <vector>

int main() {
    using namespace kmipkit;
    auto pool = Pool::open(examples::options_from_env(), 4);
    std::cout << "Opened synchronous pool of size " << pool.size() << '\n';

    std::vector<std::future<void>> workers;
    for (int i = 0; i < 4; ++i) {
        workers.push_back(std::async(std::launch::async, [&pool, i] {
            auto client = pool.get();
            auto dv = client.discover_versions({});
            std::cout << "Worker " << i << " saw " << dv.protocol_versions.size()
                      << " versions\n";
        }));
    }
    for (auto& worker : workers) {
        worker.get(); // Throws what the worker threw.
    }
    return 0;
}
