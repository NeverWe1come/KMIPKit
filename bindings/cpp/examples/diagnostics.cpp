#include "common.hpp"

#include <iostream>

int main() {
    using namespace kmipkit;

    ScopedLogger logger(LogLevel::Info, [](const LogRecord& rec) {
        std::cerr << "[" << rec.target << "] " << rec.message << '\n';
    });

    auto opts = examples::options_from_env();
    opts.keep_unread_answer = 4096;
    opts.trace = [](const TraceEvent& ev) {
        std::cout << "Trace event kind=" << static_cast<std::uint32_t>(ev.kind)
                  << " elapsed=" << ev.elapsed.count() << "us\n";
    };

    auto client = Client::connect(opts);
    QueryRequest q{};
    q.query_functions = {spec::QueryFunction::QueryOperations};
    std::cout << "Preview:\n" << client.preview_request(q) << '\n';
    auto res = client.query(q);
    std::cout << "Received " << res.operations.size() << " operations\n";
    return 0;
}
