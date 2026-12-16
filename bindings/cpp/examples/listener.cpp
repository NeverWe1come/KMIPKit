#include "common.hpp"

#include <chrono>
#include <iostream>

int main() {
    using namespace kmipkit;

    ListenerOptions opts{};
    opts.address = examples::env_or("KMIP_LISTEN", "127.0.0.1:5697");
    if (auto cert = examples::env_or("KMIP_CERT"); !cert.empty()) opts.certificate_file = cert;
    if (auto key = examples::env_or("KMIP_KEY"); !key.empty()) opts.key_file = key;
    if (auto ca = examples::env_or("KMIP_CA"); !ca.empty()) opts.ca_file = ca;
    opts.accept_timeout = std::chrono::seconds(30);

    auto listener = Listener::bind(opts);
    std::cout << "Listening on port " << listener.port() << '\n';

    Handler handler{};
    handler.on_notify = [](const NotifyRequest& req) {
        std::cout << "Received Notify for " << examples::escaped(req.unique_identifier.text) << '\n';
    };
    handler.on_put = [](const PutRequest& req) {
        std::cout << "Received Put for " << examples::escaped(req.unique_identifier.text) << '\n';
    };
    handler.on_query = [](const QueryRequest&, Version, QueryResponse& answer) {
        // The library has answered with what it supports: this only adds who it is.
        answer.vendor_identification = "KMIPKit C++ Example Client";
    };

    auto conn = listener.accept();
    std::cout << "Accepted peer: " << conn.peer() << '\n';
    auto end = conn.serve(handler);
    std::cout << "Serve ended (" << static_cast<std::uint32_t>(end) << ")\n";
    return 0;
}
