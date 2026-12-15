#pragma once

#include <cstdlib>
#include <iostream>
#include <string>

#include <kmipkit/kmipkit.hpp>

namespace examples {

inline std::string env_or(const char* name, const char* fallback = "") {
    if (const char* v = std::getenv(name); v != nullptr && *v != '\0') {
        return std::string(v);
    }
    return std::string(fallback);
}

inline kmipkit::ClientOptions options_from_env() {
    kmipkit::ClientOptions opts{};
    opts.host = env_or("KMIP_HOST", "127.0.0.1");
    opts.port = static_cast<std::uint16_t>(std::stoi(env_or("KMIP_PORT", "5696")));
    if (auto ca = env_or("KMIP_CA"); !ca.empty()) opts.ca_file = ca;
    if (auto cert = env_or("KMIP_CERT"); !cert.empty()) opts.certificate_file = cert;
    if (auto key = env_or("KMIP_KEY"); !key.empty()) opts.key_file = key;
    if (auto sni = env_or("KMIP_SERVER_NAME"); !sni.empty()) opts.server_name = sni;
    if (env_or("KMIP_HTTPS") == "1") opts.https = true;
    if (env_or("KMIP_INSECURE") == "1") opts.insecure_skip_verification = true;
    const std::string enc = env_or("KMIP_ENCODING", "ttlv");
    if (enc == "json") {
        opts.encoding = kmipkit::Encoding::Json;
    } else if (enc == "xml") {
        opts.encoding = kmipkit::Encoding::Xml;
    }
    return opts;
}

} // namespace examples
