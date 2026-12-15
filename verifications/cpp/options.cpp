#include "verify.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <map>
#include <sstream>

namespace kmipkit::verify {

namespace {

struct FlagDef {
    const char* name;
    const char* value;
    const char* help;
};

constexpr FlagDef kFlags[] = {
    {"host", "HOST", "The server. The only option that is required."},
    {"transports", "LIST",
     "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. "
     "Every check runs once over each. Default: ttlv-tls."},
    {"versions", "LIST",
     "The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of "
     "them the server lists in Discover Versions."},
    {"tls-port", "PORT", "The port of KMIP over TLS. Default: 5696."},
    {"https-port", "PORT", "The port of KMIP over HTTPS. Default: 9998."},
    {"https-path", "PATH", "The path of KMIP over HTTPS. Default: /kmip."},
    {"ca", "FILE", "The CA certificates the server is verified with (PEM)."},
    {"cert", "FILE", "The client certificate (PEM), with --key."},
    {"key", "FILE", "The client private key (PEM), with --cert."},
    {"pkcs12", "FILE", "The client certificate and key as a PKCS#12 archive."},
    {"pkcs12-password", "TEXT", "The password of the PKCS#12 archive."},
    {"server-name", "NAME", "The name the server certificate is checked against."},
    {"cipher-list", "LIST", "The TLS 1.2 cipher suites, as OpenSSL names them."},
    {"insecure", "", "Do not verify the server certificate."},
    {"ipv6-host", "ADDRESS",
     "An IPv6 address of the server, for the IPv6 check. Default: one --host has."},
    {"connection", "MODE",
     "The connection: persistent (one kept open, the default) or per-request (one for each "
     "request, for a server that closes it after each answer)."},
    {"timeout", "SECONDS",
     "How long to wait for the server in each read and write. Default: 30."},
    {"username", "TEXT", "A Username and Password credential for every request."},
    {"password", "TEXT", "Its password. Better in the environment than as a flag."},
    {"vendor", "NAME",
     "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are "
     "written by name in the flexible way, and the checks of its extensions run."},
    {"profile", "FILE",
     "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible "
     "way is then its settings, at the newest version it lists, instead of every option "
     "that adapts to a server."},
    {"claims", "FILE",
     "What the server's documentation says it supports, to compare with what is measured "
     "(see verifications/claims for the format)."},
    {"name", "NAME",
     "The name of the report file. Default: the server's name and version from Query."},
    {"output", "DIR", "Where the report is written. Default: the current directory."},
    {"only", "TEXT", "Run only the rows whose name contains this. No report is written."},
    {"verbose", "", "Print the checks that pass too."},
    {"help", "", "Print this."},
};

std::string env_var_name(std::string_view flag) {
    std::string out = "KMIPKIT_INTEROP_";
    for (char c : flag) {
        out.push_back(c == '-' ? '_' : static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return std::string(s);
}

int parse_switch(std::string_view raw) {
    std::string s = trim(raw);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (s == "1" || s == "true" || s == "yes" || s == "on") return 1;
    if (s == "0" || s == "false" || s == "no" || s == "off") return 0;
    return -1;
}

bool parse_port(std::string_view raw, std::uint16_t& port) {
    if (raw.empty()) return false;
    unsigned long val = 0;
    for (char c : raw) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        val = val * 10 + static_cast<unsigned long>(c - '0');
        if (val > 65535) return false;
    }
    if (val < 1 || val > 65535) return false;
    port = static_cast<std::uint16_t>(val);
    return true;
}

std::vector<std::string> split_csv(std::string_view text) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t comma = text.find(',', start);
        std::string_view part =
            comma == std::string_view::npos ? text.substr(start) : text.substr(start, comma - start);
        std::string t = trim(part);
        if (!t.empty()) out.push_back(std::move(t));
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    return out;
}

const FlagDef* find_flag(std::string_view name) {
    for (const auto& f : kFlags) {
        if (name == f.name) return &f;
    }
    return nullptr;
}

} // namespace

std::string options_usage() {
    std::ostringstream out;
    out << "kmipkit-verify-cpp: tries everything KMIP defines against a server and writes what it "
           "found as a report.\n\n"
           "Usage: kmipkit-verify-cpp --host HOST [options]\n\n"
           "Every option can also be given in the environment: --tls-port is "
           "KMIPKIT_INTEROP_TLS_PORT. A switch is then 1, true, yes or on, or 0, false, no "
           "or off.\n\n";
    for (const auto& f : kFlags) {
        if (f.value[0] == '\0') {
            out << "  --" << f.name << "\n      " << f.help << '\n';
        } else {
            out << "  --" << f.name << ' ' << f.value << "\n      " << f.help << '\n';
        }
    }
    return out.str();
}

std::optional<std::string> parse_options(int argc, char** argv, Options& out) {
    std::map<std::string, std::string> given;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg.rfind("--", 0) != 0) {
            return std::string(arg) + ": options start with --";
        }
        std::string_view body = arg.substr(2);
        std::size_t eq = body.find('=');
        std::string_view name = eq == std::string_view::npos ? body : body.substr(0, eq);
        const FlagDef* def = find_flag(name);
        if (def == nullptr) {
            return "--" + std::string(name) + ": no such option";
        }
        if (def->value[0] == '\0') {
            if (eq != std::string_view::npos) {
                return "--" + std::string(def->name) + " takes no value";
            }
            given[def->name] = "yes";
        } else {
            std::string val;
            if (eq != std::string_view::npos) {
                val = std::string(body.substr(eq + 1));
            } else if (i + 1 < argc) {
                val = argv[++i];
            } else {
                return "--" + std::string(def->name) + " needs a value";
            }
            given[def->name] = std::move(val);
        }
    }

    auto raw_value = [&](std::string_view name) -> std::optional<std::string> {
        if (auto it = given.find(std::string(name)); it != given.end()) {
            return it->second.empty() ? std::nullopt : std::optional<std::string>(it->second);
        }
        std::string env_key = env_var_name(name);
        if (const char* v = std::getenv(env_key.c_str()); v != nullptr && v[0] != '\0') {
            return std::string(v);
        }
        return std::nullopt;
    };

    // Validate switches, ports, and connection mode before doing anything else.
    for (const auto& f : kFlags) {
        auto val = raw_value(f.name);
        if (!val.has_value()) continue;
        if (f.value[0] == '\0') {
            if (parse_switch(*val) < 0) {
                return env_var_name(f.name) + " is \"" + *val +
                    "\": a switch is 1, true, yes or on, or 0, false, no or off";
            }
        } else if (std::string_view(f.value) == "PORT") {
            std::uint16_t port = 0;
            if (!parse_port(*val, port)) {
                return "--" + std::string(f.name) + " " + *val +
                    ": a port is a number from 1 to 65535";
            }
        } else if (std::string_view(f.name) == "connection") {
            if (*val != "persistent" && *val != "per-request") {
                return "--connection " + *val + ": persistent or per-request";
            }
        }
    }

    if (auto v = raw_value("help"); v && parse_switch(*v) == 1) {
        out.help = true;
        return std::nullopt;
    }

    auto host = raw_value("host");
    if (!host) {
        return "--host is required";
    }
    out.host = *host;

    if (auto v = raw_value("tls-port")) parse_port(*v, out.tls_port);
    if (auto v = raw_value("https-port")) parse_port(*v, out.https_port);
    if (auto v = raw_value("https-path")) out.https_path = *v;
    out.ca_file = raw_value("ca");
    out.cert_file = raw_value("cert");
    out.key_file = raw_value("key");
    out.pkcs12_file = raw_value("pkcs12");
    out.pkcs12_password = raw_value("pkcs12-password");
    out.server_name = raw_value("server-name");
    out.cipher_list = raw_value("cipher-list");
    if (auto v = raw_value("insecure"); v && parse_switch(*v) == 1) out.insecure = true;
    out.ipv6_host = raw_value("ipv6-host");
    if (auto v = raw_value("connection"); v && *v == "per-request") {
        out.connection = kmipkit::ConnectionMode::PerRequest;
    }
    if (auto v = raw_value("timeout")) {
        try {
            unsigned long secs = std::stoul(*v);
            if (secs == 0) return "--timeout must be positive";
            out.timeout_seconds = static_cast<std::uint32_t>(secs);
        } catch (...) {
            return "--timeout " + *v + ": not a number";
        }
    }
    out.username = raw_value("username");
    out.password = raw_value("password");
    out.vendor = raw_value("vendor");
    out.profile_path = raw_value("profile");
    out.claims_path = raw_value("claims");
    out.name = raw_value("name");
    if (auto v = raw_value("output")) out.output_dir = *v;
    out.only = raw_value("only");
    if (auto v = raw_value("verbose"); v && parse_switch(*v) == 1) out.verbose = true;

    if (auto v = raw_value("transports")) {
        out.transports.clear();
        for (const auto& item : split_csv(*v)) {
            if (item == "ttlv-tls") out.transports.push_back(Transport::TtlvTls);
            else if (item == "ttlv-https") out.transports.push_back(Transport::TtlvHttps);
            else if (item == "json-https") out.transports.push_back(Transport::JsonHttps);
            else if (item == "xml-https") out.transports.push_back(Transport::XmlHttps);
            else return "--transports: unknown transport " + item;
        }
        if (out.transports.empty()) return "--transports: empty list";
    }

    if (auto v = raw_value("versions")) {
        out.versions.clear();
        for (const auto& item : split_csv(*v)) {
            if (item == "2.0") out.versions.push_back(kmipkit::Version::V2_0);
            else if (item == "2.1") out.versions.push_back(kmipkit::Version::V2_1);
            else if (item == "3.0") out.versions.push_back(kmipkit::Version::V3_0);
            else return "--versions: unknown version " + item;
        }
    }

    if (out.profile_path) {
        try {
            out.loaded_profile = kmipkit::Profile::from_file(*out.profile_path);
        } catch (const std::exception& ex) {
            return "--profile " + *out.profile_path + ": " + ex.what();
        }
    }

    return std::nullopt;
}

} // namespace kmipkit::verify
