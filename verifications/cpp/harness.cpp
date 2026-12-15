#include "verify.hpp"

#include <chrono>
#include <fstream>

namespace kmipkit::verify {

namespace {

std::vector<std::uint8_t> read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    return std::vector<std::uint8_t>(
        std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

} // namespace

std::string transport_name(Transport t) {
    switch (t) {
    case Transport::TtlvTls: return "ttlv-tls";
    case Transport::TtlvHttps: return "ttlv-https";
    case Transport::JsonHttps: return "json-https";
    case Transport::XmlHttps: return "xml-https";
    }
    return "ttlv-tls";
}

std::string transport_label(Transport t) {
    switch (t) {
    case Transport::TtlvTls: return "TTLV/TLS";
    case Transport::TtlvHttps: return "TTLV/HTTPS";
    case Transport::JsonHttps: return "JSON/HTTPS";
    case Transport::XmlHttps: return "XML/HTTPS";
    }
    return "TTLV/TLS";
}

bool row_matches_filter(const Options& opts, std::string_view row) {
    if (!opts.only.has_value() || opts.only->empty()) {
        return true;
    }
    return row.find(*opts.only) != std::string_view::npos;
}

Session::Session(const Options& options, Transport transport, kmipkit::Version version, Way way)
    : options_(options), transport_(transport), version_(version), way_(way) {}

Session::~Session() noexcept {
    cleanup();
}

kmipkit::ClientOptions Session::make_client_options() const {
    kmipkit::ClientOptions opts{};
    opts.host = options_.host;
    opts.https = (transport_ != Transport::TtlvTls);
    opts.port = opts.https ? options_.https_port : options_.tls_port;
    if (opts.https) {
        opts.https_path = options_.https_path;
    }
    switch (transport_) {
    case Transport::TtlvTls:
    case Transport::TtlvHttps: opts.encoding = kmipkit::Encoding::Ttlv; break;
    case Transport::JsonHttps: opts.encoding = kmipkit::Encoding::Json; break;
    case Transport::XmlHttps: opts.encoding = kmipkit::Encoding::Xml; break;
    }
    opts.versions = {version_};
    opts.ca_file = options_.ca_file;
    opts.certificate_file = options_.cert_file;
    opts.key_file = options_.key_file;
    if (options_.pkcs12_file) {
        opts.pkcs12 = kmipkit::Secret(read_file(*options_.pkcs12_file));
    }
    if (options_.pkcs12_password) {
        opts.pkcs12_password = kmipkit::Secret(*options_.pkcs12_password);
    }
    opts.server_name = options_.server_name;
    opts.cipher_list = options_.cipher_list;
    opts.insecure_skip_verification = options_.insecure;
    opts.connection = options_.connection;
    opts.timeout = std::chrono::seconds(options_.timeout_seconds);
    opts.username = options_.username;
    if (options_.password) {
        opts.password = kmipkit::Secret(*options_.password);
    }
    if (options_.vendor) {
        opts.vendors.push_back(kmipkit::Vendor::of(*options_.vendor));
    }

    if (way_ == Way::Flexible) {
        if (options_.loaded_profile) {
            opts.with_settings(options_.loaded_profile->settings());
        } else {
            opts.unreadable_attributes = kmipkit::UnreadableAttributes::Keep;
            opts.extension_names = kmipkit::ExtensionNames::ByName;
            opts.mask_names = kmipkit::MaskNames::Number;
            opts.text_reading = kmipkit::TextReading::Lenient;
        }
    }
    return opts;
}

kmipkit::Client& Session::client() {
    if (!client_.has_value()) {
        client_.emplace(kmipkit::Client::connect(make_client_options()));
    }
    return *client_;
}

void Session::track(std::string id) {
    if (!id.empty()) {
        tracked_.push_back(std::move(id));
    }
}

void Session::cleanup() noexcept {
    if (!client_.has_value() || tracked_.empty()) {
        tracked_.clear();
        return;
    }
    for (auto it = tracked_.rbegin(); it != tracked_.rend(); ++it) {
        try {
            (void)client_->retire(*it);
        } catch (...) {
        }
    }
    tracked_.clear();
}

Outcome run_check(
    const Options& opts,
    Transport transport,
    kmipkit::Version version,
    const CheckBody& body) {
    auto attempt = [&](Way way) -> Outcome {
        Session session(opts, transport, version, way);
        try {
            return body(session);
        } catch (const kmipkit::ServerError& err) {
            if (err.result_reason() == kmipkit::spec::ResultReason::OperationNotSupported ||
                err.result_reason() == kmipkit::spec::ResultReason::FeatureNotSupported) {
                return Outcome::unsupported(err.message());
            }
            return Outcome::refused(err.message());
        } catch (const kmipkit::Error& err) {
            if (err.is_not_in_version()) {
                return Outcome::not_applicable(err.message());
            }
            return Outcome::error(err.message());
        } catch (const std::exception& ex) {
            return Outcome::error(ex.what());
        }
    };

    Outcome std_out = attempt(Way::Standard);
    if (std_out.kind == OutcomeKind::Pass || std_out.kind == OutcomeKind::NotApplicable ||
        std_out.kind == OutcomeKind::Skipped || std_out.kind == OutcomeKind::Unsupported) {
        return std_out;
    }
    Outcome flex_out = attempt(Way::Flexible);
    if (flex_out.kind == OutcomeKind::Pass) {
        return Outcome::pass_flex(
            flex_out.note.empty() ? "passed in flexible mode" : flex_out.note);
    }
    return std_out;
}

} // namespace kmipkit::verify
