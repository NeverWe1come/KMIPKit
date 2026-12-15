#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <kmipkit/kmipkit.hpp>

namespace kmipkit::verify {

enum class Area {
    Operation = 0,
    Message,
    Connection,
    ObjectType,
    BaseObject,
    TransparentKey,
    KeyFormat,
    KeyGeneration,
    KeyPair,
    Encryption,
    Signature,
    Mac,
    Hash,
    Derivation,
    Wrapping,
    Attribute,
    Version,
};

enum class Transport {
    TtlvTls = 0,
    TtlvHttps,
    JsonHttps,
    XmlHttps,
};

enum class Way {
    Standard = 0,
    Flexible,
};

enum class OutcomeKind {
    Pass = 0,
    PassFlex,
    Fail,
    Refused,
    Unsupported,
    NotApplicable,
    Skipped,
    Error,
};

enum class Claim {
    None = 0,
    Yes,
    No,
    NotApplicable,
    Unlisted,
};

struct Outcome {
    OutcomeKind kind{OutcomeKind::Skipped};
    std::string note{};
    std::string detail{};

    static Outcome pass(std::string note = {}) { return {OutcomeKind::Pass, std::move(note), {}}; }
    static Outcome pass_flex(std::string note = {}) {
        return {OutcomeKind::PassFlex, std::move(note), {}};
    }
    static Outcome fail(std::string note, std::string detail = {}) {
        return {OutcomeKind::Fail, std::move(note), std::move(detail)};
    }
    static Outcome refused(std::string note = {}) {
        return {OutcomeKind::Refused, std::move(note), {}};
    }
    static Outcome unsupported(std::string note = {}) {
        return {OutcomeKind::Unsupported, std::move(note), {}};
    }
    static Outcome not_applicable(std::string note = {}) {
        return {OutcomeKind::NotApplicable, std::move(note), {}};
    }
    static Outcome skipped(std::string note = {}) {
        return {OutcomeKind::Skipped, std::move(note), {}};
    }
    static Outcome error(std::string note = {}) {
        return {OutcomeKind::Error, std::move(note), {}};
    }
};

struct Table {
    Area area;
    const char* key;
    const char* title;
    const char* heading;
    const char* const* rows;
};

extern const Table TABLES[];
extern const std::size_t TABLE_COUNT;

bool table_has_row(const Table& t, std::string_view row);
const Table* find_table_by_key(std::string_view key);
const Table* find_table_by_area(Area area);

struct Options {
    std::string host{};
    std::vector<Transport> transports{Transport::TtlvTls};
    std::vector<kmipkit::Version> versions{};
    std::uint16_t tls_port{5696};
    std::uint16_t https_port{9998};
    std::string https_path{"/kmip"};
    std::optional<std::string> ca_file{};
    std::optional<std::string> cert_file{};
    std::optional<std::string> key_file{};
    std::optional<std::string> pkcs12_file{};
    std::optional<std::string> pkcs12_password{};
    std::optional<std::string> server_name{};
    std::optional<std::string> cipher_list{};
    bool insecure{false};
    std::optional<std::string> ipv6_host{};
    kmipkit::ConnectionMode connection{kmipkit::ConnectionMode::Persistent};
    std::uint32_t timeout_seconds{30};
    std::optional<std::string> username{};
    std::optional<std::string> password{};
    std::optional<std::string> vendor{};
    std::optional<std::string> profile_path{};
    std::optional<kmipkit::Profile> loaded_profile{};
    std::optional<std::string> claims_path{};
    std::optional<std::string> name{};
    std::string output_dir{"."};
    std::optional<std::string> only{};
    bool verbose{false};
    bool help{false};
};

std::optional<std::string> parse_options(int argc, char** argv, Options& out);
std::string options_usage();

struct Claims {
    std::string product{};
    std::string source{};
    std::vector<kmipkit::Version> versions{};
    std::map<Area, std::string> table_sources{};
    std::map<Area, bool> covered{};
    struct Row {
        std::map<kmipkit::Version, Claim> by_version{};
        std::string remark{};
    };
    std::map<std::pair<Area, std::string>, Row> rows{};

    static Claims load_file(const std::string& path);
    Claim lookup(Area area, const std::string& row, kmipkit::Version ver) const;
};

struct Config {
    Transport transport{Transport::TtlvTls};
    kmipkit::Version version{kmipkit::Version::V2_1};
    std::string label{};
};

struct Record {
    Area area{Area::Operation};
    std::string row{};
    std::size_t config_index{0};
    Outcome outcome{};
};

class Session {
public:
    Session(const Options& options, Transport transport, kmipkit::Version version, Way way);
    ~Session() noexcept;

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    kmipkit::Client& client();
    const Options& options() const noexcept { return options_; }
    Transport transport() const noexcept { return transport_; }
    kmipkit::Version version() const noexcept { return version_; }
    Way way() const noexcept { return way_; }

    kmipkit::ClientOptions make_client_options() const;

    void track(std::string id);
    void cleanup() noexcept;

private:
    const Options& options_;
    Transport transport_;
    kmipkit::Version version_;
    Way way_;
    std::optional<kmipkit::Client> client_{};
    std::vector<std::string> tracked_{};
};

struct RunReport {
    std::string server_title{};
    std::string vendor_id{};
    std::string server_name{};
    std::string server_version{};
    std::vector<Config> configs{};
    std::vector<Record> records{};
    std::optional<Claims> claims{};
    std::string profile_label{};

    void record(Area area, const std::string& row, std::size_t config_idx, Outcome outcome);
    std::string render_markdown() const;
};

std::string transport_name(Transport t);
std::string transport_label(Transport t);
bool row_matches_filter(const Options& opts, std::string_view row);

using CheckBody = std::function<Outcome(Session&)>;
Outcome run_check(
    const Options& opts,
    Transport transport,
    kmipkit::Version version,
    const CheckBody& body);

} // namespace kmipkit::verify
