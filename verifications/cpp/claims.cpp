#include "verify.hpp"

#include <cctype>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace kmipkit::verify {

namespace {

std::string trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return std::string(s);
}

std::optional<kmipkit::Version> parse_version_token(std::string_view tok) {
    if (tok == "2.0") return kmipkit::Version::V2_0;
    if (tok == "2.1") return kmipkit::Version::V2_1;
    if (tok == "3.0") return kmipkit::Version::V3_0;
    return std::nullopt;
}

std::optional<Claim> parse_claim_token(std::string_view tok) {
    if (tok == "yes") return Claim::Yes;
    if (tok == "no") return Claim::No;
    if (tok == "n/a") return Claim::NotApplicable;
    if (tok == "-") return Claim::Unlisted;
    return std::nullopt;
}

} // namespace

Claims Claims::load_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("cannot open claims file: " + path);
    }
    Claims c{};
    const Table* current = nullptr;
    std::string line;
    std::size_t lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') {
            continue;
        }
        if (t.front() == '[' && t.back() == ']') {
            std::string key = trim(std::string_view(t).substr(1, t.size() - 2));
            current = find_table_by_key(key);
            if (current == nullptr) {
                throw std::runtime_error(
                    path + ":" + std::to_string(lineno) + ": unknown table [" + key + "]");
            }
            c.covered[current->area] = true;
            continue;
        }
        std::size_t eq = t.find(" = ");
        if (eq == std::string::npos) {
            std::size_t colon = t.find(':');
            if (colon != std::string::npos && current == nullptr) {
                std::string k = trim(std::string_view(t).substr(0, colon));
                std::string v = trim(std::string_view(t).substr(colon + 1));
                if (k == "product") {
                    c.product = v;
                } else if (k == "source") {
                    c.source = v;
                } else if (k == "versions") {
                    std::istringstream iss(v);
                    std::string tok;
                    while (iss >> tok) {
                        if (auto ver = parse_version_token(tok)) {
                            c.versions.push_back(*ver);
                        }
                    }
                }
            } else if (colon != std::string::npos && current != nullptr) {
                std::string k = trim(std::string_view(t).substr(0, colon));
                std::string v = trim(std::string_view(t).substr(colon + 1));
                if (k == "source") {
                    c.table_sources[current->area] = v;
                }
            }
            continue;
        }
        if (current == nullptr) {
            continue;
        }
        std::string row_name = trim(std::string_view(t).substr(0, eq));
        std::string rest = trim(std::string_view(t).substr(eq + 3));
        if (!table_has_row(*current, row_name)) {
            throw std::runtime_error(
                path + ":" + std::to_string(lineno) + ": table " + current->key +
                " has no row " + row_name);
        }
        std::string values_part = rest;
        std::string remark;
        if (std::size_t bar = rest.find(" | "); bar != std::string::npos) {
            values_part = trim(std::string_view(rest).substr(0, bar));
            remark = trim(std::string_view(rest).substr(bar + 3));
        }
        std::vector<Claim> parsed;
        std::istringstream iss(values_part);
        std::string tok;
        while (iss >> tok) {
            auto cl = parse_claim_token(tok);
            if (!cl) {
                throw std::runtime_error(
                    path + ":" + std::to_string(lineno) + ": invalid claim token: " + tok);
            }
            parsed.push_back(*cl);
        }
        if (parsed.size() == 1 && !c.versions.empty()) {
            parsed.assign(c.versions.size(), parsed[0]);
        }
        Row row{};
        row.remark = std::move(remark);
        for (std::size_t i = 0; i < c.versions.size() && i < parsed.size(); ++i) {
            row.by_version[c.versions[i]] = parsed[i];
        }
        c.rows[{current->area, row_name}] = std::move(row);
    }
    return c;
}

Claim Claims::lookup(Area area, const std::string& row, kmipkit::Version ver) const {
    auto it = rows.find({area, row});
    if (it == rows.end()) {
        return Claim::None;
    }
    auto vit = it->second.by_version.find(ver);
    return vit != it->second.by_version.end() ? vit->second : Claim::None;
}

} // namespace kmipkit::verify
