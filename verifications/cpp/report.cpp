#include "verify.hpp"

#include <sstream>

namespace kmipkit::verify {

namespace {

std::string cell_text(const Outcome& o) {
    switch (o.kind) {
    case OutcomeKind::Pass: return "pass";
    case OutcomeKind::PassFlex: return "pass (flex)";
    case OutcomeKind::Fail: return "FAIL";
    case OutcomeKind::Refused: return "refused";
    case OutcomeKind::Unsupported: return "unsupported";
    case OutcomeKind::NotApplicable: return "n/a";
    case OutcomeKind::Skipped: return "-";
    case OutcomeKind::Error: return "error";
    }
    return "-";
}

std::string sanitize_cell(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '|' || c == '\n' || c == '\r') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

} // namespace

void RunReport::record(Area area, const std::string& row, std::size_t config_idx, Outcome outcome) {
    records.push_back(Record{area, row, config_idx, std::move(outcome)});
}

std::string RunReport::render_markdown() const {
    std::ostringstream out;
    out << "# KMIP verification report: " << (server_title.empty() ? "KMIP server" : server_title)
        << "\n\n";
    out << "- **Verifier**: `kmipkit-verify-cpp` (C++20 binding)\n";
    if (!vendor_id.empty()) out << "- **Vendor Identification**: " << vendor_id << '\n';
    if (!server_name.empty()) out << "- **Server Name**: " << server_name << '\n';
    if (!server_version.empty()) out << "- **Server Version**: " << server_version << '\n';
    if (!profile_label.empty()) out << "- **Profile**: " << profile_label << '\n';
    out << "\n## Summary\n\n";
    out << "| Configuration | Pass | Pass (flex) | Fail | Refused | Unsupported | N/A | Error |\n";
    out << "|---|---:|---:|---:|---:|---:|---:|---:|\n";

    for (std::size_t ci = 0; ci < configs.size(); ++ci) {
        std::size_t pass = 0, flex = 0, fail = 0, refused = 0, unsup = 0, na = 0, err = 0;
        for (const auto& r : records) {
            if (r.config_index != ci) continue;
            switch (r.outcome.kind) {
            case OutcomeKind::Pass: ++pass; break;
            case OutcomeKind::PassFlex: ++flex; break;
            case OutcomeKind::Fail: ++fail; break;
            case OutcomeKind::Refused: ++refused; break;
            case OutcomeKind::Unsupported: ++unsup; break;
            case OutcomeKind::NotApplicable: ++na; break;
            case OutcomeKind::Error: ++err; break;
            case OutcomeKind::Skipped: break;
            }
        }
        out << "| " << configs[ci].label << " | " << pass << " | " << flex << " | " << fail
            << " | " << refused << " | " << unsup << " | " << na << " | " << err << " |\n";
    }

    for (std::size_t ti = 0; ti < TABLE_COUNT; ++ti) {
        const Table& t = TABLES[ti];
        out << "\n## " << t.title << "\n\n";
        out << "| " << t.heading;
        for (const auto& cfg : configs) {
            out << " | " << cfg.label;
        }
        out << " | Notes |\n|---";
        for (std::size_t ci = 0; ci < configs.size(); ++ci) {
            out << "|---";
        }
        out << "|---|\n";

        for (std::size_t ri = 0; t.rows[ri] != nullptr; ++ri) {
            const std::string row_name = t.rows[ri];
            out << "| " << row_name;
            std::string note;
            for (std::size_t ci = 0; ci < configs.size(); ++ci) {
                const Record* found = nullptr;
                for (const auto& r : records) {
                    if (r.area == t.area && r.row == row_name && r.config_index == ci) {
                        found = &r;
                        break;
                    }
                }
                if (found != nullptr) {
                    out << " | " << cell_text(found->outcome);
                    if (note.empty() && !found->outcome.note.empty()) {
                        note = sanitize_cell(found->outcome.note);
                    }
                } else {
                    out << " | -";
                }
            }
            out << " | " << note << " |\n";
        }
    }

    return out.str();
}

} // namespace kmipkit::verify
