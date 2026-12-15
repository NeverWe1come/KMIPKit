// What the guide (docs/cpp/agility.md) and the README of the package show is what the package has:
// every block of C++ compiles (guide_blocks.cpp); a block marked `<!-- cpp-example: path#part -->`
// is that part of the example, to the letter (the lines between `// [part]` and `// [/part]`, less
// their indent); every relative link leads to a file that exists.

#include <algorithm>
#include <regex>

#include "guide.hpp"
#include "test_harness.hpp"

/// How many blocks were compiled with this program.
int guide_blocks();

namespace {

const std::vector<std::filesystem::path> kPages{
    "docs/cpp/agility.md", "bindings/cpp-agility/README.md"};

/// The part `part` of the file `path`, less its indent.
std::vector<std::string> part_of(const std::string& path, const std::string& part) {
    const auto lines = guide::lines_of(path);
    const auto marker = [&](const std::string& text) {
        return std::find_if(lines.begin(), lines.end(), [&](const std::string& line) {
            const std::size_t start = line.find_first_not_of(' ');
            return start != std::string::npos && line.substr(start) == text;
        });
    };
    const auto start = marker("// [" + part + "]");
    const auto end = marker("// [/" + part + "]");
    if (start == lines.end() || end <= start || end == lines.end()) {
        throw kmipkit::test::AssertionFailed(path + " has no part " + part);
    }
    std::vector<std::string> kept(start + 1, end);
    std::size_t indent = std::string::npos;
    for (const std::string& line : kept) {
        indent = (std::min)(indent, line.find_first_not_of(' '));
    }
    for (std::string& line : kept) {
        line.erase(0, indent);
    }
    return kept;
}

void the_examples_shown_are_the_examples() {
    const std::string prefix = "cpp-example: ";
    int count = 0;
    for (const auto& page : kPages) {
        for (const auto& block : guide::blocks_of(page)) {
            if (!block.mark.starts_with(prefix)) {
                continue;
            }
            const std::string target = block.mark.substr(prefix.size());
            const std::size_t hash = target.find('#');
            if (block.lines != part_of(target.substr(0, hash), target.substr(hash + 1))) {
                throw kmipkit::test::AssertionFailed(page.string() + " does not show " + target);
            }
            ++count;
        }
    }
    KMIP_CHECK(count >= 6);
}

void the_code_of_every_page_compiled() { KMIP_CHECK(guide_blocks() >= 2); }

void every_link_leads_somewhere() {
    const std::regex link(R"(\]\(([^)#\s]+)(#[^)]*)?\))");
    for (const auto& page : kPages) {
        for (const std::string& line : guide::lines_of(page)) {
            for (std::sregex_iterator found(line.begin(), line.end(), link), end; found != end;
                 ++found) {
                const std::string target = (*found)[1];
                if (target.find("://") == std::string::npos &&
                    !std::filesystem::exists(page.parent_path() / target)) {
                    throw kmipkit::test::AssertionFailed(
                        page.string() + " links to " + target + ", which does not exist");
                }
            }
        }
    }
}

} // namespace

int main() {
    return kmipkit::test::run_suite(
        "guide",
        {{"the_examples_shown_are_the_examples", the_examples_shown_are_the_examples},
         {"the_code_of_every_page_compiled", the_code_of_every_page_compiled},
         {"every_link_leads_somewhere", every_link_leads_somewhere}});
}
