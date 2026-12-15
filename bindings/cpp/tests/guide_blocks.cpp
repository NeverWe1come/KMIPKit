// Writes the blocks of C++ of the guide to one file, which the test `guide` compiles against the
// binding as it is: guide_blocks REPOSITORY OUTPUT. Each page is a namespace of its own. A block
// that declares something (its first line of code has no indentation and opens a function or a
// class) goes in it as it is; any other is the body of a function, with what docs/cpp.md says is
// given. A block after <!-- cpp-example: file --> is that file, to the letter.

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

std::string read(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read " + path.string());
    }
    std::string text{std::istreambuf_iterator<char>(in), {}};
    std::erase(text, '\r');
    return text;
}

std::vector<std::string> pages(const fs::path& repository) {
    std::vector<std::string> found{"docs/cpp.md", "bindings/cpp/README.md"};
    for (const auto& entry : fs::recursive_directory_iterator(repository / "docs" / "cpp")) {
        const std::string page = fs::relative(entry.path(), repository).generic_string();
        // The page of another package, kmipkit-agility: its own tests read it.
        if (entry.path().extension() == ".md" && page != "docs/cpp/agility.md") {
            found.push_back(page);
        }
    }
    std::sort(found.begin(), found.end());
    return found;
}

bool declares(const std::string& code) {
    static const std::regex opening(
        "(^|\n)(class |struct |template|namespace |[A-Za-z_][\\w:<>,&* ]* [&*]?\\w+\\([^;={]*\\)"
        "( const)?\\s*\\{)");
    return std::regex_search(code, opening);
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 3) {
            throw std::runtime_error("usage: guide_blocks REPOSITORY OUTPUT");
        }
        const fs::path repository = argv[1];
        const std::string marker = "<!-- cpp-example: ";
        const std::string fence = "```cpp";
        std::string includes;
        std::string body;
        int blocks = 0;
        int shown = 0;
        for (const std::string& page : pages(repository)) {
            std::istringstream lines(read(repository / page));
            body += "namespace page_" + std::to_string(blocks) + " {\n";
            std::string before;
            std::string line;
            for (int number = 1; std::getline(lines, line); ++number) {
                if (line != fence) {
                    if (line.find(fence) != std::string::npos) {
                        throw std::runtime_error(
                            page + ":" + std::to_string(number) + ": a block this does not read");
                    }
                    before = line;
                    continue;
                }
                const int first = number + 1;
                std::string whole;
                std::string code;
                std::string its_includes;
                while (++number, std::getline(lines, line) && line != "```") {
                    whole += line + "\n";
                    // An include keeps its line, which the errors name.
                    const bool include = line.starts_with("#include");
                    if (include) {
                        its_includes += line + "\n";
                    }
                    code += (include ? "" : line) + "\n";
                }
                if (before.starts_with(marker)) {
                    const std::string file =
                        before.substr(marker.size(), before.find(" -->") - marker.size());
                    if (read(repository / file) != whole) {
                        throw std::runtime_error(page + " does not show " + file + " as it is");
                    }
                    ++shown;
                    continue;
                }
                includes += its_includes;
                const std::string at = "#line " + std::to_string(first) + " \"" + page + "\"\n";
                body += declares(code)
                    ? at + code
                    : "void block_" + std::to_string(blocks) + "() {\n" + at + code + "}\n";
                ++blocks;
            }
            body += "}\n";
        }
        if (blocks < 150 || shown < 1) {
            throw std::runtime_error("only " + std::to_string(blocks) + " blocks of C++");
        }
        std::ofstream out(argv[2], std::ios::binary);
        out << includes << read(repository / "bindings/cpp/tests/guide_given.hpp") << body;
        if (!out.flush()) {
            throw std::runtime_error(std::string("cannot write ") + argv[2]);
        }
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << failure.what() << '\n';
        return 1;
    }
}
