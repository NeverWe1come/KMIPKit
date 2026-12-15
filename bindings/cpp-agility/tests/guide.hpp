#pragma once

// The blocks of code of a page of the guide.

#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace guide {

/// A block of code of a page: the comment before it, if there is one.
struct Block {
    std::string mark;
    std::string language;
    std::vector<std::string> lines;
};

inline std::vector<std::string> lines_of(const std::filesystem::path& path) {
    std::ifstream file(path);
    if (!file) {
        throw std::runtime_error("cannot read " + path.string());
    }
    std::vector<std::string> lines;
    for (std::string line; std::getline(file, line);) {
        if (line.ends_with('\r')) {
            line.pop_back();
        }
        lines.push_back(line);
    }
    return lines;
}

inline std::vector<Block> blocks_of(const std::filesystem::path& page) {
    std::vector<Block> blocks;
    bool inside = false;
    std::string before;
    for (const std::string& line : lines_of(page)) {
        if (line.starts_with("```")) {
            if (!inside) {
                const bool marked = before.starts_with("<!-- ") && before.ends_with(" -->");
                blocks.push_back(
                    {marked ? before.substr(5, before.size() - 9) : "", line.substr(3), {}});
            }
            inside = !inside;
        } else if (inside) {
            blocks.back().lines.push_back(line);
        }
        before = line;
    }
    return blocks;
}

} // namespace guide
