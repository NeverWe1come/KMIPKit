// Every hint of the library, as C writes it (crates/kmipkit-ffi/tests/hints.txt, kept by the
// tests of the C library), is read with the names of C++.
#include <fstream>
#include <iostream>
#include <string>

#include "detail/convert.hpp"

int main() {
    std::ifstream file("crates/kmipkit-ffi/tests/hints.txt");
    std::string line;
    int hints = 0;
    int failed = 0;
    while (std::getline(file, line)) {
        if (line.empty() || line.front() == '#') {
            continue;
        }
        ++hints;
        const std::string read = kmipkit::detail::translate_c_names(line);
        if (read.find("kmip_") != std::string::npos || read.find("KMIP_") != std::string::npos) {
            std::cerr << "a name of C is left: " << read << '\n';
            ++failed;
        }
    }
    std::cout << hints << " hints, " << failed << " with a name of C\n";
    return hints >= 30 && failed == 0 ? 0 : 1;
}
