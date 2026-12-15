// The headers can be included after <windows.h>, which defines these macros: that this compiles is
// the test.
#include <algorithm>
#include <any>
#include <array>
#include <chrono>
#include <functional>
#include <future>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <variant>
#include <vector>

#define interface struct
#define near
#define far
#define small char
#define min(a, b) (((a) < (b)) ? (a) : (b))
#define max(a, b) (((a) > (b)) ? (a) : (b))
#define IN
#define OUT
#define OPTIONAL
#define ERROR 0
#define DELETE (0x00010000L)
#define IGNORE 0
#define STRICT 1
#define VOID void
#define CALLBACK
#define CreateFile CreateFileA
#define GetObject GetObjectA

#include <kmipkit/agility/agility.hpp>

int main() {
    const kmipkit::agility::VerifyOptions options{};
    return options.one_is_enough ? 1 : 0;
}
