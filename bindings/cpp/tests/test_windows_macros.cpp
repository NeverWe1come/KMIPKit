// The headers can be included after <windows.h>, which defines these macros: that this
// compiles is the test.
#include <algorithm>
#include <any>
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

#include <kmipkit/kmipkit.hpp>

int main() {
    kmipkit::PKCS11Request request{};
    request.interface_ = "PKCS 11";
    return request.interface_.has_value() ? 0 : 1;
}
