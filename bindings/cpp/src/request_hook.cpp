#include "kmipkit/request_hook.hpp"
#include "kmipkit/errors.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <algorithm>
#include <exception>
#include <span>
#include <string>

#include "kmipkit.h"

namespace kmipkit::detail {

namespace {

/// Refuses the request. If not even the reason can be written, it is refused without one.
void refuse(kmip_verdict* verdict, const char* before, const char* after) noexcept {
    try {
        const std::string reason = std::string(before) + after;
        kmip_verdict_refuse(verdict, reason.c_str(), nullptr);
    } catch (...) {
        kmip_verdict_refuse(verdict, nullptr, nullptr);
    }
}

void fill(kmip_verdict* verdict, const Item& message) {
    auto bytes = message.encode(Encoding::Ttlv);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_verdict_fill(verdict, bytes.data(), bytes.size(), &err);
    secure_erase(bytes);
    if (st != KMIP_STATUS_OK) {
        throw_error(st, err);
    }
}

} // namespace

extern "C" void kmipkit_cpp_request_hook(
    void* user, const std::uint8_t* message, std::size_t len, kmip_verdict* verdict) {
    const Inside inside(&kCallback);
    try {
        const auto& hook = *static_cast<const RequestHook*>(user);
        const Verdict said = hook(Item::decode(Encoding::Ttlv, std::span(message, len)));
        if (const Item* filled = said.message()) {
            fill(verdict, *filled);
        } else if (const std::string* reason = said.reason()) {
            // A C text ends at its first NUL.
            std::string whole = *reason;
            std::replace(whole.begin(), whole.end(), '\0', ' ');
            refuse(verdict, "", whole.c_str());
        }
    } catch (const std::exception& ex) {
        refuse(verdict, "the request hook failed: ", ex.what());
    } catch (...) {
        refuse(verdict, "the request hook failed: ", "it threw what is not a std::exception");
    }
}

} // namespace kmipkit::detail
