#include "kmipkit/logs.hpp"
#include "kmipkit/version.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <iostream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

namespace {

// One change of the logs at a time.
std::mutex g_setting;
// Held only to read or change the callback, never during a call: kmip_log_set waits for them.
std::mutex g_callback_mutex;
std::shared_ptr<const LogCallback> g_callback;
// Held while the callback has a line of the binding's own, for which kmip_log_set does not wait.
std::shared_mutex g_own_line;

std::shared_ptr<const LogCallback> current_callback() {
    const std::lock_guard<std::mutex> lock(g_callback_mutex);
    return g_callback;
}

/// A line with the names of C++. Only the hint of an error is the library's own text: the
/// rest may quote the server.
std::string in_cpp(std::uint32_t level, std::string_view line) {
    const auto hint = level == KMIP_LOG_ERROR ? line.find("; hint: ") : std::string_view::npos;
    if (hint == std::string_view::npos) {
        return std::string(line);
    }
    return std::string(line.substr(0, hint)) + detail::translate_c_names(line.substr(hint));
}

void log_trampoline(void* /*user*/, std::uint32_t level, const char* target, const char* message) {
    const detail::Inside inside(&detail::kCallback);
    try {
        if (const auto callback = current_callback()) {
            (*callback)(LogRecord{
                static_cast<LogLevel>(level),
                detail::get_text(target),
                in_cpp(level, message != nullptr ? message : "")});
        }
    } catch (...) {
        // Never allow C++ exceptions to unwind across the C callback boundary.
    }
}

void turn_off() noexcept {
    try {
        set_logger(LogLevel::Off);
    } catch (...) {
        // Nothing to turn off: the library is not the one of this binding.
    }
}

} // namespace

void set_logger(LogLevel level, LogCallback callback) {
    check_abi();
    std::unique_lock<std::mutex> setting(g_setting, std::defer_lock);
    // Another thread may have it while it waits for the function this one is in.
    if (!detail::Inside::of(&detail::kCallback)) {
        setting.lock();
    }
    std::shared_ptr<const LogCallback> given;
    if (level != LogLevel::Off && callback) {
        given = std::make_shared<const LogCallback>(std::move(callback));
    }
    const auto function = given ? &log_trampoline : nullptr;
    const auto swap = [&given] {
        const std::lock_guard<std::mutex> lock(g_callback_mutex);
        g_callback.swap(given);
    };
    swap();
    const kmip_status st = kmip_log_set(static_cast<std::uint32_t>(level), function, nullptr);
    if (st != KMIP_STATUS_OK) {
        swap();
        detail::throw_error(st, nullptr);
    }
    if (setting.owns_lock()) {
        const std::lock_guard<std::shared_mutex> no_line_in_progress(g_own_line);
    }
}

LogLevel log_level() noexcept {
    return static_cast<LogLevel>(kmip_log_level());
}

ScopedLogger::ScopedLogger(LogLevel level, LogCallback callback) : active_(true) {
    set_logger(level, std::move(callback));
}

ScopedLogger::ScopedLogger(ScopedLogger&& other) noexcept : active_(other.active_) {
    other.active_ = false;
}

ScopedLogger& ScopedLogger::operator=(ScopedLogger&& other) noexcept {
    if (this != &other) {
        // There is one logger: if `other` has one, it replaced that of this already.
        if (active_ && !other.active_) {
            turn_off();
        }
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

ScopedLogger::~ScopedLogger() noexcept {
    if (active_) {
        turn_off();
    }
}

namespace detail {

void log_failure(const char* message, const char* what) noexcept {
    try {
        std::shared_lock<std::shared_mutex> line(g_own_line, std::defer_lock);
        // A logger may itself answer a request, in the middle of a line.
        if (!Inside::of(&g_own_line)) {
            line.lock();
        }
        const Inside own(&g_own_line);
        const Inside inside(&kCallback);
        const LogRecord record{LogLevel::Error, "kmipkit", std::string(message) + ": " + what};
        if (const auto callback = current_callback()) {
            (*callback)(record);
        } else if (log_level() != LogLevel::Off) {
            std::cerr << "ERROR " + record.target + ": " + record.message + "\n";
        }
    } catch (...) {
        // Not even from a logger does an exception cross into the library.
    }
}

void trace_trampoline(void* user, const kmip_event* ev) {
    const auto& callback = *static_cast<const TraceCallback*>(user);
    const Inside inside(&kCallback);
    try {
        callback(event_from_c(*ev));
    } catch (...) {
        // Never allow C++ exceptions to unwind across C callbacks.
    }
}

TraceEvent event_from_c(const kmip_event& ev) {
    TraceEvent out{};
    out.kind = static_cast<EventKind>(ev.kind);
    out.text = get_text(ev.text);
    out.message = get_text(ev.message);
    out.elapsed = std::chrono::microseconds(ev.elapsed_us);
    out.host = get_text(ev.host);
    out.port = ev.port;
    out.attempt = ev.attempt;
    out.attempts = ev.attempts;
    if (ev.error != nullptr) {
        out.error = translate_c_names(ev.error);
    }
    if (ev.hint != nullptr) {
        out.hint = translate_c_names(ev.hint);
    }
    return out;
}

} // namespace detail

} // namespace kmipkit
