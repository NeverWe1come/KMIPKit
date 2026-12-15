#include "kmipkit/logs.hpp"
#include "kmipkit/version.hpp"
#include "detail/convert.hpp"

#include <memory>
#include <mutex>

#include "kmipkit.h"

namespace kmipkit {

namespace {

std::mutex g_log_mutex;
std::shared_ptr<LogCallback> g_log_callback;

void log_trampoline(void* /*user*/, std::uint32_t level, const char* target, const char* message) {
    std::shared_ptr<LogCallback> cb;
    {
        std::lock_guard<std::mutex> lock(g_log_mutex);
        cb = g_log_callback;
    }
    if (!cb || !(*cb)) {
        return;
    }
    try {
        LogRecord rec{};
        rec.level = static_cast<LogLevel>(level);
        rec.target = target != nullptr ? std::string(target) : std::string{};
        rec.message = message != nullptr ? detail::translate_c_names(message) : std::string{};
        (*cb)(rec);
    } catch (...) {
        // Never allow C++ exceptions to unwind across the C callback boundary.
    }
}

} // namespace

void set_logger(LogLevel level, LogCallback callback) {
    check_abi();
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (level == LogLevel::Off || !callback) {
        kmip_log_set(KMIP_LOG_OFF, nullptr, nullptr);
        g_log_callback.reset();
        return;
    }
    g_log_callback = std::make_shared<LogCallback>(std::move(callback));
    const kmip_status st = kmip_log_set(static_cast<std::uint32_t>(level), &log_trampoline, nullptr);
    if (st != KMIP_STATUS_OK) {
        g_log_callback.reset();
        detail::throw_error(st, nullptr);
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
        if (active_) {
            set_logger(LogLevel::Off, {});
        }
        active_ = other.active_;
        other.active_ = false;
    }
    return *this;
}

ScopedLogger::~ScopedLogger() noexcept {
    if (active_) {
        try {
            set_logger(LogLevel::Off, {});
        } catch (...) {
        }
    }
}

namespace detail {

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
