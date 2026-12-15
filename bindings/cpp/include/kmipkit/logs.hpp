#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>

#include "kmipkit/enums.hpp"

namespace kmipkit {

/// A log record emitted by the native KMIPKit library.
struct LogRecord {
    LogLevel level{LogLevel::Off};
    std::string target{};
    std::string message{};
};

/// Callback receiving native KMIPKit log records.
using LogCallback = std::function<void(const LogRecord&)>;

/// Installs (or clears when empty/Off) the global native log sink and level.
void set_logger(LogLevel level, LogCallback callback = {});

/// Returns the active native log level.
[[nodiscard]] LogLevel log_level() noexcept;

/// RAII guard that installs a logger and disables logging on destruction.
class ScopedLogger {
public:
    ScopedLogger(LogLevel level, LogCallback callback);
    ScopedLogger(const ScopedLogger&) = delete;
    ScopedLogger& operator=(const ScopedLogger&) = delete;
    ScopedLogger(ScopedLogger&& other) noexcept;
    ScopedLogger& operator=(ScopedLogger&& other) noexcept;
    ~ScopedLogger() noexcept;

private:
    bool active_{false};
};

/// An event emitted during client request/response/retry/reconnect activity.
struct TraceEvent {
    EventKind kind{EventKind::Request};
    std::string text{};
    std::string message{};
    std::chrono::microseconds elapsed{0};
    std::string host{};
    std::uint16_t port{0};
    std::uint32_t attempt{0};
    std::uint32_t attempts{0};
    std::string error{};
    std::string hint{};
};

/// Callback receiving client trace events.
using TraceCallback = std::function<void(const TraceEvent&)>;

} // namespace kmipkit
