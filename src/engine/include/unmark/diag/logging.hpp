#pragma once
// Structured logging: one JSON object per line, rotating files, optional console mirror.
//   {"ts":"2026-12-07T10:11:12.1234567Z","level":"info","logger":"engine","pid":1,"tid":2,
//    "msg":"text"}                       <- plain message
//   {..., "event":"session.begin","data":{"sessionId":5}}   <- structured event

#include <cstddef>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "unmark/core/error.hpp"

namespace unmark::diag {

struct LogConfig {
    std::filesystem::path directory;          // empty: no file sink
    std::string file_stem = "unmark";         // <stem>.log, <stem>.1.log, ...
    std::size_t max_file_bytes = 10u * 1024u * 1024u;
    std::size_t max_files = 10;
    spdlog::level::level_enum level = spdlog::level::info;
    bool console = false;                     // mirror to stderr (human readable)
};

// Installs the default logger ("unmark") and registers the JSON formatter. Safe to call
// again to reconfigure.
[[nodiscard]] Status init_logging(const LogConfig& config);
void shutdown_logging() noexcept;

// Named child logger sharing the configured sinks (e.g. "etw", "ipc", "uninstall").
[[nodiscard]] std::shared_ptr<spdlog::logger> logger(std::string_view name);

// Emits a structured event: `data` is embedded as a JSON object, not as an escaped string.
void log_event(spdlog::logger& log, spdlog::level::level_enum level, std::string_view event,
               const nlohmann::json& data = nlohmann::json::object());

// Formatter used by init_logging(); exposed for tests.
[[nodiscard]] std::unique_ptr<spdlog::formatter> make_json_formatter();

}  // namespace unmark::diag
