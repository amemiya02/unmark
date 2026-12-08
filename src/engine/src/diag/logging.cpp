#include "unmark/diag/logging.hpp"

#include <windows.h>

#include <format>
#include <mutex>
#include <vector>

#include <spdlog/details/log_msg.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>

#include "unmark/core/strings.hpp"
#include "unmark/core/time.hpp"

namespace unmark::diag {

namespace {

// Marks a payload produced by log_event(): the rest is a JSON member list.
constexpr char k_event_marker = '\x1E';

std::mutex g_mutex;
std::vector<spdlog::sink_ptr> g_sinks;
spdlog::level::level_enum g_level = spdlog::level::info;

void append(spdlog::memory_buf_t& dest, std::string_view s) { dest.append(s.data(), s.data() + s.size()); }

// JSON string escaping with UTF-8 validation (ill-formed sequences become U+FFFD so that
// every log line stays parseable).
void append_escaped(spdlog::memory_buf_t& dest, std::string_view s) {
    static constexpr char hex[] = "0123456789abcdef";
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            switch (c) {
                case '"': append(dest, "\\\""); break;
                case '\\': append(dest, "\\\\"); break;
                case '\n': append(dest, "\\n"); break;
                case '\r': append(dest, "\\r"); break;
                case '\t': append(dest, "\\t"); break;
                default:
                    if (c < 0x20) {
                        const char esc[] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 0xF]};
                        dest.append(esc, esc + 6);
                    } else {
                        dest.push_back(static_cast<char>(c));
                    }
            }
            ++i;
            continue;
        }
        // Validate one multi-byte sequence.
        std::size_t len = (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
        bool ok = len != 0 && i + len <= s.size();
        for (std::size_t k = 1; ok && k < len; ++k) {
            ok = (static_cast<unsigned char>(s[i + k]) & 0xC0) == 0x80;
        }
        if (ok && len == 3) {
            // Reject surrogate code points (WTF-8 lone surrogates).
            const auto c1 = static_cast<unsigned char>(s[i + 1]);
            ok = !(c == 0xED && c1 >= 0xA0);
        }
        if (ok) {
            dest.append(s.data() + i, s.data() + i + len);
            i += len;
        } else {
            append(dest, "\\ufffd");
            ++i;
        }
    }
}

std::uint32_t current_pid() {
    static const std::uint32_t pid = ::GetCurrentProcessId();
    return pid;
}

class JsonFormatter final : public spdlog::formatter {
public:
    void format(const spdlog::details::log_msg& msg, spdlog::memory_buf_t& dest) override {
        append(dest, "{\"ts\":\"");
        append(dest, to_iso8601(from_time_point(msg.time)));
        append(dest, "\",\"level\":\"");
        const auto level = spdlog::level::to_string_view(msg.level);
        dest.append(level.data(), level.data() + level.size());
        append(dest, "\",\"logger\":\"");
        append_escaped(dest, std::string_view(msg.logger_name.data(), msg.logger_name.size()));
        append(dest, std::format("\",\"pid\":{},\"tid\":{},", current_pid(), msg.thread_id));

        const std::string_view payload(msg.payload.data(), msg.payload.size());
        if (!payload.empty() && payload.front() == k_event_marker) {
            append(dest, payload.substr(1));  // already valid JSON members
        } else {
            append(dest, "\"msg\":\"");
            append_escaped(dest, payload);
            append(dest, "\"");
        }
        if (msg.source.filename != nullptr) {
            std::string_view file = msg.source.filename;
            if (const auto pos = file.find_last_of("\\/"); pos != std::string_view::npos) {
                file = file.substr(pos + 1);
            }
            append(dest, ",\"src\":\"");
            append_escaped(dest, file);
            append(dest, std::format(":{}\"", msg.source.line));
        }
        append(dest, "}\n");
    }

    [[nodiscard]] std::unique_ptr<spdlog::formatter> clone() const override {
        return std::make_unique<JsonFormatter>();
    }
};

class HumanFormatter final : public spdlog::formatter {
public:
    void format(const spdlog::details::log_msg& msg, spdlog::memory_buf_t& dest) override {
        const auto ts = to_iso8601(from_time_point(msg.time));
        const auto level = spdlog::level::to_string_view(msg.level);
        append(dest, std::format("{} [{}] [{}] ", std::string_view(ts).substr(11, 12),
                                 std::string_view(level.data(), level.size()),
                                 std::string_view(msg.logger_name.data(), msg.logger_name.size())));
        std::string_view payload(msg.payload.data(), msg.payload.size());
        if (!payload.empty() && payload.front() == k_event_marker) {
            payload.remove_prefix(1);
        }
        append(dest, payload);
        append(dest, "\n");
    }

    [[nodiscard]] std::unique_ptr<spdlog::formatter> clone() const override {
        return std::make_unique<HumanFormatter>();
    }
};

}  // namespace

std::unique_ptr<spdlog::formatter> make_json_formatter() { return std::make_unique<JsonFormatter>(); }

Status init_logging(const LogConfig& config) {
    std::scoped_lock lock(g_mutex);
    std::vector<spdlog::sink_ptr> sinks;
    try {
        if (!config.directory.empty()) {
            std::error_code ec;
            std::filesystem::create_directories(config.directory, ec);
            if (ec) {
                return fail(Errc::win32, std::format("cannot create log directory: {}", ec.message()));
            }
            // Executables opt into the UTF-8 active code page (manifest), so a UTF-8 file
            // name is interpreted correctly by spdlog's narrow-character file APIs.
            const auto file = str::to_utf8((config.directory / (config.file_stem + ".log")).wstring());
            auto rotating = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(file, config.max_file_bytes,
                                                                                   config.max_files);
            rotating->set_formatter(make_json_formatter());
            sinks.push_back(std::move(rotating));
        }
        if (config.console) {
            auto console = std::make_shared<spdlog::sinks::stderr_color_sink_mt>();
            console->set_formatter(std::make_unique<HumanFormatter>());
            sinks.push_back(std::move(console));
        }
    } catch (const spdlog::spdlog_ex& ex) {
        return fail(Errc::win32, std::format("logging initialization failed: {}", ex.what()));
    }

    g_sinks = std::move(sinks);
    g_level = config.level;
    spdlog::drop_all();
    auto root = std::make_shared<spdlog::logger>("unmark", g_sinks.begin(), g_sinks.end());
    root->set_level(g_level);
    root->flush_on(spdlog::level::warn);
    spdlog::set_default_logger(root);
    spdlog::flush_every(std::chrono::seconds(2));
    return {};
}

void shutdown_logging() noexcept {
    try {
        std::scoped_lock lock(g_mutex);
        spdlog::shutdown();
        g_sinks.clear();
    } catch (...) {
        // Never throw during shutdown.
    }
}

std::shared_ptr<spdlog::logger> logger(std::string_view name) {
    std::scoped_lock lock(g_mutex);
    const std::string key(name);
    if (auto existing = spdlog::get(key)) {
        return existing;
    }
    auto log = std::make_shared<spdlog::logger>(key, g_sinks.begin(), g_sinks.end());
    log->set_level(g_level);
    log->flush_on(spdlog::level::warn);
    spdlog::register_logger(log);
    return log;
}

void log_event(spdlog::logger& log, spdlog::level::level_enum level, std::string_view event,
               const nlohmann::json& data) {
    if (!log.should_log(level)) {
        return;
    }
    std::string payload(1, k_event_marker);
    payload += "\"event\":";
    payload += nlohmann::json(event).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    payload += ",\"data\":";
    payload += data.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    log.log(level, spdlog::string_view_t(payload.data(), payload.size()));
}

}  // namespace unmark::diag
