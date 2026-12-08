#pragma once
// Console + optional log file output of unmark-setup. The file is
// %ProgramData%\Unmark\logs\setup.log, opened only by the elevated process and only when the
// directory is provably admin-controlled.

#include <format>
#include <mutex>
#include <string>
#include <string_view>

#include <wil/resource.h>

namespace unmark::setup {

class Log {
public:
    explicit Log(bool quiet = false) : quiet_(quiet) {}
    Log(const Log&) = delete;
    Log& operator=(const Log&) = delete;

    // Appends to `file` from now on (best effort; false when it cannot be opened safely).
    bool attach_file(const std::wstring& file);
    void detach_file() noexcept;
    // Tests: collect everything in memory instead of printing.
    void capture(bool on) noexcept { capture_ = on; }
    [[nodiscard]] const std::string& captured() const noexcept { return captured_; }

    void info(std::string_view message);
    void warn(std::string_view message);
    void error(std::string_view message);
    void detail(std::string_view message);  // file only

    template <class... A>
    void info(std::format_string<A...> f, A&&... a) { info(std::string_view(std::format(f, std::forward<A>(a)...))); }
    template <class... A>
    void warn(std::format_string<A...> f, A&&... a) { warn(std::string_view(std::format(f, std::forward<A>(a)...))); }
    template <class... A>
    void error(std::format_string<A...> f, A&&... a) { error(std::string_view(std::format(f, std::forward<A>(a)...))); }

private:
    void write(std::string_view level, std::string_view message, bool console, bool to_stderr);

    bool quiet_;
    bool capture_ = false;
    std::string captured_;
    std::mutex mutex_;
    wil::unique_hfile file_;
};

}  // namespace unmark::setup
