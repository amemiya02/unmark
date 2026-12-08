#include "log.hpp"

#include <windows.h>

#include <cstdio>

#include "unmark/core/path.hpp"
#include "unmark/core/time.hpp"

namespace unmark::setup {

namespace {
constexpr LONGLONG k_rotate_bytes = 4ll * 1024 * 1024;
}

bool Log::attach_file(const std::wstring& raw) {
    const auto file = path::normalize(raw);
    // Rotate once it gets large (setup.log -> setup.log.1).
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (::GetFileAttributesExW(path::to_extended(file).c_str(), GetFileExInfoStandard, &data) &&
        (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        ((static_cast<LONGLONG>(data.nFileSizeHigh) << 32) | data.nFileSizeLow) > k_rotate_bytes) {
        ::MoveFileExW(path::to_extended(file).c_str(), path::to_extended(file + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
    }
    wil::unique_hfile h(::CreateFileW(path::to_extended(file).c_str(), FILE_APPEND_DATA | SYNCHRONIZE | READ_CONTROL,
                                      FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!h) return false;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        return false;
    }
    std::scoped_lock lock(mutex_);
    file_ = std::move(h);
    return true;
}

void Log::detach_file() noexcept {
    std::scoped_lock lock(mutex_);
    file_.reset();
}

void Log::info(std::string_view m) { write("info", m, !quiet_, false); }
void Log::warn(std::string_view m) { write("warn", m, true, true); }
void Log::error(std::string_view m) { write("error", m, true, true); }
void Log::detail(std::string_view m) { write("debug", m, false, false); }

void Log::write(std::string_view level, std::string_view message, bool console, bool to_stderr) {
    std::scoped_lock lock(mutex_);
    if (capture_) {
        captured_.append(level).append(": ").append(message).append("\n");
        return;
    }
    if (console) {
        std::FILE* out = to_stderr ? stderr : stdout;
        if (level == "warn") std::fputs("warning: ", out);
        if (level == "error") std::fputs("error: ", out);
        std::fwrite(message.data(), 1, message.size(), out);
        std::fputc('\n', out);
        std::fflush(out);
    }
    if (file_) {
        std::string line = to_iso8601(now_filetime());
        line.append(" [").append(level).append("] pid ").append(std::to_string(::GetCurrentProcessId())).append(": ");
        line.append(message).append("\r\n");
        DWORD written = 0;
        ::WriteFile(file_.get(), line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    }
}

}  // namespace unmark::setup
