#include "unmark/core/time.hpp"

#include <windows.h>

#include <charconv>
#include <format>

namespace unmark {

namespace {
// FILETIME of the Unix epoch (1970-01-01T00:00:00Z).
constexpr FileTime k_unix_epoch_filetime = 116'444'736'000'000'000LL;
}  // namespace

FileTime now_filetime() noexcept {
    FILETIME ft{};
    ::GetSystemTimePreciseAsFileTime(&ft);
    return filetime_from_parts(ft.dwLowDateTime, ft.dwHighDateTime);
}

FileTime filetime_from_parts(std::uint32_t low, std::uint32_t high) noexcept {
    return static_cast<FileTime>((static_cast<std::uint64_t>(high) << 32) | low);
}

std::chrono::system_clock::time_point to_time_point(FileTime ft) noexcept {
    using ticks = std::chrono::duration<std::int64_t, std::ratio<1, 10'000'000>>;
    return std::chrono::system_clock::time_point(
        std::chrono::duration_cast<std::chrono::system_clock::duration>(ticks(ft - k_unix_epoch_filetime)));
}

FileTime from_time_point(std::chrono::system_clock::time_point tp) noexcept {
    using ticks = std::chrono::duration<std::int64_t, std::ratio<1, 10'000'000>>;
    return std::chrono::duration_cast<ticks>(tp.time_since_epoch()).count() + k_unix_epoch_filetime;
}

std::string to_iso8601(FileTime ft) {
    if (ft < 0) {
        ft = 0;
    }
    const auto fraction = ft % k_filetime_ticks_per_second;
    const auto whole = ft - fraction;
    FILETIME f{};
    f.dwLowDateTime = static_cast<DWORD>(static_cast<std::uint64_t>(whole) & 0xFFFFFFFFu);
    f.dwHighDateTime = static_cast<DWORD>(static_cast<std::uint64_t>(whole) >> 32);
    SYSTEMTIME st{};
    if (!::FileTimeToSystemTime(&f, &st)) {
        return "1601-01-01T00:00:00.0000000Z";
    }
    return std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z", st.wYear, st.wMonth, st.wDay, st.wHour,
                       st.wMinute, st.wSecond, fraction);
}

std::optional<FileTime> from_iso8601(std::string_view s) {
    // YYYY-MM-DDTHH:MM:SS[.fffffff]Z
    if (s.size() < 20 || s.back() != 'Z') {
        return std::nullopt;
    }
    auto num = [&](std::size_t pos, std::size_t len, int& out) {
        const auto* first = s.data() + pos;
        const auto [ptr, ec] = std::from_chars(first, first + len, out);
        return ec == std::errc{} && ptr == first + len;
    };
    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (!num(0, 4, year) || s[4] != '-' || !num(5, 2, month) || s[7] != '-' || !num(8, 2, day) ||
        (s[10] != 'T' && s[10] != 't') || !num(11, 2, hour) || s[13] != ':' || !num(14, 2, minute) ||
        s[16] != ':' || !num(17, 2, second)) {
        return std::nullopt;
    }
    FileTime fraction = 0;
    std::size_t pos = 19;
    if (s[pos] == '.') {
        ++pos;
        int digits = 0;
        while (pos < s.size() - 1) {
            const char c = s[pos];
            if (c < '0' || c > '9' || digits >= 7) {
                return std::nullopt;
            }
            fraction = fraction * 10 + (c - '0');
            ++digits;
            ++pos;
        }
        if (digits == 0) {
            return std::nullopt;
        }
        for (; digits < 7; ++digits) {
            fraction *= 10;
        }
    }
    if (pos != s.size() - 1) {
        return std::nullopt;
    }
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(year);
    st.wMonth = static_cast<WORD>(month);
    st.wDay = static_cast<WORD>(day);
    st.wHour = static_cast<WORD>(hour);
    st.wMinute = static_cast<WORD>(minute);
    st.wSecond = static_cast<WORD>(second);
    FILETIME f{};
    if (!::SystemTimeToFileTime(&st, &f)) {
        return std::nullopt;
    }
    return filetime_from_parts(f.dwLowDateTime, f.dwHighDateTime) + fraction;
}

}  // namespace unmark
