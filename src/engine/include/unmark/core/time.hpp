#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace unmark {

// 100-nanosecond intervals since 1601-01-01T00:00:00Z (Windows FILETIME), UTC.
using FileTime = std::int64_t;

inline constexpr FileTime k_filetime_ticks_per_second = 10'000'000;
inline constexpr FileTime k_filetime_ticks_per_day = k_filetime_ticks_per_second * 86'400;

[[nodiscard]] FileTime now_filetime() noexcept;  // GetSystemTimePreciseAsFileTime
[[nodiscard]] FileTime filetime_from_parts(std::uint32_t low, std::uint32_t high) noexcept;
[[nodiscard]] std::chrono::system_clock::time_point to_time_point(FileTime ft) noexcept;
[[nodiscard]] FileTime from_time_point(std::chrono::system_clock::time_point tp) noexcept;

// ISO-8601 UTC with 7 fractional digits: "2026-12-07T10:11:12.1234567Z".
[[nodiscard]] std::string to_iso8601(FileTime ft);
// Accepts "YYYY-MM-DDTHH:MM:SS[.f{1,7}]Z".
[[nodiscard]] std::optional<FileTime> from_iso8601(std::string_view s);

}  // namespace unmark
