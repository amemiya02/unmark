#pragma once
// String utilities. Internally Windows APIs use UTF-16 (std::wstring); persistence, JSON,
// logs and IPC use UTF-8 (std::string). Conversions are WTF-8 so that ill-formed UTF-16
// (unpaired surrogates, which NTFS and the registry permit) round-trips losslessly.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace unmark::str {

// UTF-16 -> WTF-8 (lossless; unpaired surrogates become 3-byte sequences).
[[nodiscard]] std::string to_utf8(std::wstring_view wide);
// WTF-8/UTF-8 -> UTF-16. Ill-formed byte sequences become U+FFFD.
[[nodiscard]] std::wstring to_wide(std::string_view utf8);

// True when `utf8` is strictly well-formed UTF-8 (no surrogate code points).
[[nodiscard]] bool is_valid_utf8(std::string_view utf8) noexcept;

// Ordinal, case-insensitive (Windows "OrdinalIgnoreCase" semantics).
[[nodiscard]] bool iequals(std::wstring_view a, std::wstring_view b) noexcept;
[[nodiscard]] bool istarts_with(std::wstring_view s, std::wstring_view prefix) noexcept;
[[nodiscard]] bool iends_with(std::wstring_view s, std::wstring_view suffix) noexcept;
[[nodiscard]] bool icontains(std::wstring_view haystack, std::wstring_view needle);
[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept;

// Invariant-culture uppercase mapping (matches OrdinalIgnoreCase comparisons).
[[nodiscard]] std::wstring to_upper(std::wstring_view s);
[[nodiscard]] std::wstring to_lower(std::wstring_view s);
[[nodiscard]] std::string to_lower_ascii(std::string_view s);

[[nodiscard]] std::wstring_view trim(std::wstring_view s) noexcept;
[[nodiscard]] std::string_view trim(std::string_view s) noexcept;

// Splits on a single separator; empty fields are preserved ("a;;b" -> {"a","","b"}).
[[nodiscard]] std::vector<std::wstring_view> split(std::wstring_view s, wchar_t sep);
[[nodiscard]] std::vector<std::string_view> split(std::string_view s, char sep);
[[nodiscard]] std::wstring join(std::span<const std::wstring> parts, std::wstring_view sep);

[[nodiscard]] std::string hex_encode(std::span<const std::byte> bytes);
[[nodiscard]] std::string hex_encode(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::optional<std::vector<std::byte>> hex_decode(std::string_view hex);

// RFC 4648 base64 (standard alphabet, padded).
[[nodiscard]] std::string base64_encode(std::span<const std::byte> bytes);
[[nodiscard]] std::optional<std::vector<std::byte>> base64_decode(std::string_view text);

// Splits a REG_MULTI_SZ payload (double NUL terminated UTF-16) into strings.
[[nodiscard]] std::vector<std::wstring> split_multi_sz(std::wstring_view data);
// Builds a REG_MULTI_SZ payload, including the terminating double NUL.
[[nodiscard]] std::wstring join_multi_sz(std::span<const std::wstring> items);

// Tokens for heuristic name matching: alphanumeric runs, lowercased, length >= min_len.
[[nodiscard]] std::vector<std::wstring> name_tokens(std::wstring_view s, std::size_t min_len = 3);

}  // namespace unmark::str
