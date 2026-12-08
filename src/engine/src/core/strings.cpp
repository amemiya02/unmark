#include "unmark/core/strings.hpp"

#include <windows.h>

#include <algorithm>
#include <cwctype>
#include <unordered_set>

namespace unmark::str {

namespace {

constexpr bool is_high_surrogate(std::uint32_t c) noexcept { return c >= 0xD800 && c <= 0xDBFF; }
constexpr bool is_low_surrogate(std::uint32_t c) noexcept { return c >= 0xDC00 && c <= 0xDFFF; }

void append_code_point(std::string& out, std::uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

void append_utf16(std::wstring& out, std::uint32_t cp) {
    if (cp < 0x10000) {
        out.push_back(static_cast<wchar_t>(cp));
    } else {
        cp -= 0x10000;
        out.push_back(static_cast<wchar_t>(0xD800 + (cp >> 10)));
        out.push_back(static_cast<wchar_t>(0xDC00 + (cp & 0x3FF)));
    }
}

// Decodes one (W)UTF-8 sequence at s[i]. Returns the code point and advances i, or
// returns 0xFFFFFFFF (and advances by one byte) for an ill-formed sequence.
// `allow_surrogates` accepts the 3-byte encodings of U+D800..U+DFFF (WTF-8).
std::uint32_t decode_one(std::string_view s, std::size_t& i, bool allow_surrogates) noexcept {
    const auto b0 = static_cast<unsigned char>(s[i]);
    if (b0 < 0x80) {
        ++i;
        return b0;
    }
    std::size_t len = 0;
    std::uint32_t cp = 0;
    std::uint32_t min = 0;
    if ((b0 & 0xE0) == 0xC0) {
        len = 2;
        cp = b0 & 0x1F;
        min = 0x80;
    } else if ((b0 & 0xF0) == 0xE0) {
        len = 3;
        cp = b0 & 0x0F;
        min = 0x800;
    } else if ((b0 & 0xF8) == 0xF0) {
        len = 4;
        cp = b0 & 0x07;
        min = 0x10000;
    } else {
        ++i;
        return 0xFFFFFFFFu;
    }
    if (i + len > s.size()) {
        ++i;
        return 0xFFFFFFFFu;
    }
    for (std::size_t k = 1; k < len; ++k) {
        const auto b = static_cast<unsigned char>(s[i + k]);
        if ((b & 0xC0) != 0x80) {
            ++i;
            return 0xFFFFFFFFu;
        }
        cp = (cp << 6) | (b & 0x3F);
    }
    if (cp < min || cp > 0x10FFFF || (!allow_surrogates && cp >= 0xD800 && cp <= 0xDFFF)) {
        ++i;
        return 0xFFFFFFFFu;
    }
    i += len;
    return cp;
}

bool is_space(wchar_t c) noexcept {
    return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n' || c == L'\v' || c == L'\f';
}

std::wstring map_case(std::wstring_view s, DWORD flag) {
    if (s.empty()) {
        return {};
    }
    // ASCII fast path.
    if (std::all_of(s.begin(), s.end(), [](wchar_t c) { return c < 0x80; })) {
        std::wstring out(s);
        for (auto& c : out) {
            if (flag == LCMAP_UPPERCASE && c >= L'a' && c <= L'z') {
                c = static_cast<wchar_t>(c - (L'a' - L'A'));
            } else if (flag == LCMAP_LOWERCASE && c >= L'A' && c <= L'Z') {
                c = static_cast<wchar_t>(c + (L'a' - L'A'));
            }
        }
        return out;
    }
    const int in_len = static_cast<int>(s.size());
    const int needed = ::LCMapStringEx(LOCALE_NAME_INVARIANT, flag, s.data(), in_len, nullptr, 0, nullptr, nullptr, 0);
    if (needed <= 0) {
        return std::wstring(s);
    }
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    const int written =
        ::LCMapStringEx(LOCALE_NAME_INVARIANT, flag, s.data(), in_len, out.data(), needed, nullptr, nullptr, 0);
    if (written <= 0) {
        return std::wstring(s);
    }
    out.resize(static_cast<std::size_t>(written));
    return out;
}

}  // namespace

std::string to_utf8(std::wstring_view wide) {
    std::string out;
    out.reserve(wide.size() + wide.size() / 2);
    for (std::size_t i = 0; i < wide.size(); ++i) {
        std::uint32_t c = static_cast<std::uint16_t>(wide[i]);
        if (is_high_surrogate(c) && i + 1 < wide.size() &&
            is_low_surrogate(static_cast<std::uint16_t>(wide[i + 1]))) {
            const std::uint32_t lo = static_cast<std::uint16_t>(wide[i + 1]);
            c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
            ++i;
        }
        append_code_point(out, c);  // lone surrogates are encoded as-is (WTF-8)
    }
    return out;
}

std::wstring to_wide(std::string_view utf8) {
    std::wstring out;
    out.reserve(utf8.size());
    std::size_t i = 0;
    while (i < utf8.size()) {
        const std::uint32_t cp = decode_one(utf8, i, /*allow_surrogates=*/true);
        if (cp == 0xFFFFFFFFu) {
            out.push_back(static_cast<wchar_t>(0xFFFD));
        } else {
            append_utf16(out, cp);
        }
    }
    return out;
}

bool is_valid_utf8(std::string_view utf8) noexcept {
    std::size_t i = 0;
    while (i < utf8.size()) {
        if (decode_one(utf8, i, /*allow_surrogates=*/false) == 0xFFFFFFFFu) {
            return false;
        }
    }
    return true;
}

bool iequals(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    if (a.empty()) {
        return true;
    }
    return ::CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()),
                                  TRUE) == CSTR_EQUAL;
}

bool istarts_with(std::wstring_view s, std::wstring_view prefix) noexcept {
    return s.size() >= prefix.size() && iequals(s.substr(0, prefix.size()), prefix);
}

bool iends_with(std::wstring_view s, std::wstring_view suffix) noexcept {
    return s.size() >= suffix.size() && iequals(s.substr(s.size() - suffix.size()), suffix);
}

bool icontains(std::wstring_view haystack, std::wstring_view needle) {
    if (needle.empty()) {
        return true;
    }
    if (needle.size() > haystack.size()) {
        return false;
    }
    return to_upper(haystack).find(to_upper(needle)) != std::wstring::npos;
}

bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        auto lower = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; };
        if (lower(a[i]) != lower(b[i])) {
            return false;
        }
    }
    return true;
}

std::wstring to_upper(std::wstring_view s) { return map_case(s, LCMAP_UPPERCASE); }
std::wstring to_lower(std::wstring_view s) { return map_case(s, LCMAP_LOWERCASE); }

std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    for (auto& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c + 32);
        }
    }
    return out;
}

std::wstring_view trim(std::wstring_view s) noexcept {
    while (!s.empty() && is_space(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && is_space(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

std::string_view trim(std::string_view s) noexcept {
    auto sp = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    while (!s.empty() && sp(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && sp(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

std::vector<std::wstring_view> split(std::wstring_view s, wchar_t sep) {
    std::vector<std::wstring_view> out;
    std::size_t start = 0;
    while (true) {
        const auto pos = s.find(sep, start);
        if (pos == std::wstring_view::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

std::vector<std::string_view> split(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    std::size_t start = 0;
    while (true) {
        const auto pos = s.find(sep, start);
        if (pos == std::string_view::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

std::wstring join(std::span<const std::wstring> parts, std::wstring_view sep) {
    std::wstring out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) {
            out += sep;
        }
        out += parts[i];
    }
    return out;
}

std::string hex_encode(std::span<const std::byte> bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto b : bytes) {
        const auto v = static_cast<unsigned>(b);
        out.push_back(digits[v >> 4]);
        out.push_back(digits[v & 0x0F]);
    }
    return out;
}

std::string hex_encode(std::span<const std::uint8_t> bytes) { return hex_encode(std::as_bytes(bytes)); }

std::optional<std::vector<std::byte>> hex_decode(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        return std::nullopt;
    }
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<std::byte> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<std::byte>((hi << 4) | lo));
    }
    return out;
}

namespace {
constexpr char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
}

std::string base64_encode(std::span<const std::byte> bytes) {
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);
    std::size_t i = 0;
    for (; i + 2 < bytes.size(); i += 3) {
        const auto n = (static_cast<std::uint32_t>(bytes[i]) << 16) | (static_cast<std::uint32_t>(bytes[i + 1]) << 8) |
                       static_cast<std::uint32_t>(bytes[i + 2]);
        out.push_back(k_b64[(n >> 18) & 63]);
        out.push_back(k_b64[(n >> 12) & 63]);
        out.push_back(k_b64[(n >> 6) & 63]);
        out.push_back(k_b64[n & 63]);
    }
    const std::size_t rem = bytes.size() - i;
    if (rem == 1) {
        const auto n = static_cast<std::uint32_t>(bytes[i]) << 16;
        out.push_back(k_b64[(n >> 18) & 63]);
        out.push_back(k_b64[(n >> 12) & 63]);
        out += "==";
    } else if (rem == 2) {
        const auto n = (static_cast<std::uint32_t>(bytes[i]) << 16) | (static_cast<std::uint32_t>(bytes[i + 1]) << 8);
        out.push_back(k_b64[(n >> 18) & 63]);
        out.push_back(k_b64[(n >> 12) & 63]);
        out.push_back(k_b64[(n >> 6) & 63]);
        out.push_back('=');
    }
    return out;
}

std::optional<std::vector<std::byte>> base64_decode(std::string_view text) {
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    if (text.size() % 4 != 0) {
        return std::nullopt;
    }
    std::vector<std::byte> out;
    out.reserve(text.size() / 4 * 3);
    for (std::size_t i = 0; i < text.size(); i += 4) {
        int v[4];
        int pad = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = text[i + static_cast<std::size_t>(k)];
            if (c == '=') {
                if (i + 4 != text.size() || k < 2) {
                    return std::nullopt;
                }
                v[k] = 0;
                ++pad;
            } else {
                if (pad != 0) {
                    return std::nullopt;
                }
                v[k] = value(c);
                if (v[k] < 0) {
                    return std::nullopt;
                }
            }
        }
        const std::uint32_t n = (static_cast<std::uint32_t>(v[0]) << 18) | (static_cast<std::uint32_t>(v[1]) << 12) |
                                (static_cast<std::uint32_t>(v[2]) << 6) | static_cast<std::uint32_t>(v[3]);
        out.push_back(static_cast<std::byte>((n >> 16) & 0xFF));
        if (pad < 2) out.push_back(static_cast<std::byte>((n >> 8) & 0xFF));
        if (pad < 1) out.push_back(static_cast<std::byte>(n & 0xFF));
    }
    return out;
}

std::vector<std::wstring> split_multi_sz(std::wstring_view data) {
    std::vector<std::wstring> out;
    std::size_t start = 0;
    while (start < data.size()) {
        const auto end = data.find(L'\0', start);
        if (end == std::wstring_view::npos) {
            out.emplace_back(data.substr(start));  // tolerate a missing terminator
            break;
        }
        if (end == start) {
            break;  // empty string terminates the list
        }
        out.emplace_back(data.substr(start, end - start));
        start = end + 1;
    }
    return out;
}

std::wstring join_multi_sz(std::span<const std::wstring> items) {
    std::wstring out;
    for (const auto& item : items) {
        if (item.empty()) {
            continue;  // not representable in REG_MULTI_SZ
        }
        out += item;
        out.push_back(L'\0');
    }
    out.push_back(L'\0');
    if (out.size() == 1) {
        out.push_back(L'\0');  // an empty list is stored as two NULs
    }
    return out;
}

std::vector<std::wstring> name_tokens(std::wstring_view s, std::size_t min_len) {
    std::vector<std::wstring> out;
    std::unordered_set<std::wstring> seen;
    std::wstring current;
    auto flush = [&] {
        if (current.size() >= min_len) {
            auto lower = to_lower(current);
            if (seen.insert(lower).second) {
                out.push_back(std::move(lower));
            }
        }
        current.clear();
    };
    for (const wchar_t c : s) {
        if (std::iswalnum(c) != 0) {
            current.push_back(c);
        } else {
            flush();
        }
    }
    flush();
    return out;
}

}  // namespace unmark::str
