#include "version.hpp"

#include <algorithm>

namespace unmark::setup {

namespace {

bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }
bool is_ident_char(char c) noexcept {
    return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-';
}
bool all_digits(std::string_view s) noexcept {
    for (const char c : s) {
        if (!is_digit(c)) return false;
    }
    return !s.empty();
}

// "0" or [1-9][0-9]*, value <= 65535.
std::optional<std::uint32_t> parse_core_number(std::string_view s) {
    if (!all_digits(s) || s.size() > 5 || (s.size() > 1 && s.front() == '0')) return std::nullopt;
    std::uint32_t v = 0;
    for (const char c : s) v = v * 10 + static_cast<std::uint32_t>(c - '0');
    if (v > 65535) return std::nullopt;
    return v;
}

std::optional<std::string> narrow_ascii(std::wstring_view w) {
    std::string out;
    out.reserve(w.size());
    for (const wchar_t c : w) {
        if (c == 0 || c > 0x7E) return std::nullopt;
        out.push_back(static_cast<char>(c));
    }
    return out;
}

// Numeric identifiers have no leading zeros, so a longer one is larger.
std::strong_ordering compare_numeric(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return a.size() <=> b.size();
    const int c = a.compare(b);
    return c < 0 ? std::strong_ordering::less : (c > 0 ? std::strong_ordering::greater : std::strong_ordering::equal);
}

}  // namespace

std::string Version::text() const {
    std::string s = std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(patch);
    for (std::size_t i = 0; i < prerelease.size(); ++i) {
        s += (i == 0 ? '-' : '.');
        s += prerelease[i];
    }
    return s;
}

std::wstring Version::wtext() const {
    const auto s = text();
    return std::wstring(s.begin(), s.end());  // ASCII by construction
}

std::optional<Version> parse_version(std::string_view text) {
    if (text.empty() || text.size() > k_max_version_length) return std::nullopt;
    std::string_view core = text;
    std::string_view pre;
    if (const auto dash = text.find('-'); dash != std::string_view::npos) {
        core = text.substr(0, dash);
        pre = text.substr(dash + 1);
        if (pre.empty()) return std::nullopt;
    }
    Version v;
    std::uint32_t* parts[3] = {&v.major, &v.minor, &v.patch};
    std::size_t start = 0;
    for (int i = 0; i < 3; ++i) {
        const auto dot = core.find('.', start);
        const bool last = i == 2;
        if (last != (dot == std::string_view::npos)) return std::nullopt;  // exactly three components
        const auto piece = core.substr(start, last ? std::string_view::npos : dot - start);
        const auto n = parse_core_number(piece);
        if (!n) return std::nullopt;
        *parts[i] = *n;
        start = last ? core.size() : dot + 1;
    }
    if (!pre.empty()) {
        std::size_t s = 0;
        while (true) {
            const auto dot = pre.find('.', s);
            const auto ident = pre.substr(s, dot == std::string_view::npos ? std::string_view::npos : dot - s);
            if (ident.empty()) return std::nullopt;
            for (const char c : ident) {
                if (!is_ident_char(c)) return std::nullopt;
            }
            if (all_digits(ident) && ident.size() > 1 && ident.front() == '0') return std::nullopt;
            // Directory names are case-insensitive while SemVer is not ("rc" vs "RC"), and the
            // install root uses ".partial" / ".retired-<hex>" suffixes: neither may be ambiguous.
            for (const char c : ident) {
                if (c >= 'A' && c <= 'Z') return std::nullopt;
            }
            if (ident == "partial" || ident.starts_with("retired-")) return std::nullopt;
            v.prerelease.emplace_back(ident);
            if (dot == std::string_view::npos) break;
            s = dot + 1;
        }
    }
    return v;
}

std::optional<Version> parse_version(std::wstring_view text) {
    const auto narrow = narrow_ascii(text);
    if (!narrow) return std::nullopt;
    return parse_version(std::string_view(*narrow));
}

std::optional<Version> parse_version_arg(std::string_view text) {
    if (!text.empty() && (text.front() == 'v' || text.front() == 'V')) text.remove_prefix(1);
    return parse_version(text);
}

std::optional<Version> parse_version_arg(std::wstring_view text) {
    const auto narrow = narrow_ascii(text);
    if (!narrow) return std::nullopt;
    return parse_version_arg(std::string_view(*narrow));
}

std::strong_ordering compare(const Version& a, const Version& b) noexcept {
    if (const auto c = a.major <=> b.major; c != 0) return c;
    if (const auto c = a.minor <=> b.minor; c != 0) return c;
    if (const auto c = a.patch <=> b.patch; c != 0) return c;
    if (a.prerelease.empty() || b.prerelease.empty()) {
        // A release ranks above every pre-release of the same core.
        return b.prerelease.size() == a.prerelease.size() ? std::strong_ordering::equal
               : a.prerelease.empty()                     ? std::strong_ordering::greater
                                                          : std::strong_ordering::less;
    }
    const std::size_t n = std::min(a.prerelease.size(), b.prerelease.size());
    for (std::size_t i = 0; i < n; ++i) {
        const auto& x = a.prerelease[i];
        const auto& y = b.prerelease[i];
        const bool xn = all_digits(x);
        const bool yn = all_digits(y);
        if (xn && yn) {
            if (const auto c = compare_numeric(x, y); c != 0) return c;
        } else if (xn != yn) {
            return xn ? std::strong_ordering::less : std::strong_ordering::greater;
        } else if (const int c = x.compare(y); c != 0) {
            return c < 0 ? std::strong_ordering::less : std::strong_ordering::greater;
        }
    }
    return a.prerelease.size() <=> b.prerelease.size();
}

const Version& own_version() {
    static const Version v = parse_version(std::string_view(UNMARK_VERSION_STRING)).value_or(Version{});
    return v;
}

}  // namespace unmark::setup
