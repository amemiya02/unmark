#include "unmark/core/path.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <vector>

#include "unmark/core/strings.hpp"

namespace unmark::path {

namespace {

bool is_sep(wchar_t c) noexcept { return c == L'\\' || c == L'/'; }

bool is_drive_letter(wchar_t c) noexcept { return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z'); }

wchar_t upper_ascii(wchar_t c) noexcept { return (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - 32) : c; }

}  // namespace

std::wstring normalize(std::wstring_view raw) {
    // Only leading whitespace is dropped: trailing spaces are legal in NTFS names, and
    // trimming them would make "a.txt " and "a.txt" the same identity.
    while (!raw.empty() && (raw.front() == L' ' || raw.front() == L'\t')) {
        raw.remove_prefix(1);
    }
    std::wstring s(raw);
    if (s.empty()) {
        return s;
    }
    for (auto& c : s) {
        if (c == L'/') {
            c = L'\\';
        }
    }

    std::wstring root;
    std::wstring_view rest = s;

    auto starts = [&](std::wstring_view p) { return str::istarts_with(rest, p); };

    if (starts(L"\\\\?\\UNC\\")) {
        rest.remove_prefix(8);
        root = L"\\\\";
    } else if (starts(L"\\\\?\\") || starts(L"\\??\\") || starts(L"\\\\.\\")) {
        rest.remove_prefix(4);
        if (!(rest.size() >= 2 && is_drive_letter(rest[0]) && rest[1] == L':')) {
            // Volume GUID / device namespace path: keep the prefix and first component as root.
            const auto end = rest.find(L'\\');
            root = std::wstring(L"\\\\?\\") + std::wstring(rest.substr(0, end));
            root.push_back(L'\\');
            rest = end == std::wstring_view::npos ? std::wstring_view{} : rest.substr(end + 1);
        }
    }

    if (root.empty()) {
        if (rest.size() >= 2 && is_drive_letter(rest[0]) && rest[1] == L':') {
            if (rest.size() == 2 || rest[2] != L'\\') {
                // Drive-relative ("C:" / "C:foo") refers to the drive's current directory:
                // it is not absolute and must not be rewritten into "C:\foo".
                return std::wstring(rest);
            }
            root = {upper_ascii(rest[0]), L':', L'\\'};
            rest.remove_prefix(2);
        } else if (rest.size() >= 2 && rest[0] == L'\\' && rest[1] == L'\\') {
            root = L"\\\\";
            rest.remove_prefix(2);
        } else if (!rest.empty() && rest[0] == L'\\') {
            root = L"\\";  // rooted, drive-less path; kept as-is
            rest.remove_prefix(1);
        }
    }

    std::vector<std::wstring_view> segments;
    for (auto seg : str::split(rest, L'\\')) {
        if (seg.empty() || seg == L".") {
            continue;
        }
        if (seg == L"..") {
            // Never climb above the UNC server\share pair.
            const std::size_t floor = (root == L"\\\\") ? 2 : 0;
            if (segments.size() > floor) {
                segments.pop_back();
            }
            continue;
        }
        segments.push_back(seg);
    }

    std::wstring out = root;
    for (std::size_t i = 0; i < segments.size(); ++i) {
        if (i != 0) {
            out.push_back(L'\\');
        }
        out += segments[i];
    }
    return out;
}

std::wstring key(std::wstring_view display_path) { return str::to_upper(display_path); }

bool is_under(std::wstring_view child, std::wstring_view parent, bool allow_equal) noexcept {
    if (parent.empty()) {
        return false;
    }
    if (child.size() == parent.size()) {
        return allow_equal && child == parent;
    }
    if (child.size() < parent.size() || child.substr(0, parent.size()) != parent) {
        return false;
    }
    return parent.back() == L'\\' || child[parent.size()] == L'\\';
}

std::wstring_view parent(std::wstring_view p) noexcept {
    if (p.empty() || is_drive_root(p)) {
        return {};
    }
    auto pos = p.find_last_of(L'\\');
    if (pos == std::wstring_view::npos) {
        return {};
    }
    // "C:\X" -> "C:\"
    if (pos == 2 && p.size() > 2 && p[1] == L':') {
        return p.substr(0, 3);
    }
    // "\\server\share" has no parent; "\\server\share\x" -> "\\server\share"
    if (p.starts_with(L"\\\\")) {
        const auto server_end = p.find(L'\\', 2);
        if (server_end == std::wstring_view::npos || pos <= server_end) {
            return {};
        }
    }
    if (pos == 0) {
        return p.substr(0, 1);
    }
    return p.substr(0, pos);
}

std::wstring_view filename(std::wstring_view p) noexcept {
    if (is_drive_root(p)) {
        return {};
    }
    const auto pos = p.find_last_of(L'\\');
    return pos == std::wstring_view::npos ? p : p.substr(pos + 1);
}

std::wstring_view extension(std::wstring_view p) noexcept {
    const auto name = filename(p);
    const auto dot = name.find_last_of(L'.');
    if (dot == std::wstring_view::npos || dot == 0) {
        return {};
    }
    return name.substr(dot);
}

std::wstring join(std::wstring_view base, std::wstring_view relative) {
    if (base.empty()) {
        return normalize(relative);
    }
    std::wstring s(base);
    if (!s.empty() && !is_sep(s.back())) {
        s.push_back(L'\\');
    }
    s += relative;
    return normalize(s);
}

bool is_drive_root(std::wstring_view p) noexcept {
    return p.size() == 3 && is_drive_letter(p[0]) && p[1] == L':' && p[2] == L'\\';
}

bool is_absolute(std::wstring_view raw) noexcept {
    if (raw.size() >= 3 && is_drive_letter(raw[0]) && raw[1] == L':' && is_sep(raw[2])) {
        return true;
    }
    return raw.size() >= 2 && is_sep(raw[0]) && is_sep(raw[1]);
}

StreamSplit split_stream(std::wstring_view p) noexcept {
    const auto name_start = [&]() -> std::size_t {
        const auto pos = p.find_last_of(L'\\');
        return pos == std::wstring_view::npos ? 0 : pos + 1;
    }();
    // A drive designator colon (index 1) belongs to the root, never to a stream.
    const auto colon = p.find(L':', std::max<std::size_t>(name_start, 2));
    if (colon == std::wstring_view::npos) {
        return {p, std::nullopt};
    }
    std::wstring_view stream = p.substr(colon + 1);
    if (str::iends_with(stream, L":$DATA")) {
        stream.remove_suffix(6);
    }
    if (stream.empty()) {
        return {p.substr(0, colon), std::nullopt};
    }
    return {p.substr(0, colon), stream};
}

std::wstring to_extended(std::wstring_view p) {
    if (p.starts_with(L"\\\\?\\")) {
        return std::wstring(p);
    }
    if (p.starts_with(L"\\\\")) {
        return L"\\\\?\\UNC\\" + std::wstring(p.substr(2));
    }
    if (p.size() >= 2 && p[1] == L':') {
        return L"\\\\?\\" + std::wstring(p);
    }
    return std::wstring(p);
}

std::wstring expand_environment(std::wstring_view s) {
    if (s.find(L'%') == std::wstring_view::npos) {
        return std::wstring(s);
    }
    const std::wstring input(s);
    DWORD needed = ::ExpandEnvironmentStringsW(input.c_str(), nullptr, 0);
    if (needed == 0) {
        return input;
    }
    std::wstring out(needed, L'\0');
    const DWORD written = ::ExpandEnvironmentStringsW(input.c_str(), out.data(), needed);
    if (written == 0 || written > needed) {
        return input;
    }
    out.resize(written - 1);
    return out;
}

}  // namespace unmark::path

namespace unmark::regpath {

namespace {

struct RootAlias {
    std::wstring_view alias;
    std::wstring_view canonical;
};

constexpr std::array k_roots{
    RootAlias{L"HKEY_LOCAL_MACHINE", L"HKLM"}, RootAlias{L"HKLM", L"HKLM"},
    RootAlias{L"HKEY_USERS", L"HKU"},          RootAlias{L"HKU", L"HKU"},
    RootAlias{L"HKEY_CURRENT_USER", L"HKCU"},  RootAlias{L"HKCU", L"HKCU"},
    RootAlias{L"HKEY_CLASSES_ROOT", L"HKCR"},  RootAlias{L"HKCR", L"HKCR"},
    RootAlias{L"HKEY_CURRENT_CONFIG", L"HKCC"}, RootAlias{L"HKCC", L"HKCC"},
};

}  // namespace

int current_control_set() noexcept {
    static const int value = [] {
        DWORD current = 0;
        DWORD size = sizeof(current);
        if (::RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\Select", L"Current", RRF_RT_REG_DWORD, nullptr, &current,
                           &size) == ERROR_SUCCESS &&
            current > 0 && current < 1000) {
            return static_cast<int>(current);
        }
        return 1;
    }();
    return value;
}

std::wstring normalize(std::wstring_view raw) {
    std::wstring_view s = str::trim(raw);
    // Kernel object manager forms used by ETW: \REGISTRY\MACHINE\..., \REGISTRY\USER\...
    std::wstring root;
    if (str::istarts_with(s, L"\\REGISTRY\\MACHINE")) {
        root = L"HKLM";
        s.remove_prefix(17);
    } else if (str::istarts_with(s, L"\\REGISTRY\\USER")) {
        root = L"HKU";
        s.remove_prefix(14);
    }

    std::vector<std::wstring_view> segments;
    for (auto seg : str::split(s, L'\\')) {
        if (!seg.empty()) {
            segments.push_back(seg);
        }
    }
    if (root.empty() && !segments.empty()) {
        for (const auto& r : k_roots) {
            if (str::iequals(segments.front(), r.alias)) {
                root = r.canonical;
                segments.erase(segments.begin());
                break;
            }
        }
    }

    // HKLM\SYSTEM\ControlSet00N is the same tree as CurrentControlSet when N is the current
    // set (ETW reports the former, snapshots and configuration use the latter).
    if (root == L"HKLM" && segments.size() >= 2 && str::iequals(segments[0], L"SYSTEM") &&
        segments[1].size() == 13 && str::istarts_with(segments[1], L"ControlSet")) {
        const auto digits = segments[1].substr(10);
        int n = 0;
        bool numeric = true;
        for (const wchar_t c : digits) {
            if (c < L'0' || c > L'9') {
                numeric = false;
                break;
            }
            n = n * 10 + (c - L'0');
        }
        if (numeric && n == current_control_set()) {
            segments[1] = L"CurrentControlSet";
        }
    }

    std::wstring out = root;
    std::size_t first = 0;
    // HKU\<sid>_Classes\X is the same hive as HKU\<sid>\Software\Classes\X; canonicalize to
    // the latter so ETW (which reports the hive name) and snapshots (which follow the link)
    // agree on identities.
    if (root == L"HKU" && !segments.empty() && str::iends_with(segments.front(), L"_Classes") &&
        segments.front().size() > 8) {
        out += L'\\';
        out += segments.front().substr(0, segments.front().size() - 8);
        out += L"\\Software\\Classes";
        first = 1;
    }
    for (std::size_t i = first; i < segments.size(); ++i) {
        if (!out.empty()) {
            out.push_back(L'\\');
        }
        out += segments[i];
    }
    return out;
}

Split split_root(std::wstring_view normalized) {
    const auto pos = normalized.find(L'\\');
    if (pos == std::wstring_view::npos) {
        return {std::wstring(normalized), {}};
    }
    return {std::wstring(normalized.substr(0, pos)), std::wstring(normalized.substr(pos + 1))};
}

std::wstring resolve_user_aliases(std::wstring_view normalized, std::wstring_view user_sid) {
    auto parts = split_root(normalized);
    if (parts.root == L"HKCU" && !user_sid.empty()) {
        std::wstring out = L"HKU\\" + std::wstring(user_sid);
        if (!parts.subkey.empty()) {
            out += L"\\" + parts.subkey;
        }
        return out;
    }
    if (parts.root == L"HKCR") {
        std::wstring out = L"HKLM\\SOFTWARE\\Classes";
        if (!parts.subkey.empty()) {
            out += L"\\" + parts.subkey;
        }
        return out;
    }
    return std::wstring(normalized);
}

bool is_wow64_path(std::wstring_view normalized) noexcept {
    for (auto seg : str::split(normalized, L'\\')) {
        if (str::iequals(seg, L"WOW6432Node")) {
            return true;
        }
    }
    return false;
}

}  // namespace unmark::regpath
