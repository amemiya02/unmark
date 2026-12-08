#pragma once
// Shared helpers for Unmark tests: isolated sandboxes and environment probes.

#include <windows.h>

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "unmark/core/strings.hpp"
#include "unmark/core/uuid.hpp"

namespace unmark::test {

inline bool is_elevated() {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const BOOL ok = ::GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);
    ::CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

// Unique directory under %TEMP%\unmark-tests, removed (without following reparse points)
// when the object goes out of scope.
class TempDir {
public:
    TempDir() {
        std::error_code ec;
        path_ = std::filesystem::temp_directory_path(ec) / L"unmark-tests" / str::to_wide(new_uuid());
        std::filesystem::create_directories(path_, ec);
        REQUIRE_FALSE(ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    ~TempDir() {
        std::error_code ec;
        // std::filesystem::remove_all does not follow directory symlinks/junctions.
        std::filesystem::remove_all(path_, ec);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
    [[nodiscard]] std::wstring wstr() const { return path_.wstring(); }
    [[nodiscard]] std::filesystem::path operator/(const std::wstring& rel) const { return path_ / rel; }

private:
    std::filesystem::path path_;
};

// HKCU\Software\UnmarkTests\<uuid>, deleted recursively on scope exit.
class RegKeySandbox {
public:
    RegKeySandbox() : subkey_(L"Software\\UnmarkTests\\" + str::to_wide(new_uuid())) {
        HKEY k = nullptr;
        REQUIRE(::RegCreateKeyExW(HKEY_CURRENT_USER, subkey_.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &k,
                                  nullptr) == ERROR_SUCCESS);
        ::RegCloseKey(k);
    }
    RegKeySandbox(const RegKeySandbox&) = delete;
    RegKeySandbox& operator=(const RegKeySandbox&) = delete;
    ~RegKeySandbox() { ::RegDeleteTreeW(HKEY_CURRENT_USER, subkey_.c_str()); }

    [[nodiscard]] const std::wstring& subkey() const noexcept { return subkey_; }
    [[nodiscard]] std::wstring hkcu_path() const { return L"HKCU\\" + subkey_; }

    void set_sz(const std::wstring& rel, const std::wstring& name, const std::wstring& value) const {
        set(rel, name, REG_SZ, value.c_str(), static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    }
    void set_dword(const std::wstring& rel, const std::wstring& name, DWORD value) const {
        set(rel, name, REG_DWORD, &value, sizeof(value));
    }
    void set(const std::wstring& rel, const std::wstring& name, DWORD type, const void* data, DWORD size) const {
        HKEY k = nullptr;
        const auto full = rel.empty() ? subkey_ : subkey_ + L"\\" + rel;
        REQUIRE(::RegCreateKeyExW(HKEY_CURRENT_USER, full.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &k,
                                  nullptr) == ERROR_SUCCESS);
        const LSTATUS rc = ::RegSetValueExW(k, name.c_str(), 0, type, static_cast<const BYTE*>(data), size);
        ::RegCloseKey(k);
        REQUIRE(rc == ERROR_SUCCESS);
    }
    [[nodiscard]] bool key_exists(const std::wstring& rel) const {
        HKEY k = nullptr;
        const auto full = rel.empty() ? subkey_ : subkey_ + L"\\" + rel;
        if (::RegOpenKeyExW(HKEY_CURRENT_USER, full.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return false;
        ::RegCloseKey(k);
        return true;
    }
    [[nodiscard]] std::optional<std::wstring> get_sz(const std::wstring& rel, const std::wstring& name) const {
        wchar_t buf[2048];
        DWORD size = sizeof(buf);
        const auto full = rel.empty() ? subkey_ : subkey_ + L"\\" + rel;
        if (::RegGetValueW(HKEY_CURRENT_USER, full.c_str(), name.c_str(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ |
                                                                              RRF_NOEXPAND,
                           nullptr, buf, &size) != ERROR_SUCCESS) {
            return std::nullopt;
        }
        return std::wstring(buf);
    }
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> get_binary(const std::wstring& rel,
                                                                      const std::wstring& name) const {
        std::vector<std::uint8_t> buf(4096);
        DWORD size = static_cast<DWORD>(buf.size());
        const auto full = rel.empty() ? subkey_ : subkey_ + L"\\" + rel;
        if (::RegGetValueW(HKEY_CURRENT_USER, full.c_str(), name.c_str(), RRF_RT_REG_BINARY, nullptr, buf.data(),
                           &size) != ERROR_SUCCESS) {
            return std::nullopt;
        }
        buf.resize(size);
        return buf;
    }

private:
    std::wstring subkey_;
};

inline void write_text(const std::filesystem::path& p, std::string_view content) {
    std::error_code ec;
    std::filesystem::create_directories(p.parent_path(), ec);
    HANDLE h = ::CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    REQUIRE(h != INVALID_HANDLE_VALUE);
    DWORD written = 0;
    ::WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
    ::CloseHandle(h);
}

inline std::string read_text(const std::filesystem::path& p) {
    HANDLE h = ::CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{};
    ::GetFileSizeEx(h, &size);
    std::string out(static_cast<std::size_t>(size.QuadPart), '\0');
    std::size_t off = 0;
    while (off < out.size()) {
        DWORD read = 0;
        if (!::ReadFile(h, out.data() + off, static_cast<DWORD>(out.size() - off), &read, nullptr) || read == 0) break;
        off += read;
    }
    ::CloseHandle(h);
    out.resize(off);
    return out;
}

}  // namespace unmark::test

#define UNMARK_REQUIRE_ELEVATION()                                          \
    do {                                                                    \
        if (!::unmark::test::is_elevated()) {                               \
            SKIP("requires an elevated (administrator) test process");     \
        }                                                                   \
    } while (false)
