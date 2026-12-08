#include "unmark/uninstall/registry_ops.hpp"

#include <windows.h>
#include <winternl.h>

#include <vector>

#include <wil/resource.h>

#include "unmark/core/strings.hpp"
#include "unmark/snapshot/registry_snapshot.hpp"

#pragma comment(lib, "user32.lib")

namespace unmark::uninstall {

namespace {

constexpr REGSAM k_wow = KEY_WOW64_64KEY;
constexpr std::size_t k_max_depth = 512;

using NtDeleteKeyFn = NTSTATUS(NTAPI*)(HANDLE);

Status delete_key_handle(HKEY key, const std::string& what) {
    // NtDeleteKey deletes exactly the key the handle refers to (for a handle opened with
    // REG_OPTION_OPEN_LINK: the link itself).
    static const auto nt_delete_key =
        reinterpret_cast<NtDeleteKeyFn>(::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtDeleteKey"));
    if (nt_delete_key == nullptr) {
        return fail(Errc::unsupported, "NtDeleteKey unavailable");
    }
    const NTSTATUS st = nt_delete_key(key);
    if (st < 0) {
        return fail_hr(static_cast<std::int32_t>(HRESULT_FROM_NT(st)), "delete registry key " + what);
    }
    return {};
}

bool is_link(HKEY key) {
    DWORD type = 0;
    return ::RegQueryValueExW(key, L"SymbolicLinkValue", nullptr, &type, nullptr, nullptr) == ERROR_SUCCESS &&
           type == REG_LINK;
}

Status delete_subtree(HKEY parent, const std::wstring& name, const std::wstring& display, std::size_t depth) {
    if (depth > k_max_depth) {
        return fail(Errc::invalid_argument, "registry tree too deep: " + str::to_utf8(display));
    }
    wil::unique_hkey key;
    LSTATUS rc = ::RegOpenKeyExW(parent, name.c_str(), REG_OPTION_OPEN_LINK,
                                 KEY_READ | DELETE | KEY_SET_VALUE | k_wow, &key);
    if (rc == ERROR_FILE_NOT_FOUND) {
        return {};
    }
    if (rc != ERROR_SUCCESS) {
        return fail_win32(static_cast<std::uint32_t>(rc), "open " + str::to_utf8(display));
    }
    if (!is_link(key.get())) {
        std::vector<std::wstring> children;
        wchar_t buf[256];
        for (DWORD i = 0;; ++i) {
            DWORD len = 256;
            rc = ::RegEnumKeyExW(key.get(), i, buf, &len, nullptr, nullptr, nullptr, nullptr);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) {
                return fail_win32(static_cast<std::uint32_t>(rc), "enumerate " + str::to_utf8(display));
            }
            children.emplace_back(buf, len);
        }
        for (const auto& c : children) {
            UM_TRY(delete_subtree(key.get(), c, display + L"\\" + c, depth + 1));
        }
    }
    return delete_key_handle(key.get(), str::to_utf8(display));
}

}  // namespace

Status delete_registry_value(std::wstring_view key_path, std::wstring_view value_name) {
    UM_TRY_ASSIGN(const auto t, snapshot::resolve_registry_root(key_path));
    wil::unique_hkey key;
    LSTATUS rc = ::RegOpenKeyExW(static_cast<HKEY>(t.hkey_root), t.subkey.c_str(), 0, KEY_SET_VALUE | k_wow, &key);
    if (rc == ERROR_FILE_NOT_FOUND) return {};
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<std::uint32_t>(rc), "open " + str::to_utf8(key_path));
    const std::wstring name(value_name);
    rc = ::RegDeleteValueW(key.get(), name.c_str());
    if (rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND) {
        return fail_win32(static_cast<std::uint32_t>(rc), "delete value " + str::to_utf8(name));
    }
    return {};
}

Status set_registry_value(std::wstring_view key_path, std::wstring_view value_name, const RegistryValueData& value) {
    UM_TRY_ASSIGN(const auto t, snapshot::resolve_registry_root(key_path));
    wil::unique_hkey key;
    LSTATUS rc = ::RegCreateKeyExW(static_cast<HKEY>(t.hkey_root), t.subkey.c_str(), 0, nullptr,
                                   REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | k_wow, nullptr, &key, nullptr);
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<std::uint32_t>(rc), "open " + str::to_utf8(key_path));
    const std::wstring name(value_name);
    rc = ::RegSetValueExW(key.get(), name.c_str(), 0, value.type, reinterpret_cast<const BYTE*>(value.data.data()),
                          static_cast<DWORD>(value.data.size()));
    if (rc != ERROR_SUCCESS) {
        return fail_win32(static_cast<std::uint32_t>(rc), "set value " + str::to_utf8(name));
    }
    return {};
}

Status delete_registry_tree(std::wstring_view key_path) {
    UM_TRY_ASSIGN(const auto t, snapshot::resolve_registry_root(key_path));
    if (t.subkey.empty() || t.subkey.find(L'\\') == std::wstring::npos) {
        // Never delete a hive root or a top-level key such as HKLM\SOFTWARE.
        return fail(Errc::precondition_failed, "refusing to delete a top-level registry key: " + str::to_utf8(key_path));
    }
    const auto sep = t.subkey.find_last_of(L'\\');
    wil::unique_hkey parent;
    const LSTATUS rc = ::RegOpenKeyExW(static_cast<HKEY>(t.hkey_root), t.subkey.substr(0, sep).c_str(), 0,
                                       KEY_READ | k_wow, &parent);
    if (rc == ERROR_FILE_NOT_FOUND) return {};
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<std::uint32_t>(rc), "open parent of " + str::to_utf8(key_path));
    return delete_subtree(parent.get(), t.subkey.substr(sep + 1), std::wstring(key_path), 0);
}

Result<bool> registry_key_exists(std::wstring_view key_path) {
    UM_TRY_ASSIGN(const auto t, snapshot::resolve_registry_root(key_path));
    wil::unique_hkey key;
    const LSTATUS rc = ::RegOpenKeyExW(static_cast<HKEY>(t.hkey_root), t.subkey.c_str(), REG_OPTION_OPEN_LINK,
                                       KEY_QUERY_VALUE | k_wow, &key);
    if (rc == ERROR_FILE_NOT_FOUND) return false;
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<std::uint32_t>(rc), "open " + str::to_utf8(key_path));
    return true;
}

void broadcast_environment_change() noexcept {
    DWORD_PTR result = 0;
    ::SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"Environment"),
                          SMTO_ABORTIFHUNG, 3000, &result);
}

}  // namespace unmark::uninstall
