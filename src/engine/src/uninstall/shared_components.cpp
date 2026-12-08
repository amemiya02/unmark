#include "unmark/uninstall/shared_components.hpp"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <vector>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/track/glob.hpp"

namespace unmark::uninstall {

namespace {

std::wstring known(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    std::wstring out;
    if (SUCCEEDED(::SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &raw)) && raw != nullptr) {
        out = path::normalize(raw);
    }
    ::CoTaskMemFree(raw);
    return out;
}

const std::vector<track::GlobPattern>& runtime_patterns() {
    static const std::vector<track::GlobPattern> patterns = [] {
        const auto windows = known(FOLDERID_Windows);
        const auto pf = known(FOLDERID_ProgramFiles);
        const auto pf86 = known(FOLDERID_ProgramFilesX86);
        const auto common = known(FOLDERID_ProgramFilesCommon);
        const auto common86 = known(FOLDERID_ProgramFilesCommonX86);
        std::vector<std::wstring> raw;
        for (const auto& sys : {windows + L"\\System32", windows + L"\\SysWOW64"}) {
            for (const auto* p : {L"msvcp*.dll", L"msvcr*.dll", L"vcruntime*.dll", L"vccorlib*.dll", L"concrt*.dll",
                                  L"vcomp*.dll", L"mfc*.dll", L"atl*.dll", L"ucrtbase*.dll", L"api-ms-win-*.dll",
                                  L"d3dx*.dll", L"d3dcompiler_*.dll", L"xinput*.dll", L"xactengine*.dll",
                                  L"x3daudio*.dll", L"xaudio*.dll", L"msxml*.dll", L"mscoree.dll"}) {
                raw.push_back(sys + L"\\" + p);
            }
        }
        raw.push_back(windows + L"\\WinSxS\\**");
        raw.push_back(windows + L"\\Microsoft.NET\\**");
        raw.push_back(windows + L"\\assembly\\**");
        raw.push_back(pf + L"\\dotnet\\**");
        raw.push_back(pf86 + L"\\dotnet\\**");
        raw.push_back(common + L"\\Microsoft Shared\\**");
        raw.push_back(common86 + L"\\Microsoft Shared\\**");
        raw.push_back(pf86 + L"\\Microsoft\\EdgeWebView\\**");
        raw.push_back(pf + L"\\Microsoft\\EdgeWebView\\**");
        raw.push_back(pf86 + L"\\Microsoft SDKs\\**");
        raw.push_back(pf86 + L"\\Reference Assemblies\\**");
        std::vector<track::GlobPattern> out;
        for (const auto& r : raw) {
            out.emplace_back(r);
        }
        return out;
    }();
    return patterns;
}

const std::vector<std::wstring>& protected_dirs() {
    static const std::vector<std::wstring> dirs = [] {
        std::vector<std::wstring> d;
        for (const auto& id : {FOLDERID_Windows, FOLDERID_System, FOLDERID_SystemX86, FOLDERID_ProgramFiles,
                               FOLDERID_ProgramFilesX86, FOLDERID_ProgramFilesCommon, FOLDERID_ProgramFilesCommonX86,
                               FOLDERID_ProgramData, FOLDERID_UserProfiles, FOLDERID_Public, FOLDERID_RoamingAppData,
                               FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow, FOLDERID_Profile, FOLDERID_Desktop,
                               FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_StartMenu, FOLDERID_Programs,
                               FOLDERID_CommonStartMenu, FOLDERID_CommonPrograms, FOLDERID_Startup,
                               FOLDERID_CommonStartup, FOLDERID_Fonts, FOLDERID_PublicDesktop}) {
            const auto p = known(id);
            if (!p.empty()) d.push_back(path::key(p));
        }
        return d;
    }();
    return dirs;
}

}  // namespace

std::optional<std::uint32_t> shared_dll_refcount(std::wstring_view file_path) {
    const std::wstring name = path::normalize(file_path);
    for (const auto view : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
        DWORD count = 0;
        DWORD size = sizeof(count);
        if (::RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs",
                           name.c_str(), RRF_RT_REG_DWORD | (view == KEY_WOW64_32KEY ? RRF_SUBKEY_WOW6432KEY
                                                                                    : RRF_SUBKEY_WOW6464KEY),
                           nullptr, &count, &size) == ERROR_SUCCESS) {
            return count;
        }
    }
    return std::nullopt;
}

bool is_shared_runtime_path(std::wstring_view file_path) {
    const auto key = path::normalized_key(file_path);
    for (const auto& p : runtime_patterns()) {
        if (p.matches_key(key)) {
            return true;
        }
    }
    return false;
}

bool is_protected_directory(std::wstring_view dir_path) {
    const auto key = path::normalized_key(dir_path);
    if (path::is_drive_root(key) || key.size() <= 3) {
        return true;
    }
    const auto& dirs = protected_dirs();
    if (std::find(dirs.begin(), dirs.end(), key) != dirs.end()) {
        return true;
    }
    // Every user profile directory itself (C:\Users\<name>).
    const auto users = path::normalized_key(known(FOLDERID_UserProfiles));
    return !users.empty() && path::parent(key) == users;
}

}  // namespace unmark::uninstall
