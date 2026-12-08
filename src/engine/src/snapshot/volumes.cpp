#include "unmark/snapshot/volumes.hpp"

#include <windows.h>

#include <algorithm>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"

namespace unmark::snapshot {

bool VolumeInfo::supports_usn() const noexcept {
    return str::iequals(file_system, L"NTFS") || str::iequals(file_system, L"ReFS");
}

Result<std::vector<VolumeInfo>> enumerate_volumes() {
    std::vector<VolumeInfo> out;
    wchar_t name[MAX_PATH + 1] = {};
    HANDLE find = ::FindFirstVolumeW(name, MAX_PATH);
    if (find == INVALID_HANDLE_VALUE) {
        return fail_win32("FindFirstVolume");
    }
    do {
        VolumeInfo v;
        v.guid_path = name;  // ends with '\'
        v.drive_type = ::GetDriveTypeW(name);

        DWORD needed = 0;
        ::GetVolumePathNamesForVolumeNameW(name, nullptr, 0, &needed);
        if (needed > 0) {
            std::wstring buffer(needed, L'\0');
            if (::GetVolumePathNamesForVolumeNameW(name, buffer.data(), needed, &needed)) {
                for (auto mp : str::split_multi_sz(buffer)) {
                    v.mount_points.push_back(std::move(mp));
                }
            }
        }
        wchar_t fs[MAX_PATH + 1] = {};
        DWORD serial = 0;
        if (::GetVolumeInformationW(name, nullptr, 0, &serial, nullptr, nullptr, fs, MAX_PATH)) {
            v.file_system = fs;
            v.serial = serial;
        }
        // QueryDosDevice wants "Volume{GUID}" (no "\\?\" prefix, no trailing separator).
        std::wstring dos_name = v.guid_path.substr(4);
        if (!dos_name.empty() && dos_name.back() == L'\\') {
            dos_name.pop_back();
        }
        wchar_t device[MAX_PATH + 1] = {};
        if (::QueryDosDeviceW(dos_name.c_str(), device, MAX_PATH) != 0) {
            v.device_path = device;
        }
        out.push_back(std::move(v));
    } while (::FindNextVolumeW(find, name, MAX_PATH));
    const DWORD err = ::GetLastError();
    ::FindVolumeClose(find);
    if (err != ERROR_NO_MORE_FILES) {
        return fail_win32(err, "FindNextVolume");
    }
    return out;
}

Result<std::vector<VolumeInfo>> journaled_fixed_volumes() {
    UM_TRY_ASSIGN(auto all, enumerate_volumes());
    std::erase_if(all, [](const VolumeInfo& v) {
        return v.drive_type != DRIVE_FIXED || v.mount_points.empty() || !v.supports_usn();
    });
    return all;
}

std::optional<VolumeInfo> volume_for_path(const std::vector<VolumeInfo>& volumes, std::wstring_view raw) {
    const auto key = path::normalized_key(raw);
    const VolumeInfo* best = nullptr;
    std::size_t best_len = 0;
    for (const auto& v : volumes) {
        for (const auto& mp : v.mount_points) {
            const auto mp_key = path::normalized_key(mp);
            if ((key == mp_key || path::is_under(key, mp_key)) && mp_key.size() > best_len) {
                best = &v;
                best_len = mp_key.size();
            }
        }
    }
    if (best == nullptr) {
        return std::nullopt;
    }
    return *best;
}

Result<DevicePathMapper> DevicePathMapper::from_system() {
    DevicePathMapper m;
    // Drive letters first (covers subst and network-mapped drives too).
    wchar_t drives[512] = {};
    const DWORD len = ::GetLogicalDriveStringsW(511, drives);
    for (const auto& root : str::split_multi_sz(std::wstring_view(drives, len))) {
        if (root.size() < 2) {
            continue;
        }
        const std::wstring letter = root.substr(0, 2);  // "C:"
        wchar_t device[MAX_PATH + 1] = {};
        if (::QueryDosDeviceW(letter.c_str(), device, MAX_PATH) != 0) {
            m.add(device, letter + L"\\");
        }
    }
    // Volumes mounted only in folders.
    if (auto volumes = enumerate_volumes()) {
        for (const auto& v : *volumes) {
            if (!v.device_path.empty() && !v.mount_points.empty()) {
                m.add(v.device_path, v.mount_points.front());
            }
        }
    }
    m.add(L"\\Device\\Mup", L"\\\\");
    m.add(L"\\Device\\LanmanRedirector", L"\\\\");
    wchar_t windows[MAX_PATH + 1] = {};
    if (::GetWindowsDirectoryW(windows, MAX_PATH) != 0) {
        m.set_system_root(windows);
    }
    return m;
}

void DevicePathMapper::add(std::wstring device_prefix, std::wstring dos_root) {
    auto key = str::to_upper(device_prefix);
    while (!key.empty() && key.back() == L'\\') {
        key.pop_back();
    }
    // Keep the first mapping for a device (drive letters win over folder mounts).
    for (const auto& [k, v] : mappings_) {
        if (k == key) {
            return;
        }
    }
    mappings_.emplace_back(std::move(key), std::move(dos_root));
    // Longest prefix first so nested device names never shadow each other.
    std::sort(mappings_.begin(), mappings_.end(),
              [](const auto& a, const auto& b) { return a.first.size() > b.first.size(); });
}

void DevicePathMapper::set_system_root(std::wstring windows_directory) { system_root_ = std::move(windows_directory); }

std::optional<std::wstring> DevicePathMapper::to_dos(std::wstring_view nt) const {
    if (nt.empty()) {
        return std::nullopt;
    }
    if (str::istarts_with(nt, L"\\??\\") || str::istarts_with(nt, L"\\\\?\\") || str::istarts_with(nt, L"\\\\.\\")) {
        auto rest = nt.substr(4);
        if (str::istarts_with(rest, L"UNC\\")) {
            return path::normalize(L"\\\\" + std::wstring(rest.substr(4)));
        }
        return path::normalize(rest);
    }
    if (str::istarts_with(nt, L"\\SystemRoot") && !system_root_.empty()) {
        const auto rest = nt.substr(11);
        if (rest.empty() || rest.front() == L'\\') {
            return path::normalize(system_root_ + std::wstring(rest));
        }
    }
    if (nt.size() >= 3 && nt[1] == L':' && nt[2] == L'\\') {
        return path::normalize(nt);  // already DOS
    }
    const auto upper = str::to_upper(nt);
    for (const auto& [prefix, dos] : mappings_) {
        if (upper.size() >= prefix.size() && upper.compare(0, prefix.size(), prefix) == 0 &&
            (upper.size() == prefix.size() || upper[prefix.size()] == L'\\')) {
            std::wstring rest(nt.substr(prefix.size()));
            if (!rest.empty() && rest.front() == L'\\') {
                rest.erase(0, 1);
            }
            return path::normalize(dos + rest);
        }
    }
    return std::nullopt;
}

}  // namespace unmark::snapshot
