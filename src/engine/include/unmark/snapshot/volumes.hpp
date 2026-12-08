#pragma once
// Volume enumeration and NT device path <-> DOS path mapping.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "unmark/core/error.hpp"

namespace unmark::snapshot {

struct VolumeInfo {
    std::wstring guid_path;                  // "\\?\Volume{...}\"
    std::vector<std::wstring> mount_points;  // "C:\", "D:\Mounts\Data\"
    std::wstring file_system;                // "NTFS", "ReFS", ...
    std::uint32_t serial = 0;
    std::wstring device_path;                // "\Device\HarddiskVolume3"
    std::uint32_t drive_type = 0;            // DRIVE_FIXED, ...

    // First mount point without trailing separator handling: "C:\" (or the GUID path).
    [[nodiscard]] std::wstring root() const { return mount_points.empty() ? guid_path : mount_points.front(); }
    [[nodiscard]] bool supports_usn() const noexcept;
};

[[nodiscard]] Result<std::vector<VolumeInfo>> enumerate_volumes();
// Fixed, mounted volumes whose file system maintains a USN change journal (NTFS/ReFS).
[[nodiscard]] Result<std::vector<VolumeInfo>> journaled_fixed_volumes();
// Volume containing `path` (by mount point prefix).
[[nodiscard]] std::optional<VolumeInfo> volume_for_path(const std::vector<VolumeInfo>& volumes, std::wstring_view path);

// Converts kernel object paths (as reported by ETW) to DOS paths:
//   \Device\HarddiskVolume3\Windows -> C:\Windows
//   \??\C:\x, \\?\C:\x, \SystemRoot\x, \Device\Mup\srv\share\x -> \\srv\share\x
class DevicePathMapper {
public:
    [[nodiscard]] static Result<DevicePathMapper> from_system();

    void add(std::wstring device_prefix, std::wstring dos_root);
    void set_system_root(std::wstring windows_directory);

    [[nodiscard]] std::optional<std::wstring> to_dos(std::wstring_view nt_path) const;

private:
    std::vector<std::pair<std::wstring, std::wstring>> mappings_;  // upper-cased device prefix -> DOS root
    std::wstring system_root_;
};

}  // namespace unmark::snapshot
