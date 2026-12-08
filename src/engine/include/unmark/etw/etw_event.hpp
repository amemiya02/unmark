#pragma once
// Normalized ETW events consumed by the tracker. Paths are kept in the kernel form the
// provider reported (\Device\HarddiskVolumeN\..., \REGISTRY\MACHINE\...); the consumer maps
// them with DevicePathMapper / regpath::normalize.

#include <cstdint>
#include <string>

#include "unmark/core/time.hpp"

namespace unmark::etw {

enum class EventKind : std::uint8_t {
    unknown = 0,
    process_start,
    process_stop,
    file_create,        // Kernel-File Create (12) / CreateNewFile (30)
    file_write,         // Write (16), path resolved through the FileObject of the Create
    file_delete,        // DeletePath (26)
    file_rename,        // RenamePath (27)
    file_link,          // SetLinkPath (28)
    registry_create_key,
    registry_delete_key,
    registry_set_value,
    registry_delete_value,
};

struct EtwEvent {
    EventKind kind = EventKind::unknown;
    std::uint32_t pid = 0;            // issuing process
    std::uint32_t tid = 0;
    FileTime timestamp = 0;

    // process_start / process_stop
    std::uint32_t process_id = 0;     // subject process (may differ from the issuing pid)
    std::uint32_t parent_pid = 0;
    std::uint32_t exit_code = 0;
    std::wstring image;               // kernel image path

    // file_* : kernel path; file_create also carries the create disposition
    std::wstring path;
    std::uint64_t file_object = 0;
    // file_create: FILE_SUPERSEDE(0) .. FILE_OVERWRITE_IF(5)
    // registry_create_key: REG_CREATED_NEW_KEY(1) / REG_OPENED_EXISTING_KEY(2), 0 = unknown
    std::uint32_t create_disposition = 0;

    // registry_*
    std::wstring key_name;            // \REGISTRY\... form
    std::wstring value_name;
    std::uint64_t key_object = 0;
    std::uint32_t status = 0;         // NTSTATUS of the operation (failures are ignored)
};

// NT create dispositions (ntifs.h).
inline constexpr std::uint32_t k_file_supersede = 0;
inline constexpr std::uint32_t k_file_open = 1;
inline constexpr std::uint32_t k_file_create = 2;
inline constexpr std::uint32_t k_file_open_if = 3;
inline constexpr std::uint32_t k_file_overwrite = 4;
inline constexpr std::uint32_t k_file_overwrite_if = 5;

[[nodiscard]] constexpr bool disposition_may_write(std::uint32_t d) noexcept { return d != k_file_open; }

inline constexpr std::uint32_t k_reg_created_new_key = 1;

}  // namespace unmark::etw
