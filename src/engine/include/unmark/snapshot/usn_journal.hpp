#pragma once
// NTFS / ReFS USN change journal access: cursors (FSCTL_QUERY_USN_JOURNAL), incremental
// reads (FSCTL_READ_USN_JOURNAL, record versions 2 and 3) and file-reference resolution
// (OpenFileById). Opening a volume handle requires administrator rights.

#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>
#include <wil/resource.h>

#include "unmark/core/error.hpp"
#include "unmark/core/time.hpp"
#include "unmark/snapshot/volumes.hpp"

namespace unmark::snapshot {

// 128-bit file reference (FILE_ID_128). NTFS 64-bit references are zero-extended.
struct FileId128 {
    std::array<std::uint8_t, 16> bytes{};

    [[nodiscard]] static FileId128 from_u64(std::uint64_t v) noexcept;
    [[nodiscard]] std::string hex() const;
    friend auto operator<=>(const FileId128&, const FileId128&) = default;
};

struct UsnCursor {
    std::wstring volume_guid_path;   // "\\?\Volume{...}\"
    std::wstring root;               // "C:\"
    std::uint32_t volume_serial = 0;
    std::uint64_t journal_id = 0;
    std::int64_t next_usn = 0;
    std::int64_t lowest_valid_usn = 0;
    std::uint64_t max_size = 0;
    FileTime taken_at = 0;
};

[[nodiscard]] nlohmann::json to_json(const UsnCursor& c);
[[nodiscard]] Result<UsnCursor> usn_cursor_from_json(const nlohmann::json& j);

struct RawUsnRecord {
    std::int64_t usn = 0;
    FileTime timestamp = 0;
    std::uint32_t reason = 0;
    std::uint32_t source_info = 0;
    std::uint32_t attributes = 0;
    FileId128 frn;
    FileId128 parent_frn;
    std::wstring name;
    std::uint16_t major_version = 0;
};

struct UsnReadResult {
    std::vector<RawUsnRecord> records;
    std::int64_t end_usn = 0;
    // The journal was purged past the start cursor: records between the cursor and the
    // lowest valid USN are lost. Callers must treat the file delta as incomplete.
    bool truncated = false;
    // The journal was deleted/recreated (journal id changed): no reliable delta at all.
    bool journal_reset = false;
    bool record_limit_hit = false;
};

class UsnJournal {
public:
    [[nodiscard]] static Result<UsnJournal> open(const VolumeInfo& volume);

    // Current cursor. With create_if_inactive, a disabled journal is created
    // (FSCTL_CREATE_USN_JOURNAL; 32 MiB, 8 MiB allocation delta).
    [[nodiscard]] Result<UsnCursor> query(bool create_if_inactive = false);

    // Records with from.next_usn <= usn < until_usn.
    [[nodiscard]] Result<UsnReadResult> read_range(const UsnCursor& from, std::int64_t until_usn,
                                                   std::size_t max_records = 10'000'000);

    // Current DOS path of a file reference, or nullopt if it no longer exists.
    [[nodiscard]] Result<std::optional<std::wstring>> path_from_id(const FileId128& id);

    [[nodiscard]] const VolumeInfo& volume() const noexcept { return volume_; }

private:
    VolumeInfo volume_;
    wil::unique_hfile device_;    // \\.\C:
    wil::unique_hfile root_dir_;  // C:\ (hint handle for OpenFileById)
};

// Reason bit helpers (USN_REASON_*), exposed for tests and the event builder.
namespace usn_reason {
inline constexpr std::uint32_t data_overwrite = 0x00000001;
inline constexpr std::uint32_t data_extend = 0x00000002;
inline constexpr std::uint32_t data_truncation = 0x00000004;
inline constexpr std::uint32_t named_data_overwrite = 0x00000010;
inline constexpr std::uint32_t named_data_extend = 0x00000020;
inline constexpr std::uint32_t named_data_truncation = 0x00000040;
inline constexpr std::uint32_t file_create = 0x00000100;
inline constexpr std::uint32_t file_delete = 0x00000200;
inline constexpr std::uint32_t ea_change = 0x00000400;
inline constexpr std::uint32_t security_change = 0x00000800;
inline constexpr std::uint32_t rename_old_name = 0x00001000;
inline constexpr std::uint32_t rename_new_name = 0x00002000;
inline constexpr std::uint32_t indexable_change = 0x00004000;
inline constexpr std::uint32_t basic_info_change = 0x00008000;
inline constexpr std::uint32_t hard_link_change = 0x00010000;
inline constexpr std::uint32_t compression_change = 0x00020000;
inline constexpr std::uint32_t encryption_change = 0x00040000;
inline constexpr std::uint32_t object_id_change = 0x00080000;
inline constexpr std::uint32_t reparse_point_change = 0x00100000;
inline constexpr std::uint32_t stream_change = 0x00200000;
inline constexpr std::uint32_t transacted_change = 0x00400000;
inline constexpr std::uint32_t integrity_change = 0x00800000;
inline constexpr std::uint32_t close = 0x80000000;

inline constexpr std::uint32_t content_mask = data_overwrite | data_extend | data_truncation | named_data_overwrite |
                                              named_data_extend | named_data_truncation | reparse_point_change |
                                              stream_change;
inline constexpr std::uint32_t metadata_mask = ea_change | security_change | basic_info_change | compression_change |
                                               encryption_change | object_id_change | indexable_change |
                                               integrity_change;
}  // namespace usn_reason

}  // namespace unmark::snapshot
