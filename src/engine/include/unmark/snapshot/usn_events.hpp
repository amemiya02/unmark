#pragma once
// Converts raw USN records into path-based change events for the net-change state machine.
//
// USN records identify files by 128-bit reference and carry only the leaf name plus the
// parent reference *at the time of the record*. Paths are reconstructed with a time-ordered
// location map: references seen in the window start at the location of their first record
// (pre-existing objects) or at their FILE_CREATE record, are moved by RENAME_NEW_NAME
// records, and references never seen in the window are resolved through the caller's
// resolver (OpenFileById at reconciliation time). Reason bits accumulate in the journal
// until the handle closes, so only bits not seen since the last CLOSE produce events.

#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "unmark/snapshot/usn_journal.hpp"
#include "unmark/track/net_change.hpp"

namespace unmark::snapshot {

using FileIdResolver = std::function<std::optional<std::wstring>(const FileId128&)>;
using PathExists = std::function<bool(const std::wstring&)>;

struct UsnEventOptions {
    // Attribute/timestamp/ACL-only changes are not content changes by default; enabling
    // this reports pre-existing files touched that way as modified.
    bool metadata_counts_as_modify = false;
};

struct UsnBuildResult {
    std::vector<track::ChangeEvent> events;
    std::size_t records = 0;
    std::size_t unresolved_paths = 0;
    // Last known path for every reference that appeared in the window.
    std::map<FileId128, std::wstring> final_paths;
};

[[nodiscard]] UsnBuildResult build_change_events(std::span<const RawUsnRecord> records,
                                                 const FileIdResolver& resolver, const PathExists& exists,
                                                 const UsnEventOptions& options = {});

}  // namespace unmark::snapshot
