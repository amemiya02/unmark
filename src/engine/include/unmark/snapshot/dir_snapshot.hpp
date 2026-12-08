#pragma once
// Directory-tree snapshots: the file-system delta source for volumes without a USN change
// journal (FAT32/exFAT, network shares) and for explicitly scoped tracking. Reparse points
// are recorded but never traversed.

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/core/time.hpp"
#include "unmark/track/net_change.hpp"

namespace unmark::snapshot {

struct DirEntry {
    std::wstring path;
    std::wstring key;  // upper-cased path (sort / merge key)
    std::uint32_t attributes = 0;
    std::uint64_t size = 0;
    FileTime last_write = 0;

    [[nodiscard]] bool is_directory() const noexcept { return (attributes & 0x10u) != 0; }
};

struct DirSnapshot {
    std::wstring root;
    std::vector<DirEntry> entries;  // sorted by key; the root itself is not included
    // Upper-cased directories whose listing could not be read completely (access denied,
    // swapped for a reparse point, I/O error): nothing below them is diffed.
    std::vector<std::wstring> incomplete_dirs;
    std::size_t errors = 0;
    FileTime taken_at = 0;
};

[[nodiscard]] Result<DirSnapshot> take_dir_snapshot(const std::wstring& root,
                                                    const std::function<bool(std::wstring_view)>& skip = {});

// Created entries carry existed_before=false, deleted ones existed_before=true.
[[nodiscard]] std::vector<track::ChangeEvent> diff_dir_snapshots(const DirSnapshot& before, const DirSnapshot& after);

}  // namespace unmark::snapshot
