#pragma once
// Reparse Point Guard: deletion primitives that never traverse junctions, symbolic links or
// mount points.
//
// Every object is opened with FILE_FLAG_OPEN_REPARSE_POINT and deleted through that very
// handle (FileDispositionInfoEx, POSIX semantics), so the object inspected is the object
// deleted. Before deleting, the handle's final path is compared with the requested path: if
// any parent component was swapped for a reparse point (redirecting the open elsewhere) the
// deletion is refused.

#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "unmark/core/error.hpp"

namespace unmark::uninstall {

enum class DeleteOutcome : std::uint8_t {
    deleted = 1,
    not_found,
    locked,         // sharing violation / mapped image in use
    access_denied,
    not_empty,      // directory still has children
    refused,        // safety check failed (path redirected through a reparse point)
    failed,         // any other error (never treated as "in use")
};

struct DeleteResult {
    DeleteOutcome outcome = DeleteOutcome::deleted;
    std::uint32_t win32_error = 0;
    std::string message;
    bool was_reparse_point = false;

    [[nodiscard]] bool ok() const noexcept {
        return outcome == DeleteOutcome::deleted || outcome == DeleteOutcome::not_found;
    }
};

// Deletes exactly one object: a file, an alternate data stream ("file:stream"), an EMPTY
// directory, or a reparse point itself (its target is untouched).
[[nodiscard]] DeleteResult delete_object(const std::wstring& path);

// Deletes the object behind an open handle (opened with DELETE, verified by the caller), so
// the object that was inspected and archived is the object that is deleted.
[[nodiscard]] DeleteResult delete_open_object(void* handle);

struct TreeDeleteResult {
    std::size_t deleted = 0;
    std::vector<std::pair<std::wstring, DeleteResult>> failures;
    [[nodiscard]] bool ok() const noexcept { return failures.empty(); }
};

// Post-order deletion of a directory tree. Reparse points inside the tree are removed as
// links; nothing outside `root` is ever touched.
[[nodiscard]] TreeDeleteResult delete_tree(const std::wstring& root);

// MOVEFILE_DELAY_UNTIL_REBOOT (PendingFileRenameOperations). Requires administrator rights.
// The path is verified first through an attribute-only handle (works while the file is
// locked): it must name the object itself (handle_refers_to), must not be a reparse point,
// and no directory between the volume root and it may be a junction or symbolic link.
// Session Manager deletes by name at boot, so links are never scheduled, and neither is an
// object that a standard user could replace (or redirect through a replaced folder) before
// then: when is_user_writable_path() holds for it, the call fails with precondition_failed
// before anything is registered. The exact verified name is registered (extended form, so
// trailing dots and spaces survive).
[[nodiscard]] Status schedule_delete_on_reboot(const std::wstring& path);

// Removes the pending delete operations (source = path, empty destination) that
// schedule_delete_on_reboot() registered for `paths` from PendingFileRenameOperations,
// rewriting the REG_MULTI_SZ pair by pair; other entries are kept. Names are compared in
// canonical NT form ("\??\C:\...", case-insensitive). Returns the number of pairs removed;
// fails with not_found when none matched. Requires administrator rights.
[[nodiscard]] Result<std::size_t> cancel_delete_on_reboot(std::span<const std::wstring> paths);

}  // namespace unmark::uninstall
