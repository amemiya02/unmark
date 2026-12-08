#pragma once
// File system inspection primitives. Every open uses FILE_FLAG_OPEN_REPARSE_POINT so that
// a junction, symbolic link or mount point is inspected as itself and never followed.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <wil/resource.h>

#include "unmark/core/error.hpp"
#include "unmark/core/time.hpp"

namespace unmark::fs {

enum class ReparseKind : std::uint8_t {
    none = 0,
    mount_point,     // IO_REPARSE_TAG_MOUNT_POINT: junctions and volume mount points
    symlink,         // IO_REPARSE_TAG_SYMLINK
    app_exec_link,   // IO_REPARSE_TAG_APPEXECLINK (WindowsApps aliases)
    cloud,           // OneDrive / cloud files placeholders
    other,
};

struct ReparseInfo {
    std::uint32_t tag = 0;
    ReparseKind kind = ReparseKind::none;
    std::wstring substitute_name;  // NT form, e.g. "\??\C:\Target"
    std::wstring print_name;       // display form when provided
    bool relative = false;         // symlink with SYMLINK_FLAG_RELATIVE

    // Best-effort DOS form of the target (print name, or substitute without "\??\").
    [[nodiscard]] std::wstring target() const;
};

struct FileState {
    bool exists = false;
    std::uint32_t attributes = 0;
    bool is_directory = false;
    bool is_reparse_point = false;
    std::uint32_t reparse_tag = 0;
    std::optional<ReparseInfo> reparse;
    std::uint64_t size = 0;
    FileTime creation_time = 0;
    FileTime last_write_time = 0;
    std::uint32_t link_count = 0;
    std::uint64_t volume_serial = 0;
    std::string file_id;                   // 128-bit FILE_ID_INFO as hex
    std::optional<std::string> sha256;     // regular files only, when requested
};

struct QueryOptions {
    bool compute_hash = false;
    std::uint64_t max_hash_bytes = UINT64_MAX;  // larger files are not hashed
    bool read_reparse_data = true;
    // Refuse (precondition_failed) when a reparse point in a parent component redirected the
    // open to a different object than `path` names.
    bool verify_path = true;
};

// True when the open handle refers to the object `expected` names: its final path equals
// `expected` (8.3 short names are expanded first; long-name expansion does not resolve
// links, so a redirected parent component still mismatches). Streams compare by file part.
[[nodiscard]] bool handle_refers_to(void* handle, std::wstring_view expected);

// Inspects `path` without following reparse points. A missing file yields exists=false
// (not an error); access errors are reported.
[[nodiscard]] Result<FileState> query_file_state(const std::wstring& path, const QueryOptions& options = {});

// SHA-256 of a regular file's default data stream (lowercase hex). Refuses reparse points.
[[nodiscard]] Result<std::string> sha256_file(const std::wstring& path);

// Alternate data stream names (without the ":$DATA" suffix), excluding the default stream.
[[nodiscard]] Result<std::vector<std::wstring>> list_streams(const std::wstring& path);

[[nodiscard]] Result<ReparseInfo> read_reparse_point(const std::wstring& path);

// Creates a directory junction (mount point reparse point) at `link` pointing to the
// absolute directory `target`. `link` must not exist. Standard users can create junctions.
[[nodiscard]] Status create_junction(const std::wstring& link, const std::wstring& target);

[[nodiscard]] std::uint32_t volume_serial_of(const std::wstring& path) noexcept;

// SDDL for state directories owned by the service: SYSTEM and Administrators only,
// protected (no inherited ACEs). Used for the database, vault, logs and crash dumps.
inline constexpr wchar_t k_sddl_system_admins_only[] = L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

// Creates `path` (and parents) if needed. Refuses when the final directory is a reparse
// point (directory planting). With `sddl`, applies that protected DACL to the directory.
[[nodiscard]] Status ensure_directory(const std::wstring& path, const wchar_t* sddl = nullptr);

// ---- handle-relative primitives --------------------------------------------------------------
// A service acting on paths a standard user controls must not resolve the same name twice:
// between two name-based calls the user can swap a parent for a junction (or an object-
// manager link). These helpers open one verified handle and do everything relative to it.

// True for junctions, symbolic links and every other reparse tag that redirects the name.
[[nodiscard]] bool is_name_surrogate(std::uint32_t reparse_tag) noexcept;

// Opens `path` without following a final reparse point (FILE_FLAG_OPEN_REPARSE_POINT |
// FILE_FLAG_BACKUP_SEMANTICS) and verifies with handle_refers_to() that no parent component
// redirected the open. Missing objects fail with not_found, a redirected path with
// precondition_failed; other failures keep their Win32 code (Error::is_win32).
[[nodiscard]] Result<wil::unique_hfile> open_verified(const std::wstring& path, std::uint32_t access,
                                                      std::uint32_t share, std::uint32_t extra_flags = 0);

// Opens the directory `dir` one component at a time from its volume root, each component
// relative to the handle of its (already verified) parent, refusing (precondition_failed)
// any component that is a junction, symbolic link or other name surrogate. With
// `create_missing`, absent components are created the same way. The returned handle has
// FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
// FILE_READ_ATTRIBUTES | SYNCHRONIZE plus `extra_access`, denies delete sharing (the
// directory cannot be renamed away while it is held) and can be used as a RootDirectory.
[[nodiscard]] Result<wil::unique_hfile> open_directory_chain(const std::wstring& dir, bool create_missing,
                                                             std::uint32_t extra_access = 0);

enum class Disposition : std::uint32_t { open = 1, create = 2, open_if = 3, overwrite_if = 5 };
enum class ObjectKind : std::uint8_t { any, file, directory };

struct RelativeHandle {
    wil::unique_hfile handle;
    bool created = false;
};

// NtCreateFile relative to the open handle `root` (RootDirectory, OBJ_DONT_REPARSE where
// supported). `name` is one component ("leaf" or "leaf:stream"), or ":stream" when `root`
// is a file handle. The final component is never followed when it is a reparse point
// (FILE_OPEN_REPARSE_POINT); the handle is synchronous. Missing objects fail with
// not_found, an existing one with Disposition::create fails with already_exists.
[[nodiscard]] Result<RelativeHandle> open_relative(void* root, std::wstring_view name, std::uint32_t access,
                                                   std::uint32_t share, Disposition disposition,
                                                   ObjectKind kind = ObjectKind::any);

// Renames the object behind `handle` (opened with DELETE) to the single component `leaf`
// inside the directory `dir` (RootDirectory-relative rename: no path is re-resolved).
[[nodiscard]] Status rename_relative(void* handle, void* dir, std::wstring_view leaf, bool replace_existing);

[[nodiscard]] Result<ReparseInfo> read_reparse_data(void* handle);
// Writes mount point / symbolic link data onto an open handle (an empty directory for a
// junction). `substitute_name` is the NT form ("\??\C:\Target" or a relative target).
[[nodiscard]] Status write_reparse_data(void* handle, std::uint32_t tag, const std::wstring& substitute_name,
                                        const std::wstring& print_name, bool relative);

// SHA-256 (lowercase hex) of everything readable through `handle` from offset 0.
[[nodiscard]] Result<std::string> sha256_handle(void* handle);
// 128-bit file id (hex, the FileState::file_id format) of an open handle; empty when unavailable.
[[nodiscard]] std::string file_id_of(void* handle);
// Alternate data stream names of an open file (as list_streams()).
[[nodiscard]] Result<std::vector<std::wstring>> list_streams_handle(void* handle);

struct DirChild {
    std::wstring name;
    std::uint32_t attributes = 0;
};
// Lists a directory through an open handle (FILE_LIST_DIRECTORY), without "." and "..".
[[nodiscard]] Result<std::vector<DirChild>> list_directory_handle(void* dir);

}  // namespace unmark::fs
