#pragma once
// Installed layout and the file system work of unmark-setup.
//
//   %ProgramFiles%\Unmark\             install root: admin-writable only, readable by Users;
//                                      holds the single active installation directly so shortcuts,
//                                      taskbar pins and PATH entries stay stable across updates
//       .staging-<ver>\                a package being copied / extracted (never executed)
//       .backup-<hex>\                 the previous files while an update is being activated
//       <ver>\                         legacy 0.1.x side-by-side folders (cleaned up on update)
//
// Every walk here refuses (packages) or never follows (removal) reparse points.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "unmark/core/error.hpp"
#include "version.hpp"

namespace unmark::setup {

// Every package contains these files (paths relative to the package root).
inline constexpr const wchar_t* k_required_files[] = {L"unmark-setup.exe", L"unmark-service.exe", L"unmark.exe",
                                                      L"app\\Unmark.exe"};
// Everything a package may contain at its top level.
inline constexpr const wchar_t* k_package_entries[] = {L"unmark-setup.exe", L"unmark-service.exe", L"unmark.exe",
                                                       L"app", L"LICENSE", L"THIRD-PARTY-NOTICES.txt"};
inline constexpr wchar_t k_service_exe[] = L"unmark-service.exe";
inline constexpr wchar_t k_setup_exe[] = L"unmark-setup.exe";
inline constexpr wchar_t k_cli_exe[] = L"unmark.exe";
inline constexpr wchar_t k_app_exe[] = L"app\\Unmark.exe";

// Install root: SYSTEM / Administrators full control, Users read and execute, protected.
inline constexpr wchar_t k_sddl_install_root[] = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
// Private working directories (staging, relocated uninstaller): SYSTEM / Administrators only.
inline constexpr wchar_t k_sddl_private_dir[] = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

// ---- paths -------------------------------------------------------------------------------------

// Lexical containment after normalization (case-insensitive; "\\?\" prefixes, '/' separators,
// "." / ".." segments and trailing separators are normalized away). Relative paths are never
// inside anything.
[[nodiscard]] bool is_inside(std::wstring_view path, std::wstring_view root, bool allow_equal = false);

[[nodiscard]] std::wstring default_install_root();  // %ProgramFiles%\Unmark
[[nodiscard]] std::wstring default_data_dir();      // %ProgramData%\Unmark
[[nodiscard]] std::wstring system_directory();      // %SystemRoot%\System32
[[nodiscard]] std::wstring windows_temp_directory();  // %SystemRoot%\Temp
[[nodiscard]] std::wstring common_programs_directory();  // %ProgramData%\Microsoft\Windows\Start Menu\Programs
[[nodiscard]] std::wstring own_image_path();

struct Layout {
    std::wstring root;  // normalized

    [[nodiscard]] const std::wstring& install_dir() const noexcept { return root; }
    [[nodiscard]] std::wstring staging_dir(const Version& v) const;          // <root>\.staging-<ver>
    [[nodiscard]] std::wstring legacy_version_dir(const Version& v) const;   // <root>\<ver> (0.1.x)
};

enum class EntryKind : std::uint8_t { version, staging, retired, backup, other };
struct RootEntry {
    EntryKind kind = EntryKind::other;
    std::optional<Version> version;
};
// Classifies a direct child name of the install root (temporary dirs and legacy 0.1.x folders).
[[nodiscard]] RootEntry classify_root_entry(std::wstring_view name);

// ---- package trees -----------------------------------------------------------------------------

struct TreeStats {
    std::uint64_t files = 0;
    std::uint64_t directories = 0;
    std::uint64_t bytes = 0;
};

// Walks `dir` without following links. Fails with precondition_failed on any reparse point
// (`dir` itself included) and on absurd trees (more than 100000 entries or depth 32).
[[nodiscard]] Result<TreeStats> scan_tree(const std::wstring& dir);
// Top-level entries limited to k_package_entries, scan_tree(), and every k_required_files
// entry present as a regular file.
[[nodiscard]] Result<TreeStats> validate_package(const std::wstring& dir);

// Copies the tree `from` into `to`, which must not exist yet and is created with `sddl`
// (nullptr: inherited DACL); everything below it inherits from it. Source files are opened
// without following links, must be the object their path names and may not have other hard
// links; destination files are always created new.
[[nodiscard]] Result<TreeStats> copy_tree(const std::wstring& from, const std::wstring& to,
                                          const wchar_t* sddl = nullptr);
[[nodiscard]] Status copy_file_no_follow(const std::wstring& from, const std::wstring& to);

struct RemoveOptions {
    // Same-volume, admin-only directory: a file that cannot be deleted (a running image) is
    // renamed into it under a random name, so nothing is left behind under its own name.
    std::wstring trash_dir;
    // Last resort: schedule files that cannot be deleted for deletion at the next restart
    // (MOVEFILE_DELAY_UNTIL_REBOOT): inside the trash directory when one is given (a file that
    // cannot be moved there is reported, never scheduled under its own name), else in place.
    bool reboot_fallback = false;
    // With reboot_fallback: also schedule directories that cannot be removed now, in place.
    // Only for trees whose parent non-administrators cannot write to: Session Manager deletes
    // by name and would follow a junction planted under that name before the restart.
    bool reboot_directories = true;
};
struct RemoveReport {
    std::uint64_t deleted = 0;
    std::uint64_t moved_to_trash = 0;
    std::uint64_t scheduled = 0;          // deleted at the next restart (in the trash or in place)
    std::vector<std::wstring> failed;     // still present, nothing scheduled
};
// Deletes `path` (file or directory tree) without following links: a junction or symbolic
// link is removed itself, never its target. A missing path is not an error.
[[nodiscard]] RemoveReport remove_tree(const std::wstring& path, const RemoveOptions& options = {});

// ---- directories -------------------------------------------------------------------------------

// Creates "<parent>\<prefix><16 random hex digits>" with `sddl` (nullptr: inherited DACL).
// Fails if the name exists: the caller always gets a directory it created itself.
[[nodiscard]] Result<std::wstring> create_private_directory(const std::wstring& parent, std::wstring_view prefix,
                                                            const wchar_t* sddl);

// Creates `dir` with `sddl`, falling back to the default owner when the SDDL owner cannot be
// assigned. Fails with Win32 ERROR_ALREADY_EXISTS when the name exists.
[[nodiscard]] Status create_directory_with_sddl(const std::wstring& dir, const wchar_t* sddl);

// The install root must be writable by administrators only. Missing: created with
// k_sddl_install_root. Present but not provably admin-controlled (foreign owner, writable by a
// non-admin, a reparse point): moved aside to "<root>.untrusted-<uuid>" (reported through
// `moved_aside`) and recreated. With `enforce` false (tests) the directory is only created.
[[nodiscard]] Status secure_install_root(const std::wstring& root, bool enforce, std::wstring* moved_aside = nullptr);

// Both paths on the same volume (a rename between them can succeed).
[[nodiscard]] bool same_volume(const std::wstring& a, const std::wstring& b);

// FILEVERSION (major.minor.patch) of a PE file's VERSIONINFO resource.
[[nodiscard]] Result<Version> read_file_version(const std::wstring& path);

}  // namespace unmark::setup
