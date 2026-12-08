#pragma once
// Lexical path handling for Win32 file system and registry paths.
//
// Canonical file path form used everywhere in the engine ("display path"):
//   * DOS form:  C:\Dir\File.txt     (drive letter upper-cased)
//   * UNC form:  \\server\share\Dir
//   * no "\\?\" prefix, '\' separators, no "." / ".." segments, no trailing separator
//     except for a drive root ("C:\").
// Drive-relative input ("C:" / "C:foo") is returned unchanged: it is not absolute.
// A "key" is the display path upper-cased with invariant mapping; keys are used for map
// lookups and prefix tests because NTFS and the registry are case-insensitive.

#include <optional>
#include <string>
#include <string_view>

namespace unmark::path {

[[nodiscard]] std::wstring normalize(std::wstring_view raw);
[[nodiscard]] std::wstring key(std::wstring_view display_path);
[[nodiscard]] inline std::wstring normalized_key(std::wstring_view raw) { return key(normalize(raw)); }

// Both arguments must be keys (or at least identically normalized). `allow_equal` makes
// is_under(X, X) true.
[[nodiscard]] bool is_under(std::wstring_view child, std::wstring_view parent, bool allow_equal = false) noexcept;

[[nodiscard]] std::wstring_view parent(std::wstring_view display_path) noexcept;
[[nodiscard]] std::wstring_view filename(std::wstring_view display_path) noexcept;
[[nodiscard]] std::wstring_view extension(std::wstring_view display_path) noexcept;  // includes '.'
[[nodiscard]] std::wstring join(std::wstring_view base, std::wstring_view relative);
[[nodiscard]] bool is_drive_root(std::wstring_view display_path) noexcept;
[[nodiscard]] bool is_absolute(std::wstring_view raw) noexcept;

// Splits "C:\dir\file.txt:stream" into the file path and the ADS name (without ':' or
// ":$DATA"). Returns nullopt stream for the default data stream.
struct StreamSplit {
    std::wstring_view file;
    std::optional<std::wstring_view> stream;
};
[[nodiscard]] StreamSplit split_stream(std::wstring_view display_path) noexcept;

// Prefixes "\\?\" (or "\\?\UNC\") so Win32 APIs accept paths longer than MAX_PATH and do
// not apply any further normalization.
[[nodiscard]] std::wstring to_extended(std::wstring_view display_path);

// ExpandEnvironmentStringsW for the current process environment.
[[nodiscard]] std::wstring expand_environment(std::wstring_view s);

}  // namespace unmark::path

namespace unmark::regpath {

// Canonical registry path: "HKLM\SOFTWARE\Vendor" / "HKU\S-1-5-21-...\Software\Vendor".
// Root aliases (HKEY_LOCAL_MACHINE, HKEY_USERS, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT, the
// "\REGISTRY\MACHINE" kernel forms, ...) are mapped to short names. HKCU / HKCR are kept
// as-is by normalize(); callers that run as a service must resolve them to the interactive
// user's hive with resolve_user_aliases().
[[nodiscard]] std::wstring normalize(std::wstring_view raw);
[[nodiscard]] inline std::wstring key(std::wstring_view display) { return unmark::path::key(display); }

struct Split {
    std::wstring root;     // "HKLM", "HKU", "HKCU", "HKCR", "HKCC"
    std::wstring subkey;   // may be empty
};
[[nodiscard]] Split split_root(std::wstring_view normalized);

// HKCU\X -> HKU\<sid>\X ; HKCR\X -> HKLM\SOFTWARE\Classes\X (machine scope; the per-user
// merged view is represented by HKU\<sid>\Software\Classes).
[[nodiscard]] std::wstring resolve_user_aliases(std::wstring_view normalized, std::wstring_view user_sid);

// True when the path is inside a WOW64 redirected subtree (contains a "WOW6432Node"
// segment) and therefore belongs to the 32-bit registry view.
[[nodiscard]] bool is_wow64_path(std::wstring_view normalized) noexcept;

// HKLM\SYSTEM\Select\Current (read once). normalize() maps "SYSTEM\ControlSet00<N>" with
// this N to "SYSTEM\CurrentControlSet" so kernel and Win32 spellings agree.
[[nodiscard]] int current_control_set() noexcept;

}  // namespace unmark::regpath
