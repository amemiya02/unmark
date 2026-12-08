#pragma once
// Full-fidelity registry snapshots and tree diffs.
//
// * Keys are always opened in the 64-bit view (KEY_WOW64_64KEY). In that view the 32-bit
//   redirected subtrees are real keys ("SOFTWARE\WOW6432Node"), so a single traversal sees
//   both views exactly once; shared keys are not double counted.
// * Every subkey is opened with REG_OPTION_OPEN_LINK: registry symbolic links (e.g.
//   "SOFTWARE\WOW6432Node\Classes", "HKU\<sid>\Software\Classes") are recorded as link keys
//   and never traversed, so no subtree is visited twice and no loop is possible.
// * Values are stored byte-exact (type + data): the diff yields the exact Before-State
//   required for restoration.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/core/time.hpp"
#include "unmark/core/types.hpp"

namespace unmark::snapshot {

struct RegistryRoot {
    std::wstring open_path;     // path used to open the key, e.g. "HKU\S-1-5-21-..._Classes"
    std::wstring display_path;  // canonical identity prefix, e.g. "HKU\S-1-5-21-...\Software\Classes"
};

// Roots tracked for an install performed by `user_sid` (empty: machine roots only).
[[nodiscard]] std::vector<RegistryRoot> default_registry_roots(std::wstring_view user_sid);

struct RegValue {
    std::wstring name;
    RegistryValueData value;
};

struct RegKeyNode {
    std::wstring name;                 // last path component
    FileTime last_write = 0;
    bool is_link = false;
    bool incomplete = false;           // access denied / unreadable: never diffed
    bool vanished = false;             // deleted while the snapshot ran (dropped before return)
    std::vector<RegValue> values;      // sorted by upper-cased name
    std::vector<RegKeyNode> children;  // sorted by upper-cased name
};

struct RegistrySnapshot {
    struct Root {
        RegistryRoot root;
        std::optional<RegKeyNode> node;  // nullopt: root key does not exist
    };
    std::vector<Root> roots;
    FileTime taken_at = 0;
    std::size_t key_count = 0;
    std::size_t value_count = 0;
    std::size_t errors = 0;
    std::uint64_t data_bytes = 0;
};

struct SnapshotOptions {
    // Return true to skip a subtree entirely (e.g. known noise). Receives the display path.
    // Called concurrently from worker threads: must be thread-safe.
    std::function<bool(std::wstring_view key_path)> skip_subtree;
    std::size_t max_depth = 512;
    std::size_t threads = 0;  // 0: hardware concurrency clamped to [2, 8]; 1: sequential
    // Keys holding a larger value are recorded as incomplete (never diffed) instead of
    // buffering hostile amounts of user-controlled data inside the service.
    std::size_t max_value_bytes = 16u * 1024u * 1024u;
};

[[nodiscard]] Result<RegistrySnapshot> take_registry_snapshot(std::span<const RegistryRoot> roots,
                                                              const SnapshotOptions& options = {});

struct RegistryChange {
    std::wstring key_path;                 // canonical display path ("HKLM\...", "HKU\<sid>\...")
    RegistryArtifactKind kind = RegistryArtifactKind::value;
    std::optional<std::wstring> value_name;
    OpType op = OpType::created;
    std::optional<RegistryValueData> before;
    std::optional<RegistryValueData> after;
    FileTime last_write = 0;               // key last-write time after the change (when known)
    bool is_link = false;                  // key-level: a registry symbolic link (delete as a link)
};

// Roots are matched by display path; a root missing on one side is treated as an empty tree.
[[nodiscard]] std::vector<RegistryChange> diff_registry(const RegistrySnapshot& before, const RegistrySnapshot& after);

// Reads one value exactly (64-bit view); nullopt when the value or key does not exist.
[[nodiscard]] Result<std::optional<RegistryValueData>> read_registry_value(std::wstring_view key_path,
                                                                            std::wstring_view value_name);

// Splits a canonical path into an HKEY root and subkey (HKLM / HKU / HKCU / HKCR / HKCC).
struct OpenTarget {
    void* hkey_root = nullptr;  // HKEY
    std::wstring subkey;
};
[[nodiscard]] Result<OpenTarget> resolve_registry_root(std::wstring_view key_path);

}  // namespace unmark::snapshot
