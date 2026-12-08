#pragma once
// Binary registry subtree archives ("UNMKREG1"): exact value types and bytes, key
// last-write times and registry symbolic links. Used to quarantine keys before deletion and
// to restore them byte-for-byte.

#include <cstddef>
#include <span>
#include <string_view>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/snapshot/registry_snapshot.hpp"

namespace unmark::vault {

[[nodiscard]] std::vector<std::byte> serialize_registry_tree(const snapshot::RegKeyNode& node);
[[nodiscard]] Result<snapshot::RegKeyNode> deserialize_registry_tree(std::span<const std::byte> data);

// Reads the subtree at `key_path` (64-bit view, links recorded, not followed).
[[nodiscard]] Result<snapshot::RegKeyNode> read_registry_tree(std::wstring_view key_path);

// Recreates `node` at `key_path`: missing keys are created, values are written exactly;
// existing values are replaced only when `overwrite_values`. Without it, an existing value
// whose type or data differ from the archive is kept and the call, after writing everything
// else, fails with conflict ("skipped: exists ...") naming the kept values.
[[nodiscard]] Status write_registry_tree(std::wstring_view key_path, const snapshot::RegKeyNode& node,
                                         bool overwrite_values);

}  // namespace unmark::vault
