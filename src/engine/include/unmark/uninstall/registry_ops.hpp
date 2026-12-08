#pragma once
// Registry mutations used by the uninstaller (64-bit view; WOW64 paths are literal).

#include <string_view>

#include "unmark/core/error.hpp"
#include "unmark/core/types.hpp"

namespace unmark::uninstall {

// Missing keys/values are not errors.
[[nodiscard]] Status delete_registry_value(std::wstring_view key_path, std::wstring_view value_name);
// Writes the exact type and bytes, creating the key if needed.
[[nodiscard]] Status set_registry_value(std::wstring_view key_path, std::wstring_view value_name,
                                        const RegistryValueData& value);
// Deletes a key and its subtree. Registry symbolic links inside the tree (or the key itself)
// are deleted as links; their targets are never touched.
[[nodiscard]] Status delete_registry_tree(std::wstring_view key_path);
[[nodiscard]] Result<bool> registry_key_exists(std::wstring_view key_path);

// Broadcasts WM_SETTINGCHANGE("Environment") so new processes see environment edits.
void broadcast_environment_change() noexcept;

}  // namespace unmark::uninstall
