#pragma once
// Token-level diffing for list-valued settings: PATH-style ';' separated environment
// variables (PATH, PATHEXT, PSModulePath, ...) and REG_MULTI_SZ values.
//
// Uninstall never overwrites such values with a stored copy. Instead it removes exactly the
// tokens the installer added (multiset semantics, most recent occurrence first) from the
// *current* value, preserving every token the user or another program added since.

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace unmark::track {

// Comparison key of one token: trimmed, unquoted, trailing separators removed (except for a
// drive root), upper-cased. When `expander` is supplied, environment references
// ("%SystemRoot%\System32") are expanded before comparison so equivalent spellings match.
using TokenExpander = std::function<std::wstring(std::wstring_view)>;

[[nodiscard]] std::wstring token_compare_key(std::wstring_view token, const TokenExpander& expander = {});

struct TokenDiff {
    std::vector<std::wstring> added;    // tokens present in `after` but not in `before` (with multiplicity)
    std::vector<std::wstring> removed;  // tokens present in `before` but not in `after`

    [[nodiscard]] bool empty() const noexcept { return added.empty() && removed.empty(); }
};

[[nodiscard]] TokenDiff diff_tokens(const std::vector<std::wstring>& before, const std::vector<std::wstring>& after,
                                    const TokenExpander& expander = {});

// Removes one occurrence per entry of `to_remove` from `current`, scanning from the end.
// Tokens that are no longer present are ignored. Untouched tokens keep their exact spelling
// and order. `not_found` (optional) receives tokens that could not be removed.
[[nodiscard]] std::vector<std::wstring> remove_tokens(const std::vector<std::wstring>& current,
                                                      const std::vector<std::wstring>& to_remove,
                                                      const TokenExpander& expander = {},
                                                      std::vector<std::wstring>* not_found = nullptr);

// Re-adds tokens that the installer removed, appended at the end, unless already present.
[[nodiscard]] std::vector<std::wstring> restore_tokens(const std::vector<std::wstring>& current,
                                                       const std::vector<std::wstring>& to_restore,
                                                       const TokenExpander& expander = {});

// PATH-style helpers ('\;' separated). Splitting keeps empty fields so that joining a value
// that was not changed reproduces it byte for byte.
[[nodiscard]] std::vector<std::wstring> split_path_list(std::wstring_view value, wchar_t separator = L';');
[[nodiscard]] std::wstring join_path_list(const std::vector<std::wstring>& tokens, wchar_t separator = L';');

// One-shot helper used by the uninstaller for PATH-like values:
//   result = current - (after - before)
struct PathListRevert {
    std::wstring value;
    std::vector<std::wstring> removed;     // tokens actually removed
    std::vector<std::wstring> not_found;   // installer-added tokens already gone
    bool changed = false;
};
[[nodiscard]] PathListRevert revert_path_list(std::wstring_view before, std::wstring_view after,
                                              std::wstring_view current, wchar_t separator = L';',
                                              const TokenExpander& expander = {});

// Variables treated as token lists rather than scalar values.
[[nodiscard]] bool is_path_list_variable(std::wstring_view variable_name) noexcept;

}  // namespace unmark::track
