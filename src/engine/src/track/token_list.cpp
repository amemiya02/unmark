#include "unmark/track/token_list.hpp"

#include <algorithm>
#include <array>
#include <unordered_map>

#include "unmark/core/strings.hpp"

namespace unmark::track {

std::wstring token_compare_key(std::wstring_view token, const TokenExpander& expander) {
    std::wstring_view t = str::trim(token);
    if (t.size() >= 2 && t.front() == L'"' && t.back() == L'"') {
        t = str::trim(t.substr(1, t.size() - 2));
    }
    std::wstring s(t);
    if (expander && s.find(L'%') != std::wstring::npos) {
        s = expander(s);
    }
    for (auto& c : s) {
        if (c == L'/') {
            c = L'\\';
        }
    }
    while (s.size() > 1 && s.back() == L'\\') {
        if (s.size() == 3 && s[1] == L':') {
            break;  // keep "C:\"
        }
        s.pop_back();
    }
    return str::to_upper(s);
}

namespace {

constexpr int k_unmatched = -1;

std::vector<std::wstring> keys_of(const std::vector<std::wstring>& tokens, const TokenExpander& expander) {
    std::vector<std::wstring> keys;
    keys.reserve(tokens.size());
    for (const auto& t : tokens) {
        keys.push_back(token_compare_key(t, expander));
    }
    return keys;
}

// Longest common subsequence alignment of two key sequences (empty keys never match).
// Returns, for every element of `b`, the index of the aligned element in `a` (or -1).
std::vector<int> align(const std::vector<std::wstring>& a, const std::vector<std::wstring>& b) {
    const std::size_t n = a.size(), m = b.size();
    std::vector<int> b_to_a(m, k_unmatched);
    // Pathological lists (thousands of tokens): skip positional alignment; callers then
    // fall back to multiset budgets and latest-occurrence matching.
    if ((n + 1) * (m + 1) > 4'000'000) {
        return b_to_a;
    }
    std::vector<std::vector<std::uint16_t>> dp(n + 1, std::vector<std::uint16_t>(m + 1, 0));
    for (std::size_t i = n; i-- > 0;) {
        for (std::size_t j = m; j-- > 0;) {
            if (!a[i].empty() && a[i] == b[j]) {
                dp[i][j] = static_cast<std::uint16_t>(dp[i + 1][j + 1] + 1);
            } else {
                dp[i][j] = std::max(dp[i + 1][j], dp[i][j + 1]);
            }
        }
    }
    std::size_t i = 0, j = 0;
    while (i < n && j < m) {
        if (!a[i].empty() && a[i] == b[j]) {
            b_to_a[j] = static_cast<int>(i);
            ++i;
            ++j;
        } else if (dp[i + 1][j] >= dp[i][j + 1]) {
            ++i;
        } else {
            ++j;
        }
    }
    return b_to_a;
}

// Indices of `to` that `from` -> `to` added: positionally (LCS-unaligned) and limited by
// the multiset budget count_to(k) - count_from(k), so pure reorders add nothing.
std::vector<std::size_t> added_positions(const std::vector<std::wstring>& from_keys,
                                         const std::vector<std::wstring>& to_keys) {
    std::unordered_map<std::wstring, long> budget;
    for (const auto& k : to_keys) {
        if (!k.empty()) ++budget[k];
    }
    for (const auto& k : from_keys) {
        if (!k.empty()) --budget[k];
    }
    const auto to_from = align(from_keys, to_keys);
    std::vector<std::size_t> out;
    std::vector<bool> chosen(to_keys.size(), false);
    for (std::size_t i = 0; i < to_keys.size(); ++i) {
        const auto& k = to_keys[i];
        if (k.empty() || to_from[i] != k_unmatched) {
            continue;
        }
        if (auto it = budget.find(k); it != budget.end() && it->second > 0) {
            --it->second;
            chosen[i] = true;
        }
    }
    // Budget left over (LCS aligned the "wrong" duplicate): take the latest occurrences.
    for (std::size_t i = to_keys.size(); i-- > 0;) {
        const auto& k = to_keys[i];
        if (k.empty() || chosen[i]) {
            continue;
        }
        if (auto it = budget.find(k); it != budget.end() && it->second > 0) {
            --it->second;
            chosen[i] = true;
        }
    }
    for (std::size_t i = 0; i < chosen.size(); ++i) {
        if (chosen[i]) out.push_back(i);
    }
    return out;
}

struct RemovalResult {
    std::vector<std::wstring> tokens;
    std::vector<std::wstring> removed;
    std::vector<std::wstring> not_found;
};

// Removes the `after` tokens at `positions` from `current`, locating each one through the
// LCS alignment of `after` and `current` (so position and neighbourhood decide which
// duplicate is removed) and falling back to the latest unclaimed occurrence.
RemovalResult remove_positions(const std::vector<std::wstring>& after, const std::vector<std::wstring>& after_keys,
                               const std::vector<std::size_t>& positions, const std::vector<std::wstring>& current,
                               const std::vector<std::wstring>& current_keys) {
    const auto cur_to_after = align(after_keys, current_keys);
    std::vector<int> after_to_cur(after_keys.size(), k_unmatched);
    for (std::size_t j = 0; j < cur_to_after.size(); ++j) {
        if (cur_to_after[j] != k_unmatched) {
            after_to_cur[static_cast<std::size_t>(cur_to_after[j])] = static_cast<int>(j);
        }
    }
    std::vector<bool> is_added(after_keys.size(), false);
    for (const auto p : positions) is_added[p] = true;

    std::vector<bool> dropped(current.size(), false);
    RemovalResult r;
    for (const auto p : positions) {
        int target = after_to_cur[p];
        if (target == k_unmatched || dropped[static_cast<std::size_t>(target)]) {
            target = k_unmatched;
            for (std::size_t j = current.size(); j-- > 0;) {
                const int aligned = cur_to_after[j];
                // Never take a token aligned with one the installer did not add.
                const bool protected_token = aligned != k_unmatched && !is_added[static_cast<std::size_t>(aligned)];
                if (!dropped[j] && !protected_token && current_keys[j] == after_keys[p]) {
                    target = static_cast<int>(j);
                    break;
                }
            }
        }
        if (target == k_unmatched) {
            r.not_found.push_back(after[p]);
            continue;
        }
        dropped[static_cast<std::size_t>(target)] = true;
        r.removed.push_back(current[static_cast<std::size_t>(target)]);
    }
    for (std::size_t j = 0; j < current.size(); ++j) {
        if (!dropped[j]) {
            r.tokens.push_back(current[j]);
        }
    }
    return r;
}

}  // namespace

TokenDiff diff_tokens(const std::vector<std::wstring>& before, const std::vector<std::wstring>& after,
                      const TokenExpander& expander) {
    const auto before_keys = keys_of(before, expander);
    const auto after_keys = keys_of(after, expander);
    TokenDiff d;
    for (const auto i : added_positions(before_keys, after_keys)) d.added.push_back(after[i]);
    for (const auto i : added_positions(after_keys, before_keys)) d.removed.push_back(before[i]);
    return d;
}

std::vector<std::wstring> remove_tokens(const std::vector<std::wstring>& current,
                                        const std::vector<std::wstring>& to_remove, const TokenExpander& expander,
                                        std::vector<std::wstring>* not_found) {
    // Treat `to_remove` as tokens appended at the end of `current`'s history: remove the
    // latest occurrence of each.
    const auto current_keys = keys_of(current, expander);
    std::vector<bool> dropped(current.size(), false);
    std::vector<std::wstring> missing;
    for (const auto& token : to_remove) {
        const auto k = token_compare_key(token, expander);
        if (k.empty()) {
            continue;
        }
        bool found = false;
        for (std::size_t i = current.size(); i-- > 0;) {
            if (!dropped[i] && current_keys[i] == k) {
                dropped[i] = true;
                found = true;
                break;
            }
        }
        if (!found) {
            missing.push_back(token);
        }
    }
    if (not_found != nullptr) {
        *not_found = std::move(missing);
    }
    std::vector<std::wstring> out;
    for (std::size_t i = 0; i < current.size(); ++i) {
        if (!dropped[i]) out.push_back(current[i]);
    }
    return out;
}

std::vector<std::wstring> restore_tokens(const std::vector<std::wstring>& current,
                                         const std::vector<std::wstring>& to_restore, const TokenExpander& expander) {
    std::vector<std::wstring> out = current;
    auto keys = keys_of(current, expander);
    for (const auto& token : to_restore) {
        const auto k = token_compare_key(token, expander);
        if (k.empty() || std::find(keys.begin(), keys.end(), k) != keys.end()) {
            continue;
        }
        // Do not append after a trailing empty field ("A;B;" -> keep the trailing ';' last).
        if (!out.empty() && out.back().empty()) {
            out.insert(out.end() - 1, token);
        } else {
            out.push_back(token);
        }
        keys.push_back(k);
    }
    return out;
}

std::vector<std::wstring> split_path_list(std::wstring_view value, wchar_t separator) {
    std::vector<std::wstring> out;
    if (value.empty()) {
        return out;
    }
    for (auto part : str::split(value, separator)) {
        out.emplace_back(part);
    }
    return out;
}

std::wstring join_path_list(const std::vector<std::wstring>& tokens, wchar_t separator) {
    std::wstring out;
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        if (i != 0) {
            out.push_back(separator);
        }
        out += tokens[i];
    }
    return out;
}

PathListRevert revert_path_list(std::wstring_view before, std::wstring_view after, std::wstring_view current,
                                wchar_t separator, const TokenExpander& expander) {
    const auto before_tokens = split_path_list(before, separator);
    const auto after_tokens = split_path_list(after, separator);
    const auto before_keys = keys_of(before_tokens, expander);
    const auto after_keys = keys_of(after_tokens, expander);
    const auto added = added_positions(before_keys, after_keys);

    PathListRevert out;
    if (current == after) {
        // Nobody touched the value since the install: the exact Before-State is the answer
        // (preserves order, spelling and duplicates byte for byte).
        out.value = std::wstring(before);
        out.changed = before != current;
        for (const auto i : added) out.removed.push_back(after_tokens[i]);
        return out;
    }

    const auto current_tokens = split_path_list(current, separator);
    const auto current_keys = keys_of(current_tokens, expander);
    auto r = remove_positions(after_tokens, after_keys, added, current_tokens, current_keys);
    out.changed = r.tokens.size() != current_tokens.size();
    out.value = out.changed ? join_path_list(r.tokens, separator) : std::wstring(current);
    out.removed = std::move(r.removed);
    out.not_found = std::move(r.not_found);
    return out;
}

bool is_path_list_variable(std::wstring_view name) noexcept {
    // Explicit allow-list only: many "*_PATH" variables (CUDA_PATH, JAVA_PATH, ...) hold a
    // single directory and must be restored as scalars, never edited token by token.
    static constexpr std::array<std::wstring_view, 13> k_known{
        L"PATH",    L"PATHEXT",  L"PSMODULEPATH", L"CLASSPATH", L"PYTHONPATH", L"INCLUDE", L"LIB",
        L"LIBPATH", L"NODE_PATH", L"PERL5LIB",    L"PERLLIB",   L"MANPATH",    L"CDPATH",
    };
    for (const auto k : k_known) {
        if (str::iequals(name, k)) {
            return true;
        }
    }
    return false;
}

}  // namespace unmark::track
