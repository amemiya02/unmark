#pragma once
// Case-insensitive glob matching for Windows file system and registry paths.
//   '?'  matches exactly one character except '\'
//   '*'  matches any run of characters except '\'
//   '**' matches any run of characters including '\' (zero or more segments)
// A pattern ending in "\**" also matches the directory itself ("C:\X\**" matches "C:\X").

#include <string>
#include <string_view>

namespace unmark::track {

class GlobPattern {
public:
    GlobPattern() = default;
    explicit GlobPattern(std::wstring_view pattern);

    // `subject_key` must already be upper-cased (path::key / regpath::key).
    [[nodiscard]] bool matches_key(std::wstring_view subject_key) const noexcept;
    // Convenience: upper-cases the subject first.
    [[nodiscard]] bool matches(std::wstring_view subject) const;

    [[nodiscard]] const std::wstring& pattern() const noexcept { return pattern_; }
    // Literal prefix before the first wildcard, upper-cased; used as a fast pre-filter.
    [[nodiscard]] const std::wstring& literal_prefix() const noexcept { return prefix_; }
    [[nodiscard]] bool empty() const noexcept { return upper_.empty(); }

private:
    std::wstring pattern_;   // as written
    std::wstring upper_;     // upper-cased, normalized separators
    std::wstring prefix_;
};

[[nodiscard]] bool glob_match_upper(std::wstring_view pattern_upper, std::wstring_view subject_upper) noexcept;

}  // namespace unmark::track
