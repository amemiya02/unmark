#include "unmark/track/glob.hpp"

#include "unmark/core/strings.hpp"

namespace unmark::track {

namespace {

// Recursive matcher. Patterns are short administrator-authored strings; the number of
// wildcards is bounded at load time (NoiseFilter) so backtracking stays cheap.
bool match_from(std::wstring_view p, std::wstring_view s) noexcept {
    while (!p.empty()) {
        if (p.size() >= 2 && p[0] == L'*' && p[1] == L'*') {
            while (!p.empty() && p.front() == L'*') {
                p.remove_prefix(1);
            }
            if (p.empty()) {
                return true;
            }
            // "**\" may also match zero segments.
            if (p.front() == L'\\' && match_from(p.substr(1), s)) {
                return true;
            }
            const wchar_t next = p.front();
            for (std::size_t i = 0; i <= s.size(); ++i) {
                if (next != L'?' && next != L'*' && i < s.size() && s[i] != next) {
                    continue;
                }
                if (match_from(p, s.substr(i))) {
                    return true;
                }
            }
            return false;
        }
        if (p[0] == L'*') {
            p.remove_prefix(1);
            if (p.empty()) {
                return s.find(L'\\') == std::wstring_view::npos;
            }
            for (std::size_t i = 0; i <= s.size(); ++i) {
                if (match_from(p, s.substr(i))) {
                    return true;
                }
                if (i < s.size() && s[i] == L'\\') {
                    break;  // a single star never crosses a separator
                }
            }
            return false;
        }
        if (s.empty()) {
            return false;
        }
        if (p[0] == L'?') {
            if (s[0] == L'\\') {
                return false;
            }
        } else if (p[0] != s[0]) {
            return false;
        }
        p.remove_prefix(1);
        s.remove_prefix(1);
    }
    return s.empty();
}

}  // namespace

bool glob_match_upper(std::wstring_view pattern_upper, std::wstring_view subject_upper) noexcept {
    if (match_from(pattern_upper, subject_upper)) {
        return true;
    }
    // "X\**" also matches "X" itself.
    if (pattern_upper.size() >= 3 && pattern_upper.ends_with(L"\\**")) {
        return match_from(pattern_upper.substr(0, pattern_upper.size() - 3), subject_upper);
    }
    return false;
}

GlobPattern::GlobPattern(std::wstring_view pattern) : pattern_(pattern) {
    std::wstring normalized(pattern);
    for (auto& c : normalized) {
        if (c == L'/') {
            c = L'\\';
        }
    }
    upper_ = str::to_upper(normalized);
    const auto wildcard = upper_.find_first_of(L"*?");
    prefix_ = upper_.substr(0, wildcard);
    // The prefix is only a pre-filter; drop a trailing separator so "C:\X\**" still
    // pre-matches "C:\X".
    if (wildcard != std::wstring::npos && !prefix_.empty() && prefix_.back() == L'\\') {
        prefix_.pop_back();
    }
}

bool GlobPattern::matches_key(std::wstring_view subject_key) const noexcept {
    if (upper_.empty()) {
        return false;
    }
    if (!subject_key.starts_with(prefix_)) {
        return false;
    }
    return glob_match_upper(upper_, subject_key);
}

bool GlobPattern::matches(std::wstring_view subject) const { return matches_key(str::to_upper(subject)); }

}  // namespace unmark::track
