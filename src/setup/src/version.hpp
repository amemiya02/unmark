#pragma once
// Semantic versions for unmark-setup (SemVer 2.0.0 precedence, no build metadata).
//
// Parsing is deliberately strict: the text becomes a directory name below
// %ProgramFiles%\Unmark and part of download URLs. Accepted: MAJOR.MINOR.PATCH with
// optional -PRERELEASE; ASCII digits, lower-case letters, '.' and '-' only (directory names
// are case-insensitive); no leading zeros; no pre-release identifier "partial" or "retired-*"
// (install root suffixes); every numeric core component <= 65535 (it must fit a VERSIONINFO
// FILEVERSION word); at most 64 characters in total.

#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace unmark::setup {

struct Version {
    std::uint32_t major = 0;
    std::uint32_t minor = 0;
    std::uint32_t patch = 0;
    std::vector<std::string> prerelease;  // dot-separated identifiers, empty for a release

    [[nodiscard]] std::string text() const;
    [[nodiscard]] std::wstring wtext() const;
    [[nodiscard]] bool is_prerelease() const noexcept { return !prerelease.empty(); }
    // Major.minor.patch equality (what a VERSIONINFO FILEVERSION can express).
    [[nodiscard]] bool same_core(const Version& other) const noexcept {
        return major == other.major && minor == other.minor && patch == other.patch;
    }
};

inline constexpr std::size_t k_max_version_length = 64;

[[nodiscard]] std::optional<Version> parse_version(std::string_view text);
[[nodiscard]] std::optional<Version> parse_version(std::wstring_view text);
// A release tag or a --version argument: one optional leading 'v'/'V', then a version.
[[nodiscard]] std::optional<Version> parse_version_arg(std::string_view text);
[[nodiscard]] std::optional<Version> parse_version_arg(std::wstring_view text);

// SemVer 2.0.0 precedence: numeric core, then a release ranks above its pre-releases;
// pre-release identifiers compare numerically when both are numeric, numeric ones rank
// below alphanumeric ones, and a longer identifier list wins when all shared ones are equal.
[[nodiscard]] std::strong_ordering compare(const Version& a, const Version& b) noexcept;
[[nodiscard]] inline bool operator==(const Version& a, const Version& b) noexcept { return compare(a, b) == 0; }
[[nodiscard]] inline std::strong_ordering operator<=>(const Version& a, const Version& b) noexcept {
    return compare(a, b);
}

// The version this binary was built as (UNMARK_VERSION_STRING).
[[nodiscard]] const Version& own_version();

}  // namespace unmark::setup
