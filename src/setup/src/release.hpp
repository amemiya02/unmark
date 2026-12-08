#pragma once
// The GitHub release contract of unmark-setup: asset names and URLs, the "latest release"
// document, SHA256SUMS.txt and the HTTPS redirect policy. Pure functions (unit tested).

#include <cstdint>
#include <map>
#include <string>
#include <string_view>

#include "unmark/core/error.hpp"
#include "version.hpp"

namespace unmark::setup {

inline constexpr std::string_view k_repository = "amemiya02/unmark";
inline constexpr std::string_view k_project_url = "https://github.com/amemiya02/unmark";
inline constexpr std::string_view k_checksums_asset = "SHA256SUMS.txt";

// Size caps for everything downloaded.
inline constexpr std::uint64_t k_max_package_bytes = 512ull * 1024 * 1024;
inline constexpr std::uint64_t k_max_checksums_bytes = 64ull * 1024;
inline constexpr std::uint64_t k_max_release_json_bytes = 1024ull * 1024;

// "unmark-<ver>-win-x64.zip"
[[nodiscard]] std::string package_asset_name(const Version& v);
// "https://github.com/amemiya02/unmark/releases/download/v<ver>/<asset>"
[[nodiscard]] std::string asset_url(const Version& v, std::string_view asset);
// "https://api.github.com/repos/amemiya02/unmark/releases/latest"
[[nodiscard]] std::string latest_release_url();

struct ReleaseInfo {
    Version version;
    std::string tag;
    std::string html_url;  // empty unless it points into the project on github.com
};

// Parses the GitHub "latest release" document (tag_name, html_url, draft, prerelease).
// Drafts and pre-releases are refused with Errc::not_found, malformed documents and tags
// that are not versions with Errc::parse_error.
[[nodiscard]] Result<ReleaseInfo> parse_latest_release(std::string_view json);

// sha256sum output: "<64 hex>  <name>" or "<64 hex> *<name>" per line. CRLF, blank lines,
// surrounding whitespace and upper-case hex are accepted (hex is returned lower-case);
// malformed lines, names with path separators and duplicate names are errors.
using Checksums = std::map<std::string, std::string>;  // file name -> lower-case hex digest
[[nodiscard]] Result<Checksums> parse_sha256sums(std::string_view text);
// The digest listed for `name` (exact, case-sensitive match), or not_found.
[[nodiscard]] Result<std::string> checksum_for(const Checksums& sums, std::string_view name);

// ---- HTTPS URLs and redirects ------------------------------------------------------------------

struct HttpsUrl {
    std::string host;  // lower-case
    std::string path;  // "/..." including the query, without fragment
    [[nodiscard]] std::string text() const { return "https://" + host + path; }
};

// Accepts only "https://host[:443]/path?query#fragment": no user info, no other port, host
// made of ASCII letters, digits, '-' and '.', path of printable ASCII.
[[nodiscard]] Result<HttpsUrl> parse_https_url(std::string_view url);

// github.com, api.github.com and *.githubusercontent.com (case-insensitive, exact labels).
[[nodiscard]] bool is_allowed_host(std::string_view host) noexcept;

// Resolves a Location header against the current URL. Absolute https and scheme-relative
// ("//host/...") locations and absolute paths ("/...") are accepted; anything else (http
// downgrade, other schemes, relative paths) is refused, and so is a host outside the allow-list.
[[nodiscard]] Result<HttpsUrl> resolve_redirect(const HttpsUrl& from, std::string_view location);

}  // namespace unmark::setup
