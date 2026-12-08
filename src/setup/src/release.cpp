#include "release.hpp"

#include <nlohmann/json.hpp>

#include <format>

#include "unmark/core/strings.hpp"

namespace unmark::setup {

namespace {

bool is_hex(char c) noexcept { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
char lower(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }
bool is_space(char c) noexcept { return c == ' ' || c == '\t'; }

std::string_view trim_ws(std::string_view s) noexcept {
    while (!s.empty() && (is_space(s.front()) || s.front() == '\r')) s.remove_prefix(1);
    while (!s.empty() && (is_space(s.back()) || s.back() == '\r')) s.remove_suffix(1);
    return s;
}

bool is_dns_label(std::string_view label) noexcept {
    if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
    for (const char c : label) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

}  // namespace

std::string package_asset_name(const Version& v) { return std::format("unmark-{}-win-x64.zip", v.text()); }

std::string asset_url(const Version& v, std::string_view asset) {
    return std::format("https://github.com/{}/releases/download/v{}/{}", k_repository, v.text(), asset);
}

std::string latest_release_url() { return std::format("https://api.github.com/repos/{}/releases/latest", k_repository); }

Result<ReleaseInfo> parse_latest_release(std::string_view json) {
    const auto doc = nlohmann::json::parse(json.begin(), json.end(), nullptr, false);
    if (doc.is_discarded() || !doc.is_object()) {
        return fail(Errc::parse_error, "the release document is not a JSON object");
    }
    const auto flag = [&](const char* key) -> Result<bool> {
        const auto it = doc.find(key);
        if (it == doc.end() || it->is_null()) return false;
        if (!it->is_boolean()) return fail(Errc::parse_error, std::format("release.{}: expected a boolean", key));
        return it->get<bool>();
    };
    UM_TRY_ASSIGN(const bool draft, flag("draft"));
    UM_TRY_ASSIGN(const bool prerelease, flag("prerelease"));
    const auto tag = doc.find("tag_name");
    if (tag == doc.end() || !tag->is_string()) {
        return fail(Errc::parse_error, "release.tag_name: expected a string");
    }
    ReleaseInfo info;
    info.tag = tag->get<std::string>();
    if (draft || prerelease) {
        return fail(Errc::not_found, std::format("the latest release ({}) is a {}", info.tag, draft ? "draft" : "pre-release"));
    }
    const auto v = parse_version_arg(std::string_view(info.tag));
    if (!v) return fail(Errc::parse_error, "release tag is not a version: " + info.tag.substr(0, 80));
    info.version = *v;
    if (const auto url = doc.find("html_url"); url != doc.end() && url->is_string()) {
        const auto s = url->get<std::string>();
        const auto prefix = std::string(k_project_url) + "/";
        if (s.starts_with(prefix) && s.size() < 2048 && parse_https_url(s)) info.html_url = s;
    }
    return info;
}

Result<Checksums> parse_sha256sums(std::string_view text) {
    Checksums out;
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const auto nl = text.find('\n', pos);
        const auto raw = text.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        pos = nl == std::string_view::npos ? text.size() + 1 : nl + 1;
        ++line_no;
        const auto line = trim_ws(raw);
        if (line.empty()) continue;
        if (line_no > 10000) return fail(Errc::parse_error, "SHA256SUMS: too many lines");
        const auto bad = [&](std::string_view why) {
            return fail(Errc::parse_error, std::format("SHA256SUMS line {}: {}", line_no, why));
        };
        if (line.size() < 66) return bad("expected '<64 hex digits>  <file name>'");
        std::string digest;
        digest.reserve(64);
        for (std::size_t i = 0; i < 64; ++i) {
            if (!is_hex(line[i])) return bad("the digest is not 64 hexadecimal digits");
            digest.push_back(lower(line[i]));
        }
        std::string_view rest = line.substr(64);
        if (!is_space(rest.front())) return bad("the digest is not 64 hexadecimal digits");
        while (!rest.empty() && is_space(rest.front())) rest.remove_prefix(1);
        if (!rest.empty() && rest.front() == '*') rest.remove_prefix(1);  // binary mode marker
        if (rest.empty()) return bad("missing file name");
        for (const char c : rest) {
            if (c == '/' || c == '\\' || static_cast<unsigned char>(c) < 0x20) return bad("unexpected file name");
        }
        const std::string name(rest);
        if (out.contains(name)) return bad("duplicate entry for " + name);
        out.emplace(name, std::move(digest));
    }
    return out;
}

Result<std::string> checksum_for(const Checksums& sums, std::string_view name) {
    const auto it = sums.find(std::string(name));
    if (it == sums.end()) return fail(Errc::not_found, std::format("SHA256SUMS has no entry for {}", name));
    return it->second;
}

Result<HttpsUrl> parse_https_url(std::string_view url) {
    if (url.size() > 8192) return fail(Errc::invalid_argument, "URL too long");
    constexpr std::string_view scheme = "https://";
    if (url.size() < scheme.size() || !str::iequals_ascii(url.substr(0, scheme.size()), scheme)) {
        return fail(Errc::invalid_argument, "only https URLs are allowed");
    }
    std::string_view rest = url.substr(scheme.size());
    if (const auto hash = rest.find('#'); hash != std::string_view::npos) rest = rest.substr(0, hash);
    const auto end = rest.find_first_of("/?");
    std::string_view authority = rest.substr(0, end);
    std::string path(end == std::string_view::npos ? std::string_view("/") : rest.substr(end));
    if (path.front() == '?') path.insert(path.begin(), '/');
    if (authority.find('@') != std::string_view::npos) return fail(Errc::invalid_argument, "user info in URL");
    if (const auto colon = authority.find(':'); colon != std::string_view::npos) {
        if (authority.substr(colon + 1) != "443") return fail(Errc::invalid_argument, "only port 443 is allowed");
        authority = authority.substr(0, colon);
    }
    if (authority.empty() || authority.size() > 253) return fail(Errc::invalid_argument, "missing host");
    HttpsUrl out;
    for (const char c : authority) {
        const char l = lower(c);
        if (!((l >= 'a' && l <= 'z') || (l >= '0' && l <= '9') || l == '-' || l == '.')) {
            return fail(Errc::invalid_argument, "invalid host name");
        }
        out.host.push_back(l);
    }
    for (const char c : path) {
        if (static_cast<unsigned char>(c) <= 0x20 || static_cast<unsigned char>(c) >= 0x7F) {
            return fail(Errc::invalid_argument, "invalid character in URL path");
        }
    }
    out.path = std::move(path);
    return out;
}

bool is_allowed_host(std::string_view host) noexcept {
    std::string h;
    h.reserve(host.size());
    for (const char c : host) h.push_back(lower(c));
    if (h == "github.com" || h == "api.github.com") return true;
    constexpr std::string_view suffix = ".githubusercontent.com";
    if (h.size() <= suffix.size() || !std::string_view(h).ends_with(suffix)) return false;
    // Every label in front of the suffix must be a plain DNS label.
    std::string_view prefix = std::string_view(h).substr(0, h.size() - suffix.size());
    while (true) {
        const auto dot = prefix.find('.');
        if (!is_dns_label(prefix.substr(0, dot))) return false;
        if (dot == std::string_view::npos) return true;
        prefix.remove_prefix(dot + 1);
    }
}

Result<HttpsUrl> resolve_redirect(const HttpsUrl& from, std::string_view location) {
    location = trim_ws(location);
    Result<HttpsUrl> target = fail(Errc::invalid_argument, "unsupported redirect location");
    if (location.starts_with("//")) {
        target = parse_https_url("https:" + std::string(location));
    } else if (location.starts_with("/")) {
        target = parse_https_url("https://" + from.host + std::string(location));
    } else {
        target = parse_https_url(location);  // refuses http:// (no downgrade) and other schemes
    }
    if (!target) return target;
    if (!is_allowed_host(target->host)) {
        return fail(Errc::access_denied, "redirect to a host outside the allow-list: " + target->host);
    }
    return target;
}

}  // namespace unmark::setup
