// unmark-setup: pure logic (versions, release contract, checksums, redirects, paths).

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

#include "layout.hpp"
#include "platform.hpp"
#include "release.hpp"
#include "version.hpp"

using namespace unmark;
using namespace unmark::setup;

namespace {
Version v(std::string_view s) {
    const auto parsed = parse_version(s);
    REQUIRE(parsed);
    return *parsed;
}
}  // namespace

TEST_CASE("semantic versions are parsed strictly", "[setup][version]") {
    for (const char* ok : {"0.1.0", "1.2.3", "10.20.30", "65535.0.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7",
                           "1.0.0-x.7.z.92", "1.0.0-x-y-z.--", "2.0.0-rc.1"}) {
        INFO(ok);
        const auto p = parse_version(std::string_view(ok));
        REQUIRE(p);
        CHECK(p->text() == ok);
    }
    for (const char* bad : {"", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "v1.2.3", "1.2.3-", "1.2.3-01",
                            "1.2.3-a..b", "1.2.3-.a", "1.2.3-a.", "1.2.3+build", "1.2.3 ", " 1.2.3", "1.2.3\n", "-1.2.3",
                            "1.-2.3", "65536.0.0", "99999999999.0.0", "1.2.3-a b", "1.2.3-\xC3\xA4", "a.b.c", "1..3",
                            "1.2.3-../x", "..\\1.2.3", "1.2.3/..", "1.2.3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            // case-insensitive directory names and install-root suffixes
                            "1.0.0-RC.1", "1.0.0-Beta", "1.0.0-partial", "1.0.0-x.partial", "1.0.0-x.retired-abc"}) {
        INFO(bad);
        CHECK_FALSE(parse_version(std::string_view(bad)));
    }
    // Wide input: non-ASCII digits never pass.
    CHECK(parse_version(std::wstring_view(L"1.2.3")));
    CHECK_FALSE(parse_version(std::wstring_view(L"\xFF11.2.3")));
}

TEST_CASE("version arguments and tags accept one leading v", "[setup][version]") {
    CHECK(parse_version_arg(std::string_view("v0.2.0"))->text() == "0.2.0");
    CHECK(parse_version_arg(std::string_view("V0.2.0"))->text() == "0.2.0");
    CHECK(parse_version_arg(std::wstring_view(L"0.2.0-beta.1"))->text() == "0.2.0-beta.1");
    CHECK_FALSE(parse_version_arg(std::string_view("vv0.2.0")));
    CHECK_FALSE(parse_version_arg(std::string_view("v")));
    CHECK_FALSE(parse_version_arg(std::wstring_view(L"..\\..\\Windows")));
    CHECK_FALSE(parse_version_arg(std::wstring_view(L"0.2.0\\..\\x")));
    CHECK_FALSE(parse_version_arg(std::wstring_view(L"latest")));
    CHECK_FALSE(parse_version_arg(std::string_view("v1.0.0-RC1")));  // upper-case pre-release
}

TEST_CASE("version precedence follows SemVer 2.0.0", "[setup][version]") {
    // The ordering example of the SemVer specification, ascending.
    const std::vector<const char*> ordered = {"1.0.0-alpha",      "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
                                              "1.0.0-beta.2",     "1.0.0-beta.11", "1.0.0-rc.1",       "1.0.0",
                                              "1.0.1",            "1.1.0",         "2.0.0",            "10.0.0"};
    for (std::size_t i = 0; i + 1 < ordered.size(); ++i) {
        INFO(ordered[i] << " < " << ordered[i + 1]);
        CHECK(v(ordered[i]) < v(ordered[i + 1]));
        CHECK(v(ordered[i + 1]) > v(ordered[i]));
    }
    CHECK(v("1.2.3") == v("1.2.3"));
    CHECK(v("1.0.0-2") < v("1.0.0-10"));   // numeric identifiers compare numerically
    CHECK(v("1.0.0-99") < v("1.0.0-a"));   // numeric below alphanumeric
    CHECK(v("0.9.9") < v("0.10.0"));
    CHECK(v("1.0.0-rc.1").same_core(v("1.0.0")));
    CHECK(own_version().text() == UNMARK_VERSION_STRING);
}

TEST_CASE("release asset names and URLs", "[setup][release]") {
    CHECK(package_asset_name(v("0.1.0")) == "unmark-0.1.0-win-x64.zip");
    CHECK(asset_url(v("0.2.0"), "SHA256SUMS.txt") ==
          "https://github.com/amemiya02/unmark/releases/download/v0.2.0/SHA256SUMS.txt");
    CHECK(latest_release_url() == "https://api.github.com/repos/amemiya02/unmark/releases/latest");
}

TEST_CASE("SHA256SUMS parsing", "[setup][release]") {
    const std::string a(64, 'a');
    const std::string b = "0123456789ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef";
    SECTION("text and binary markers, CRLF, blank lines, whitespace, upper-case hex") {
        const auto sums = parse_sha256sums(a + "  unmark-0.2.0-win-x64.zip\r\n\r\n   \n" + b +
                                           " *unmark-0.2.0-win-x64-symbols.zip  \r\n");
        REQUIRE(sums);
        CHECK(sums->size() == 2);
        CHECK(checksum_for(*sums, "unmark-0.2.0-win-x64.zip").value() == a);
        CHECK(checksum_for(*sums, "unmark-0.2.0-win-x64-symbols.zip").value() ==
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    }
    SECTION("missing entries and case-sensitive names") {
        const auto sums = parse_sha256sums(a + "  unmark-0.2.0-win-x64.zip\n");
        REQUIRE(sums);
        const auto missing = checksum_for(*sums, "unmark-0.3.0-win-x64.zip");
        REQUIRE_FALSE(missing);
        CHECK(missing.error().code == Errc::not_found);
        CHECK_FALSE(checksum_for(*sums, "UNMARK-0.2.0-WIN-X64.ZIP"));
        CHECK(parse_sha256sums("")->empty());
    }
    SECTION("malformed input is refused") {
        for (const std::string bad : {a + "  x.zip\n" + a + " *x.zip\n",         // duplicate
                                      std::string(63, 'a') + "  x.zip",         // short digest
                                      std::string(65, 'a') + "  x.zip",         // long digest
                                      std::string(63, 'a') + "g  x.zip",        // not hex
                                      a,                                        // no name
                                      a + "  ",                                 // empty name
                                      a + "x.zip",                              // no separator
                                      a + "  dir/x.zip",                        // path
                                      a + "  ..\\x.zip",                        // path
                                      "SHA256 (x.zip) = " + a}) {               // BSD tag format
            INFO(bad);
            const auto r = parse_sha256sums(bad);
            REQUIRE_FALSE(r);
            CHECK(r.error().code == Errc::parse_error);
        }
    }
}

TEST_CASE("latest release document parsing", "[setup][release]") {
    const auto ok = parse_latest_release(
        R"({"tag_name":"v0.2.0","html_url":"https://github.com/amemiya02/unmark/releases/tag/v0.2.0","draft":false,"prerelease":false,"assets":[]})");
    REQUIRE(ok);
    CHECK(ok->version.text() == "0.2.0");
    CHECK(ok->tag == "v0.2.0");
    CHECK(ok->html_url == "https://github.com/amemiya02/unmark/releases/tag/v0.2.0");

    CHECK(parse_latest_release(R"({"tag_name":"0.3.1"})")->version.text() == "0.3.1");
    // Only links into the project are kept.
    CHECK(parse_latest_release(R"({"tag_name":"v1.0.0","html_url":"https://evil.example/x"})")->html_url.empty());

    const auto draft = parse_latest_release(R"({"tag_name":"v0.2.0","draft":true,"prerelease":false})");
    REQUIRE_FALSE(draft);
    CHECK(draft.error().code == Errc::not_found);
    const auto pre = parse_latest_release(R"({"tag_name":"v0.2.0-rc.1","draft":false,"prerelease":true})");
    REQUIRE_FALSE(pre);
    CHECK(pre.error().code == Errc::not_found);

    for (const char* bad : {"", "not json", "[]", "{", R"({"draft":false})", R"({"tag_name":5})",
                            R"({"tag_name":"latest"})", R"({"tag_name":"v0.2.0/../../x"})",
                            R"({"tag_name":"v0.2.0","draft":"no"})"}) {
        INFO(bad);
        const auto r = parse_latest_release(bad);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::parse_error);
    }
}

TEST_CASE("https URLs and the redirect host allow-list", "[setup][release][security]") {
    const auto u = parse_https_url("https://GitHub.com:443/amemiya02/unmark/releases?x=1#frag");
    REQUIRE(u);
    CHECK(u->host == "github.com");
    CHECK(u->path == "/amemiya02/unmark/releases?x=1");
    CHECK(parse_https_url("https://api.github.com")->path == "/");
    CHECK(parse_https_url("https://api.github.com?q")->path == "/?q");
    for (const char* bad : {"http://github.com/x", "ftp://github.com/x", "github.com/x", "https://", "https://:443/x",
                            "https://github.com:8443/x", "https://user@github.com/x", "https://github.com@evil.com/x",
                            "https://gith\xC3\xBC" "b.com/x", "https://[::1]/x", "https://github.com/a b",
                            "https://github.com/\x7F"}) {
        INFO(bad);
        CHECK_FALSE(parse_https_url(bad));
    }

    for (const char* ok : {"github.com", "api.github.com", "objects.githubusercontent.com",
                           "release-assets.githubusercontent.com", "GITHUB.COM", "a.b.githubusercontent.com"}) {
        INFO(ok);
        CHECK(is_allowed_host(ok));
    }
    for (const char* bad : {"", "githubusercontent.com", ".githubusercontent.com", "evilgithub.com", "github.com.evil.com",
                            "github.com.", "evil-githubusercontent.com", "x.githubusercontent.com.evil.com",
                            "-x.githubusercontent.com", "x..githubusercontent.com", "gist.github.io", "raw.github.com"}) {
        INFO(bad);
        CHECK_FALSE(is_allowed_host(bad));
    }

    const HttpsUrl from{"github.com", "/amemiya02/unmark/releases/download/v0.2.0/x.zip"};
    CHECK(resolve_redirect(from, "https://objects.githubusercontent.com/abc?sig=1")->text() ==
          "https://objects.githubusercontent.com/abc?sig=1");
    CHECK(resolve_redirect(from, "//release-assets.githubusercontent.com/y")->host == "release-assets.githubusercontent.com");
    CHECK(resolve_redirect(from, "/amemiya02/unmark/other")->text() == "https://github.com/amemiya02/unmark/other");
    CHECK_FALSE(resolve_redirect(from, "http://objects.githubusercontent.com/abc"));  // downgrade
    CHECK_FALSE(resolve_redirect(from, "https://evil.example/abc"));
    CHECK_FALSE(resolve_redirect(from, "//evil.example/abc"));
    CHECK_FALSE(resolve_redirect(from, "relative/path"));
    CHECK_FALSE(resolve_redirect(from, "javascript:alert(1)"));
    CHECK_FALSE(resolve_redirect(from, ""));
}

TEST_CASE("install paths and containment", "[setup][layout]") {
    const Layout layout{L"C:\\Program Files\\Unmark"};
    CHECK(layout.install_dir() == L"C:\\Program Files\\Unmark");
    CHECK(layout.staging_dir(v("0.2.0-rc.1")) == L"C:\\Program Files\\Unmark\\.staging-0.2.0-rc.1");
    CHECK(layout.legacy_version_dir(v("0.1.0")) == L"C:\\Program Files\\Unmark\\0.1.0");

    const std::wstring root = L"C:\\Program Files\\Unmark";
    CHECK(is_inside(L"C:\\Program Files\\Unmark\\0.1.0\\app\\Unmark.exe", root));
    CHECK(is_inside(L"c:\\program files\\UNMARK\\0.1.0", root));                     // case
    CHECK(is_inside(L"C:/Program Files/Unmark/0.1.0", root));                         // separators
    CHECK(is_inside(L"\\\\?\\C:\\Program Files\\Unmark\\0.1.0", root));               // extended form
    CHECK(is_inside(L"C:\\Program Files\\Unmark\\0.1.0", L"\\\\?\\C:\\Program Files\\Unmark\\"));
    CHECK(is_inside(L"C:\\Program Files\\Unmark\\0.1.0\\", L"C:\\Program Files\\Unmark\\"));  // trailing separators
    CHECK(is_inside(L"C:\\Program Files\\Unmark\\x\\..\\0.1.0", root));
    CHECK_FALSE(is_inside(root, root));
    CHECK(is_inside(root + L"\\", root, true));
    CHECK_FALSE(is_inside(L"C:\\Program Files\\UnmarkEvil\\x", root));                // prefix trick
    CHECK_FALSE(is_inside(L"C:\\Program Files\\Unmark\\..\\Evil\\x", root));           // traversal
    CHECK_FALSE(is_inside(L"C:\\Program Files\\Unmark\\0.1.0\\..\\..\\x", root));
    CHECK_FALSE(is_inside(L"D:\\Program Files\\Unmark\\0.1.0", root));
    CHECK_FALSE(is_inside(L"Program Files\\Unmark\\0.1.0", root));                     // relative
    CHECK_FALSE(is_inside(L"C:Unmark\\0.1.0", L"C:Unmark"));                           // drive-relative
    CHECK_FALSE(is_inside(L"\\\\server\\share\\Unmark\\0.1.0", root));

    CHECK(classify_root_entry(L"0.1.0").kind == EntryKind::version);
    CHECK(classify_root_entry(L".staging-0.2.0-rc.1").kind == EntryKind::staging);
    CHECK(classify_root_entry(L".staging-0.2.0-rc.1").version->text() == "0.2.0-rc.1");
    CHECK(classify_root_entry(L"0.2.0-rc.1.partial").kind == EntryKind::staging);
    CHECK(classify_root_entry(L"0.2.0-rc.1.partial").version->text() == "0.2.0-rc.1");
    CHECK(classify_root_entry(L"0.1.0.retired-0123456789abcdef").kind == EntryKind::retired);
    CHECK(classify_root_entry(L".backup-0123456789abcdef").kind == EntryKind::backup);
    CHECK(classify_root_entry(L".failed-0123456789abcdef").kind == EntryKind::backup);
    for (const wchar_t* other : {L"app", L"unmark-service.exe", L"logs", L"0.1", L"0.1.0.partial.x", L"x.partial",
                                 L".staging-", L".staging-notaversion", L".backup-", L".backup-XYZ", L".failed-",
                                 L"0.1.0.retired-", L"0.1.0.retired-XYZ", L"0.1.0.retired-../x", L"Unmark.lnk"}) {
        CHECK(classify_root_entry(other).kind == EntryKind::other);
    }
}

TEST_CASE("the Add/Remove Programs entry", "[setup][platform]") {
    UninstallEntry e;
    e.version = v("0.2.0");
    e.install_root = L"C:\\Program Files\\Unmark";
    e.version_dir = L"C:\\Program Files\\Unmark";
    e.estimated_size_kb = 1234;
    e.install_date = L"20261208";
    std::map<std::wstring, RegValueData> values;
    for (const auto& s : uninstall_entry_values(e)) values.emplace(s.name, s.data);
    CHECK(std::get<std::wstring>(values.at(L"DisplayName")) == L"Unmark");
    CHECK(std::get<std::wstring>(values.at(L"DisplayVersion")) == L"0.2.0");
    CHECK(std::get<std::wstring>(values.at(L"Publisher")) == L"Unmark");
    CHECK(std::get<std::wstring>(values.at(L"UninstallString")) ==
          L"\"C:\\Program Files\\Unmark\\unmark-setup.exe\" uninstall");
    CHECK(std::get<std::wstring>(values.at(L"QuietUninstallString")) ==
          L"\"C:\\Program Files\\Unmark\\unmark-setup.exe\" uninstall --quiet");
    CHECK(std::get<std::wstring>(values.at(L"DisplayIcon")) == L"C:\\Program Files\\Unmark\\app\\Unmark.exe,0");
    CHECK(std::get<std::wstring>(values.at(L"InstallLocation")) == L"C:\\Program Files\\Unmark");
    CHECK(std::get<std::wstring>(values.at(L"URLInfoAbout")) == L"https://github.com/amemiya02/unmark");
    CHECK(std::get<std::wstring>(values.at(L"HelpLink")) == L"https://github.com/amemiya02/unmark");
    CHECK(std::get<std::uint32_t>(values.at(L"NoModify")) == 1);
    CHECK(std::get<std::uint32_t>(values.at(L"NoRepair")) == 1);
    CHECK(std::get<std::uint32_t>(values.at(L"EstimatedSize")) == 1234);
}

TEST_CASE("command line quoting round-trips through CommandLineToArgvW rules", "[setup][platform]") {
    CHECK(quote_arg(L"install") == L"install");
    CHECK(quote_arg(L"") == L"\"\"");
    CHECK(quote_arg(L"a b") == L"\"a b\"");
    CHECK(quote_arg(L"a\"b") == L"\"a\\\"b\"");
    CHECK(quote_arg(L"C:\\Program Files\\Unmark\\") == L"\"C:\\Program Files\\Unmark\\\\\"");
    CHECK(quote_arg(L"C:\\x\\y") == L"C:\\x\\y");
    CHECK(quote_arg(L"a\\\\\"b") == L"\"a\\\\\\\\\\\"b\"");
}
