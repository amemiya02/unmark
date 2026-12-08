#include <catch2/catch_test_macros.hpp>

#include "unmark/core/strings.hpp"

using namespace unmark;

TEST_CASE("WTF-8 conversion round-trips well-formed and ill-formed UTF-16", "[strings]") {
    SECTION("ASCII, BMP and supplementary characters") {
        const std::wstring wide = L"Program Files\\\u5b89\u88c5\\\U0001F600.txt";
        const auto utf8 = str::to_utf8(wide);
        CHECK(str::is_valid_utf8(utf8));
        CHECK(str::to_wide(utf8) == wide);
        CHECK(utf8 == "Program Files\\\xE5\xAE\x89\xE8\xA3\x85\\\xF0\x9F\x98\x80.txt");
    }
    SECTION("lone surrogates survive the round trip (NTFS allows them in names)") {
        std::wstring wide = L"a";
        wide.push_back(static_cast<wchar_t>(0xD800));
        wide += L"b";
        wide.push_back(static_cast<wchar_t>(0xDFFF));
        const auto utf8 = str::to_utf8(wide);
        CHECK_FALSE(str::is_valid_utf8(utf8));
        CHECK(str::to_wide(utf8) == wide);
    }
    SECTION("ill-formed UTF-8 becomes U+FFFD") {
        CHECK(str::to_wide("a\xFF" "b") == L"a\uFFFDb");
        CHECK(str::to_wide("\xC0\xAF") == L"\uFFFD\uFFFD");  // overlong '/'
        CHECK(str::to_wide("\xE5\xAE") == L"\uFFFD\uFFFD");  // truncated
    }
    SECTION("empty") {
        CHECK(str::to_utf8(L"").empty());
        CHECK(str::to_wide("").empty());
    }
}

TEST_CASE("Case-insensitive helpers use ordinal semantics", "[strings]") {
    CHECK(str::iequals(L"C:\\Program Files", L"c:\\PROGRAM FILES"));
    CHECK(str::iequals(L"\u00e9t\u00e9", L"\u00c9T\u00c9"));
    CHECK_FALSE(str::iequals(L"abc", L"abd"));
    CHECK(str::istarts_with(L"HKLM\\Software\\X", L"hklm\\software"));
    CHECK(str::iends_with(L"setup.EXE", L".exe"));
    CHECK(str::icontains(L"C:\\Users\\Alice\\AppData", L"appdata"));
    CHECK(str::to_upper(L"c:\\caf\u00e9") == L"C:\\CAF\u00c9");
    CHECK(str::to_lower(L"ABC") == L"abc");
    CHECK(str::iequals_ascii("Content-Length", "content-length"));
}

TEST_CASE("split keeps empty fields and trim removes whitespace", "[strings]") {
    const auto parts = str::split(std::wstring_view(L"a;;b;"), L';');
    REQUIRE(parts.size() == 4);
    CHECK(parts[0] == L"a");
    CHECK(parts[1].empty());
    CHECK(parts[2] == L"b");
    CHECK(parts[3].empty());
    CHECK(str::trim(std::wstring_view(L" \t x y \r\n")) == L"x y");
    CHECK(str::trim(std::string_view("  ")).empty());
}

TEST_CASE("hex and base64 codecs", "[strings]") {
    const std::vector<std::byte> data{std::byte{0x00}, std::byte{0xAB}, std::byte{0xFF}, std::byte{0x10}};
    CHECK(str::hex_encode(data) == "00abff10");
    CHECK(str::hex_decode("00ABff10") == data);
    CHECK_FALSE(str::hex_decode("0").has_value());
    CHECK_FALSE(str::hex_decode("zz").has_value());

    for (std::size_t n = 0; n < 8; ++n) {
        std::vector<std::byte> v(n);
        for (std::size_t i = 0; i < n; ++i) v[i] = static_cast<std::byte>(i * 37 + 1);
        const auto enc = str::base64_encode(v);
        CHECK(enc.size() % 4 == 0);
        CHECK(str::base64_decode(enc) == v);
    }
    CHECK(str::base64_encode(std::as_bytes(std::span<const char>("Man", 3))) == "TWFu");
    CHECK_FALSE(str::base64_decode("TW=u").has_value());
    CHECK_FALSE(str::base64_decode("TWF").has_value());
}

TEST_CASE("REG_MULTI_SZ helpers", "[strings]") {
    const std::wstring payload(L"one\0two\0\0", 9);
    const auto items = str::split_multi_sz(payload);
    REQUIRE(items.size() == 2);
    CHECK(items[0] == L"one");
    CHECK(items[1] == L"two");
    CHECK(str::join_multi_sz(items) == payload);
    CHECK(str::join_multi_sz(std::vector<std::wstring>{}) == std::wstring(L"\0\0", 2));
    CHECK(str::split_multi_sz(std::wstring(L"tail", 4)) == std::vector<std::wstring>{L"tail"});
}

TEST_CASE("name_tokens extracts distinct lowercase words", "[strings]") {
    const auto t = str::name_tokens(L"Contoso Photo-Editor 2.1 (x64) Contoso");
    REQUIRE(t.size() == 4);
    CHECK(t[0] == L"contoso");
    CHECK(t[1] == L"photo");
    CHECK(t[2] == L"editor");
    CHECK(t[3] == L"x64");  // stop-word filtering is the heuristic scanner's job
    CHECK(str::name_tokens(L"ab cd", 3).empty());
}
