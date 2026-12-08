#include <catch2/catch_test_macros.hpp>

#include "unmark/track/glob.hpp"

using unmark::track::GlobPattern;

TEST_CASE("single star stays inside one path segment", "[glob]") {
    const GlobPattern p(L"C:\\Users\\*\\NTUSER.DAT*");
    CHECK(p.matches(L"C:\\Users\\alice\\ntuser.dat"));
    CHECK(p.matches(L"C:\\Users\\alice\\NTUSER.DAT.LOG1"));
    CHECK_FALSE(p.matches(L"C:\\Users\\alice\\sub\\NTUSER.DAT"));
}

TEST_CASE("double star crosses segments and matches the directory itself", "[glob]") {
    const GlobPattern p(L"C:\\Windows\\Prefetch\\**");
    CHECK(p.matches(L"C:\\Windows\\Prefetch"));
    CHECK(p.matches(L"c:\\windows\\prefetch\\APP.EXE-1234.pf"));
    CHECK(p.matches(L"C:\\Windows\\Prefetch\\a\\b\\c"));
    CHECK_FALSE(p.matches(L"C:\\Windows\\PrefetchX\\a"));
    CHECK_FALSE(p.matches(L"C:\\Windows"));
}

TEST_CASE("double star may match zero segments", "[glob]") {
    const GlobPattern p(L"C:\\Data\\**\\cache2\\**");
    CHECK(p.matches(L"C:\\Data\\cache2\\x"));
    CHECK(p.matches(L"C:\\Data\\a\\b\\cache2\\x"));
    CHECK_FALSE(p.matches(L"C:\\Data\\a\\notcache2x\\y"));

    const GlobPattern leading(L"**\\Thumbs.db");
    CHECK(leading.matches(L"D:\\Pictures\\Thumbs.db"));
}

TEST_CASE("question mark matches one non-separator character", "[glob]") {
    const GlobPattern p(L"?:\\$Recycle.Bin\\**");
    CHECK(p.matches(L"D:\\$Recycle.Bin\\S-1-5-21\\$R1.txt"));
    CHECK_FALSE(p.matches(L"DD:\\$Recycle.Bin\\x"));
    CHECK_FALSE(GlobPattern(L"a?b").matches(L"a\\b"));
}

TEST_CASE("mixed wildcards backtrack correctly", "[glob]") {
    const GlobPattern p(L"C:\\Users\\*\\AppData\\Local\\Google\\Chrome\\User Data\\**\\*Cache*\\**");
    CHECK(p.matches(L"C:\\Users\\bob\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Code Cache\\js\\x"));
    CHECK(p.matches(L"C:\\Users\\bob\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache"));
    CHECK_FALSE(p.matches(L"C:\\Users\\bob\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Bookmarks"));
}

TEST_CASE("literal prefix is a sound pre-filter", "[glob]") {
    const GlobPattern p(L"C:\\Windows\\Prefetch\\**");
    CHECK(p.literal_prefix() == L"C:\\WINDOWS\\PREFETCH");
    CHECK(GlobPattern(L"?:\\x").literal_prefix().empty());
    CHECK(GlobPattern(L"C:\\exact.txt").matches(L"c:\\EXACT.TXT"));
    CHECK_FALSE(GlobPattern(L"").matches(L""));
}
