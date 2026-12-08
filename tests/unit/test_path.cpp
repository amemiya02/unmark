#include <catch2/catch_test_macros.hpp>

#include <format>

#include "unmark/core/path.hpp"

using namespace unmark;

TEST_CASE("path::normalize produces the canonical display form", "[path]") {
    CHECK(path::normalize(L"c:/Program Files//App\\.\\bin\\..\\lib\\") == L"C:\\Program Files\\App\\lib");
    CHECK(path::normalize(L"\\\\?\\C:\\Windows\\System32") == L"C:\\Windows\\System32");
    CHECK(path::normalize(L"\\??\\C:\\Windows") == L"C:\\Windows");
    CHECK(path::normalize(L"\\\\?\\UNC\\server\\share\\dir") == L"\\\\server\\share\\dir");
    CHECK(path::normalize(L"\\\\server\\share\\..\\..\\x") == L"\\\\server\\share\\x");
    CHECK(path::normalize(L"C:") == L"C:");               // drive-relative: left alone
    CHECK(path::normalize(L"C:foo\\..\\bar") == L"C:foo\\..\\bar");
    CHECK_FALSE(path::is_absolute(path::normalize(L"C:foo")));
    CHECK(path::normalize(L"C:\\") == L"C:\\");
    CHECK(path::normalize(L"C:\\..\\..") == L"C:\\");
    CHECK(path::normalize(L"  d:\\data") == L"D:\\data");
    CHECK(path::normalize(L"C:\\dir\\a.txt ") == L"C:\\dir\\a.txt ");  // trailing space is part of the name
    CHECK(path::normalize(L"\\\\?\\Volume{1234}\\dir\\f") == L"\\\\?\\Volume{1234}\\dir\\f");
    CHECK(path::normalize(L"").empty());
}

TEST_CASE("path components and containment", "[path]") {
    CHECK(path::parent(L"C:\\A\\B.txt") == L"C:\\A");
    CHECK(path::parent(L"C:\\A") == L"C:\\");
    CHECK(path::parent(L"C:\\").empty());
    CHECK(path::parent(L"\\\\srv\\share").empty());
    CHECK(path::parent(L"\\\\srv\\share\\x") == L"\\\\srv\\share");
    CHECK(path::filename(L"C:\\A\\B.txt") == L"B.txt");
    CHECK(path::extension(L"C:\\A\\B.tar.gz") == L".gz");
    CHECK(path::extension(L"C:\\A\\.gitignore").empty());
    CHECK(path::join(L"C:\\A", L"b\\..\\c") == L"C:\\A\\c");
    CHECK(path::is_drive_root(L"D:\\"));
    CHECK(path::is_absolute(L"\\\\srv\\share"));
    CHECK_FALSE(path::is_absolute(L"rel\\x"));

    const auto parent = path::normalized_key(L"C:\\Program Files\\App");
    CHECK(path::is_under(path::normalized_key(L"c:\\program files\\app\\x.dll"), parent));
    CHECK_FALSE(path::is_under(path::normalized_key(L"C:\\Program Files\\App2\\x.dll"), parent));
    CHECK_FALSE(path::is_under(parent, parent));
    CHECK(path::is_under(parent, parent, /*allow_equal=*/true));
    CHECK(path::is_under(path::normalized_key(L"C:\\x"), path::normalized_key(L"C:\\")));
}

TEST_CASE("alternate data streams are split from the file path", "[path]") {
    auto s = path::split_stream(L"C:\\dir\\file.txt:Zone.Identifier:$DATA");
    CHECK(s.file == L"C:\\dir\\file.txt");
    REQUIRE(s.stream.has_value());
    CHECK(*s.stream == L"Zone.Identifier");

    s = path::split_stream(L"C:\\dir\\file.txt::$DATA");
    CHECK(s.file == L"C:\\dir\\file.txt");
    CHECK_FALSE(s.stream.has_value());

    s = path::split_stream(L"C:\\dir\\file.txt");
    CHECK_FALSE(s.stream.has_value());
}

TEST_CASE("extended-length prefixes", "[path]") {
    CHECK(path::to_extended(L"C:\\x") == L"\\\\?\\C:\\x");
    CHECK(path::to_extended(L"\\\\srv\\share\\x") == L"\\\\?\\UNC\\srv\\share\\x");
    CHECK(path::to_extended(L"\\\\?\\C:\\x") == L"\\\\?\\C:\\x");
}

TEST_CASE("regpath::normalize maps root aliases and kernel names", "[path][registry]") {
    CHECK(regpath::normalize(L"HKEY_LOCAL_MACHINE\\Software\\Vendor\\") == L"HKLM\\Software\\Vendor");
    CHECK(regpath::normalize(L"hkcu\\\\Software") == L"HKCU\\Software");
    CHECK(regpath::normalize(L"\\REGISTRY\\MACHINE\\SOFTWARE\\X") == L"HKLM\\SOFTWARE\\X");
    CHECK(regpath::normalize(L"\\REGISTRY\\USER\\S-1-5-21-1\\Software\\X") == L"HKU\\S-1-5-21-1\\Software\\X");
    CHECK(regpath::normalize(L"\\REGISTRY\\USER\\S-1-5-21-1_Classes\\CLSID\\{X}") ==
          L"HKU\\S-1-5-21-1\\Software\\Classes\\CLSID\\{X}");
    CHECK(regpath::normalize(L"HKLM\\Software\\A/B") == L"HKLM\\Software\\A/B");  // '/' is legal in key names

    // Kernel spelling of the current control set maps onto CurrentControlSet.
    const int current = regpath::current_control_set();
    const std::wstring kernel = std::format(L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet{:03}\\Services\\bam", current);
    CHECK(regpath::normalize(kernel) == L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam");
    const std::wstring other = std::format(L"HKLM\\SYSTEM\\ControlSet{:03}\\Services", current + 1);
    CHECK(regpath::normalize(other) == other);  // a non-current set stays distinct

    const auto split = regpath::split_root(L"HKLM\\SOFTWARE\\X");
    CHECK(split.root == L"HKLM");
    CHECK(split.subkey == L"SOFTWARE\\X");

    CHECK(regpath::resolve_user_aliases(L"HKCU\\Software\\X", L"S-1-5-21-9") == L"HKU\\S-1-5-21-9\\Software\\X");
    CHECK(regpath::resolve_user_aliases(L"HKCR\\.txt", L"S-1") == L"HKLM\\SOFTWARE\\Classes\\.txt");
    CHECK(regpath::is_wow64_path(L"HKLM\\SOFTWARE\\WOW6432Node\\Vendor"));
    CHECK_FALSE(regpath::is_wow64_path(L"HKLM\\SOFTWARE\\WOW6432NodeX"));
}
