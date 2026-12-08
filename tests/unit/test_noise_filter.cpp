#include <catch2/catch_test_macros.hpp>

#include "unmark/track/noise_filter.hpp"

using namespace unmark;
using namespace unmark::track;

namespace {

MacroMap fixed_macros() {
    return MacroMap{
        {L"SystemRoot", L"C:\\Windows"},
        {L"SystemDrive", L"C:"},
        {L"ProgramData", L"C:\\ProgramData"},
        {L"ProgramFiles", L"C:\\Program Files"},
        {L"ProgramFilesX86", L"C:\\Program Files (x86)"},
        {L"Users", L"C:\\Users"},
        {L"UserProfile", L"C:\\Users\\*"},
    };
}

NoiseFilter defaults() {
    auto f = NoiseFilter::with_defaults(fixed_macros());
    REQUIRE(f);
    return std::move(*f);
}

}  // namespace

TEST_CASE("default rules load and classify OS noise", "[noise]") {
    const auto f = defaults();
    CHECK(f.rule_count() > 80);

    CHECK(f.evaluate_file(L"C:\\Windows\\Prefetch\\SETUP.EXE-1A2B3C4D.pf").excluded);
    CHECK(f.evaluate_file(L"C:\\pagefile.sys").excluded);
    CHECK(f.evaluate_file(L"D:\\System Volume Information\\tracking.log").excluded);
    CHECK(f.evaluate_file(L"C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\x").excluded);
    CHECK(f.evaluate_file(L"C:\\Windows\\SoftwareDistribution\\Download\\abc").excluded);
    CHECK(f.evaluate_file(L"C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\f_0001")
              .excluded);
    CHECK(f.evaluate_file(L"C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_96.db")
              .excluded);
    CHECK(f.evaluate_file(L"C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Protect\\S-1-5-21\\key").excluded);
    CHECK(f.evaluate_file(L"C:\\ProgramData\\Unmark\\unmark.db").excluded);

    // Real install artifacts are kept.
    CHECK_FALSE(f.evaluate_file(L"C:\\Program Files\\Contoso\\app.exe").excluded);
    CHECK_FALSE(f.evaluate_file(L"C:\\Users\\alice\\AppData\\Roaming\\Contoso\\settings.json").excluded);
    CHECK_FALSE(f.evaluate_file(L"C:\\Windows\\System32\\Tasks\\ContosoUpdate").excluded);
    CHECK_FALSE(f.evaluate_file(L"C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Bookmarks")
                    .excluded);
}

TEST_CASE("registry noise rules apply to every user hive", "[noise][registry]") {
    const auto f = defaults();
    const auto bag = f.evaluate_registry(
        L"HKU\\S-1-5-21-1-2-3-1001\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU\\0");
    CHECK(bag.excluded);
    CHECK(bag.rule_id == "shell.bagmru-classes");
    CHECK(f.evaluate_registry(L"HKU\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
                              L"UserAssist\\{GUID}\\Count")
              .excluded);
    CHECK(f.evaluate_registry(L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings").excluded);
    CHECK(f.evaluate_registry(L"HKU\\S-1-5-18\\Software\\X").excluded);
    CHECK_FALSE(f.evaluate_registry(L"HKU\\S-1-5-21-1-2-3-1001\\Software\\Contoso").excluded);
    CHECK_FALSE(f.evaluate_registry(L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Contoso").excluded);
    CHECK_FALSE(f.evaluate_registry(L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\ContosoSvc").excluded);

    const std::wstring value = L"Contoso";
    CHECK_FALSE(f.evaluate_registry(L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", &value).excluded);
}

TEST_CASE("process noise rules match image names", "[noise]") {
    const auto f = defaults();
    CHECK(f.evaluate_process(L"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe").excluded);
    CHECK(f.evaluate_process(L"searchindexer.exe").excluded);
    CHECK_FALSE(f.evaluate_process(L"C:\\Users\\alice\\Downloads\\setup.exe").excluded);
    CHECK_FALSE(f.evaluate_process(L"C:\\Windows\\System32\\msiexec.exe").excluded);
}

TEST_CASE("include rules carve exceptions and ids override defaults", "[noise]") {
    auto f = defaults();
    REQUIRE(f.merge_json(R"({"version":1,"rules":[
        {"id":"keep.prefetch.probe","scope":"file","action":"include","pattern":"{SystemRoot}\\Prefetch\\KEEP.PF"},
        {"id":"wu.logs","scope":"file","pattern":"{SystemRoot}\\Logs\\**","enabled":false}
    ]})"));
    const auto keep = f.evaluate_file(L"C:\\Windows\\Prefetch\\keep.pf");
    CHECK_FALSE(keep.excluded);
    CHECK(keep.rule_id == "keep.prefetch.probe");
    CHECK(f.evaluate_file(L"C:\\Windows\\Prefetch\\other.pf").excluded);
    CHECK_FALSE(f.evaluate_file(L"C:\\Windows\\Logs\\CBS\\CBS.log").excluded);
}

TEST_CASE("HKCR patterns cover machine and per-user classes", "[noise][registry]") {
    auto f = NoiseFilter::from_json(
        R"({"version":1,"rules":[{"id":"t","scope":"registry","pattern":"HKCR\\Contoso.Doc\\**"}]})",
        fixed_macros());
    REQUIRE(f);
    CHECK(f->evaluate_registry(L"HKLM\\SOFTWARE\\Classes\\Contoso.Doc\\shell").excluded);
    CHECK(f->evaluate_registry(L"HKU\\S-1-5-21-9\\Software\\Classes\\Contoso.Doc").excluded);
    CHECK_FALSE(f->evaluate_registry(L"HKLM\\SOFTWARE\\Classes\\Other").excluded);
}

TEST_CASE("value-level registry rules", "[noise][registry]") {
    auto f = NoiseFilter::from_json(
        R"({"version":1,"rules":[{"id":"v","scope":"registry","pattern":"HKLM\\SOFTWARE\\Vendor\\LastRun"}]})",
        fixed_macros());
    REQUIRE(f);
    const std::wstring last_run = L"lastrun";
    const std::wstring other = L"InstallDir";
    CHECK(f->evaluate_registry(L"HKLM\\SOFTWARE\\Vendor", &last_run).excluded);
    CHECK_FALSE(f->evaluate_registry(L"HKLM\\SOFTWARE\\Vendor", &other).excluded);
}

TEST_CASE("malformed rule documents are rejected with precise errors", "[noise]") {
    const auto m = fixed_macros();
    CHECK(NoiseFilter::from_json("not json", m).error().code == Errc::parse_error);
    CHECK_FALSE(NoiseFilter::from_json(R"({"version":2,"rules":[]})", m));
    CHECK_FALSE(NoiseFilter::from_json(R"({"version":1,"rules":[{"id":"a","scope":"disk","pattern":"x"}]})", m));
    CHECK_FALSE(NoiseFilter::from_json(R"({"version":1,"rules":[{"id":"a","scope":"file","pattern":"{Nope}\\x"}]})", m));
    CHECK_FALSE(NoiseFilter::from_json(R"({"version":1,"rules":[{"id":"a","scope":"file"}]})", m));
    const auto dup = NoiseFilter::from_json(
        R"({"version":1,"rules":[{"id":"a","scope":"file","pattern":"x"},{"id":"a","scope":"file","pattern":"y"}]})",
        m);
    REQUIRE_FALSE(dup);
    CHECK(dup.error().message.find("duplicate") != std::string::npos);
    CHECK(NoiseFilter::from_json(R"({"version":1,"rules":[]})", m)->rule_count() == 0);
}

TEST_CASE("system_macros resolves real known folders", "[noise]") {
    const auto m = system_macros();
    CHECK_FALSE(m.at(L"SystemRoot").empty());
    CHECK(m.at(L"SystemDrive").size() == 2);
    CHECK(m.at(L"UserProfile").ends_with(L"\\*"));
}
