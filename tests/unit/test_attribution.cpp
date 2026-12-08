#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <algorithm>

#include "unmark/reconcile/attribution.hpp"
#include "unmark/snapshot/registry_classifier.hpp"

using namespace unmark;
using namespace unmark::reconcile;

namespace {
CorrelationContext context(bool etw = true) {
    CorrelationContext ctx;
    ctx.etw_active = etw;
    REQUIRE(ctx.add_location(L"C:\\Program Files\\Contoso\\Photo"));
    ctx.add_name_tokens(L"Contoso PhotoStudio Setup x64");
    ctx.created_dirs.insert(L"C:\\PROGRAMDATA\\CPS");
    ctx.created_file_keys.insert(L"C:\\PROGRAM FILES\\CONTOSO\\PHOTO\\UPDATER.EXE");
    return ctx;
}
Evidence ev(bool tracked, bool broker, bool other, std::uint32_t pid = 100) {
    Evidence e;
    e.tracked = tracked;
    e.broker = broker;
    e.other = other;
    e.other_image = L"OneDrive.exe";
    e.pids = {pid};
    return e;
}
}  // namespace

TEST_CASE("evidence records roles and writers without level fallbacks", "[attribution]") {
    AttributionIndex idx;
    idx.record_file(L"C:\\Program Files\\Contoso\\Photo\\app.exe", 50, Role::other, 5, L"C:\\x\\indexer.exe");
    idx.record_file(L"C:\\Program Files\\Contoso\\Photo\\app.exe", 100, Role::tracked, 10, L"setup.exe");
    idx.record_file(L"c:\\program files\\contoso\\photo\\APP.EXE", 100, Role::tracked, 20, L"setup.exe");
    const auto e = idx.file(L"C:\\Program Files\\Contoso\\Photo\\app.exe");
    REQUIRE(e);
    CHECK(e->tracked);
    CHECK(e->other);
    CHECK(e->other_image == L"indexer.exe");
    CHECK(e->pids.front() == 100);  // tracked writer listed first
    CHECK(e->events == 3);
    CHECK(e->first == 5);
    CHECK(e->last == 20);

    const std::wstring value = L"InstallDir";
    idx.record_registry(L"\\REGISTRY\\MACHINE\\SOFTWARE\\Contoso", &value, 100, Role::tracked, 1);
    idx.record_registry(L"\\REGISTRY\\MACHINE\\SOFTWARE\\Contoso", nullptr, 100, Role::tracked, 1);
    CHECK(idx.registry_value(L"HKLM\\SOFTWARE\\Contoso", L"InstallDir")->tracked);
    CHECK(idx.registry_key(L"HKLM\\SOFTWARE\\Contoso")->tracked);
    // A value never written by anyone has no evidence: the key's evidence is not inherited.
    CHECK_FALSE(idx.registry_value(L"HKLM\\SOFTWARE\\Contoso", L"").has_value());
    CHECK_FALSE(idx.registry_value(L"HKLM\\SOFTWARE\\Contoso", L"Teams").has_value());

    idx.alias_file(L"C:\\Program Files\\Contoso\\Photo\\app.exe", L"C:\\Program Files\\Contoso\\Photo\\app2.exe");
    CHECK(idx.file(L"C:\\Program Files\\Contoso\\Photo\\app2.exe")->tracked);
}

TEST_CASE("decision policy only includes what deletion is expected for", "[attribution][safety]") {
    const auto ctx = context();

    auto d = decide_file(ev(true, false, false), L"D:\\anywhere\\x.dll", ctx);
    CHECK(d.attribution == Attribution::process);
    CHECK(d.confidence == Confidence::high);
    CHECK_FALSE(d.excluded);
    CHECK(d.pid == 100u);

    // Tracked + unrelated writer: downgraded; included only inside the product footprint.
    d = decide_file(ev(true, false, true), L"C:\\Users\\a\\Desktop\\Budget.xlsx", ctx);
    CHECK(d.confidence == Confidence::medium);
    CHECK(d.excluded);
    d = decide_file(ev(true, false, true), L"C:\\Program Files\\Contoso\\Photo\\x.dat", ctx);
    CHECK_FALSE(d.excluded);

    d = decide_file(ev(false, true, false), L"C:\\Program Files\\Contoso\\Photo\\core.dll", ctx);
    CHECK(d.attribution == Attribution::broker);
    CHECK(d.confidence == Confidence::high);
    CHECK_FALSE(d.excluded);
    // A broker write outside the footprint (e.g. Windows Update via svchost) is excluded.
    d = decide_file(ev(false, true, false), L"C:\\Windows\\System32\\drivers\\x.sys", ctx);
    CHECK(d.excluded);

    d = decide_file(ev(false, false, true), L"C:\\Program Files\\Contoso\\Photo\\synced.txt", ctx);
    CHECK(d.attribution == Attribution::unattributed);
    CHECK(d.excluded);  // unrelated writer beats location
    CHECK(d.reason.find("OneDrive.exe") != std::string::npos);

    d = decide_file(std::nullopt, L"C:\\Program Files\\Contoso\\Photo\\res\\a.png", ctx);
    CHECK(d.attribution == Attribution::correlated);
    CHECK(d.confidence == Confidence::medium);
    CHECK_FALSE(d.excluded);
    d = decide_file(std::nullopt, L"C:\\ProgramData\\CPS\\cache.bin", ctx);
    CHECK_FALSE(d.excluded);  // inside a directory the installer created

    // Name tokens alone never auto-include.
    d = decide_file(std::nullopt, L"C:\\Users\\a\\AppData\\Roaming\\PhotoStudio\\settings.ini", ctx);
    CHECK(d.attribution == Attribution::correlated);
    CHECK(d.confidence == Confidence::low);
    CHECK(d.excluded);

    d = decide_file(std::nullopt, L"C:\\Users\\a\\Documents\\unrelated.docx", ctx);
    CHECK(d.attribution == Attribution::unattributed);
    CHECK(d.excluded);

    // Without tracing, the install footprint is the only signal and is trusted more.
    CHECK(decide_file(std::nullopt, L"C:\\Program Files\\Contoso\\Photo\\a.png", context(false)).confidence ==
          Confidence::high);
}

TEST_CASE("registry and system decisions", "[attribution]") {
    const auto ctx = context();
    const auto install_dir = snapshot::make_string_value(L"C:\\Program Files\\Contoso\\Photo", REG_SZ);
    auto d = decide_registry(std::nullopt, L"HKLM\\SOFTWARE\\Vendor\\Key", install_dir, ctx);
    CHECK(d.attribution == Attribution::correlated);
    CHECK_FALSE(d.excluded);
    d = decide_registry(std::nullopt, L"HKLM\\SOFTWARE\\PhotoStudio", std::nullopt, ctx);
    CHECK(d.excluded);  // token only
    // Another program's Run value: its own evidence is "other" -> excluded.
    d = decide_registry(ev(false, false, true), L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        snapshot::make_string_value(L"C:\\Users\\a\\AppData\\Local\\Teams\\Update.exe", REG_SZ), ctx);
    CHECK(d.excluded);

    const nlohmann::json service = {{"binaryPath", "\"C:\\Program Files\\Contoso\\Photo\\updater.exe\" --service"}};
    d = decide_system(SystemArtifactType::service, L"ContosoUpdate", service, std::nullopt, ctx);
    CHECK(d.attribution == Attribution::correlated);
    CHECK_FALSE(d.excluded);
    const nlohmann::json foreign = {{"binaryPath", "C:\\Windows\\System32\\svchost.exe -k netsvcs"}};
    CHECK(decide_system(SystemArtifactType::service, L"SomeService", foreign, std::nullopt, ctx).excluded);
    // Hostile, non-UTF-8 state never throws.
    const nlohmann::json odd = {{"name", std::string("bad\xED\xA0\x80")}};
    CHECK_NOTHROW(decide_system(SystemArtifactType::firewall_rule, L"x", odd, std::nullopt, ctx));
}

TEST_CASE("command lines and states yield referenced executables", "[attribution]") {
    CHECK(executable_from_command(L"\"C:\\Program Files\\A\\a.exe\" /S") == L"C:\\Program Files\\A\\a.exe");
    CHECK(executable_from_command(L"C:\\Program Files\\A\\a.exe /S") == L"C:\\Program Files\\A\\a.exe");
    CHECK(executable_from_command(L"C:\\tools\\run.cmd arg") == L"C:\\tools\\run.cmd");
    CHECK(executable_from_command(L"C:\\Program Files\\Contoso\\Photo") == L"C:\\Program Files\\Contoso\\Photo");
    CHECK(executable_from_command(L"  ").empty());

    const nlohmann::json task = {{"actions", {{{"path", "C:\\A\\task.exe"}, {"arguments", "-x"}}}}};
    CHECK(referenced_paths(task) == std::vector<std::wstring>{L"C:\\A\\task.exe"});
    const nlohmann::json rule = {{"applicationName", "C:\\A\\server.exe"}};
    CHECK(referenced_paths(rule) == std::vector<std::wstring>{L"C:\\A\\server.exe"});
    const nlohmann::json com = {{"values", {{"InprocServer32", {{"display", "C:\\A\\ext.dll"}}}}}};
    CHECK(referenced_paths(com) == std::vector<std::wstring>{L"C:\\A\\ext.dll"});
    const nlohmann::json driver = {{"binaryPath", "\\??\\C:\\A\\drv.sys"}};
    CHECK(referenced_paths(driver) == std::vector<std::wstring>{L"C:\\A\\drv.sys"});
    CHECK(referenced_paths(nlohmann::json::array()).empty());
}

TEST_CASE("install locations reject shared folders", "[attribution][safety]") {
    CorrelationContext ctx;
    ctx.add_name_tokens(L"Microsoft Visual C++ 2022 x64 Setup Software Inc");
    CHECK(std::find(ctx.tokens.begin(), ctx.tokens.end(), L"visual") != ctx.tokens.end());
    CHECK(std::find(ctx.tokens.begin(), ctx.tokens.end(), L"microsoft") == ctx.tokens.end());
    CHECK(std::find(ctx.tokens.begin(), ctx.tokens.end(), L"2022") == ctx.tokens.end());

    wchar_t windows[MAX_PATH] = {};
    ::GetWindowsDirectoryW(windows, MAX_PATH);
    const std::wstring drive(windows, 2);
    CHECK_FALSE(ctx.add_location(drive + L"\\"));
    CHECK_FALSE(ctx.add_location(drive + L"\\Program Files"));
    CHECK_FALSE(ctx.add_location(drive + L"\\Program Files\\Common Files"));
    CHECK_FALSE(ctx.add_location(drive + L"\\Users\\someone\\AppData\\Local\\Programs"));
    CHECK_FALSE(ctx.add_location(std::wstring(windows)));
    CHECK_FALSE(ctx.add_location(L"relative\\dir"));
    CHECK(ctx.location_keys.empty());
    CHECK(ctx.add_location(drive + L"\\Program Files\\Vendor"));
    CHECK(ctx.location_keys.size() == 1);
}
