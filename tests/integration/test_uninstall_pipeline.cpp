#include <catch2/catch_test_macros.hpp>

#include <windows.h>
#include <sddl.h>

#include <algorithm>

#include <wil/resource.h>

#include "test_support.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/persist/migrations.hpp"
#include "unmark/persist/repositories.hpp"
#include "unmark/reconcile/tracking_session.hpp"
#include "unmark/snapshot/registry_classifier.hpp"
#include "unmark/uninstall/official_uninstaller.hpp"
#include "unmark/uninstall/pipeline.hpp"

using namespace unmark;
using namespace unmark::uninstall;

namespace {

db::Database open_db() {
    auto db = db::Database::open_memory();
    REQUIRE(db);
    REQUIRE(db::apply_embedded_migrations(*db));
    return std::move(*db);
}

std::shared_ptr<const track::NoiseFilter> noise() {
    auto f = track::NoiseFilter::with_defaults(track::system_macros());
    REQUIRE(f);
    return std::make_shared<track::NoiseFilter>(std::move(*f));
}

const PlanItem* find_item(const Plan& plan, PlanAction action, std::wstring_view target_suffix) {
    const auto it = std::find_if(plan.items.begin(), plan.items.end(), [&](const PlanItem& i) {
        return i.action == action && str::iends_with(i.target, target_suffix);
    });
    return it == plan.items.end() ? nullptr : &*it;
}

}  // namespace

TEST_CASE("track, plan, uninstall, restore and remove leftovers end to end", "[pipeline]") {
    test::TempDir sandbox;
    test::RegKeySandbox reg;
    const auto sid = security::current_user_sid();
    REQUIRE(sid);
    auto db = open_db();
    const auto filter = noise();

    const std::wstring root = path::normalize(sandbox.wstr());
    const std::wstring install_dir = root + L"\\Program Files\\Contoso\\Photo";
    const std::wstring appdata = root + L"\\AppData\\Roaming";
    std::filesystem::create_directories(appdata);
    reg.set_sz(L"ContosoShared", L"Theme", L"light");  // pre-existing value the install will modify
    const std::wstring hku_box = L"HKU\\" + *sid + L"\\" + reg.subkey();

    // ---- install, tracked ----
    reconcile::TrackingOptions topts;
    topts.display_name = L"Contoso Photo";
    topts.use_usn = false;
    topts.capture_etw = false;
    topts.scan_roots = {root};
    topts.registry_roots = {{reg.hkcu_path(), hku_box}};
    topts.system = snapshot::CollectorOptions{false, false, false, false, false, {}};
    topts.settle = std::chrono::milliseconds(0);
    auto tracking = reconcile::TrackingSession::begin(db, topts, filter);
    REQUIRE(tracking);
    test::write_text(install_dir + L"\\photo.exe", "MZ photo");
    test::write_text(install_dir + L"\\data\\config.json", "{\"theme\":\"dark\"}");
    test::write_text(install_dir + L"\\readme.txt", "Thanks for installing");
    reg.set_sz(L"Contoso\\Photo", L"InstallDir", install_dir);
    const std::wstring uninstall_key = L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\ContosoPhoto";
    reg.set_sz(uninstall_key, L"DisplayName", L"Contoso Photo");
    reg.set_sz(uninstall_key, L"Publisher", L"Contoso");
    reg.set_sz(uninstall_key, L"InstallLocation", install_dir);
    reg.set_sz(L"ContosoShared", L"Theme", L"dark");
    const auto session = (*tracking)->end();
    REQUIRE(session);
    CHECK(session->product_name == L"Contoso Photo");

    // ---- life after install: the user edits a file; the app writes a cache ----
    test::write_text(install_dir + L"\\readme.txt", "my own notes");
    test::write_text(appdata + L"\\ContosoPhoto\\cache.db", "cache");

    // ---- vault + pipeline ----
    vault::VaultConfig vcfg;
    vcfg.root = sandbox.path() / L"vault";
    auto vault = vault::Vault::open(db, vcfg);
    REQUIRE(vault);
    UninstallPipeline pipeline(db, **vault, filter, str::to_utf8(*sid));

    PlanOptions popts;
    popts.run_official_uninstaller = false;
    const auto planned = pipeline.create_plan(session->id, popts);
    REQUIRE(planned);
    const auto plan = plan_from_json(nlohmann::json::parse(planned->plan_json));
    REQUIRE(plan);

    const auto* exe = find_item(*plan, PlanAction::delete_file, L"\\photo.exe");
    const auto* config = find_item(*plan, PlanAction::delete_file, L"\\config.json");
    const auto* readme = find_item(*plan, PlanAction::delete_file, L"\\readme.txt");
    const auto* data_dir = find_item(*plan, PlanAction::delete_directory, L"\\Photo\\data");
    const auto* theme = find_item(*plan, PlanAction::restore_registry_value, L"\\ContosoShared\\Theme");
    const auto* contoso_key = find_item(*plan, PlanAction::delete_registry_key, L"\\Contoso");
    const auto* ms_key = find_item(*plan, PlanAction::delete_registry_key, L"\\Microsoft");
    REQUIRE(exe);
    REQUIRE(config);
    REQUIRE(readme);
    REQUIRE(data_dir);
    REQUIRE(theme);
    REQUIRE(contoso_key);
    REQUIRE(ms_key);
    CHECK(exe->default_selected);
    CHECK(exe->quarantine);
    // No Silent Destruction: the edited file needs explicit confirmation.
    CHECK(readme->has_flag("modified_since_install"));
    CHECK(readme->requires_confirmation);
    CHECK_FALSE(readme->default_selected);
    // Values under created keys have no items of their own (removed with the key).
    CHECK_FALSE(find_item(*plan, PlanAction::delete_registry_value, L"\\InstallDir"));
    // Without process tracing, a pre-existing value changed in a name-matched key is
    // low-confidence: restoring it needs confirmation.
    CHECK(theme->requires_confirmation);

    ExecuteOptions eopts;
    eopts.locking_apps = LockPolicy::never;
    eopts.leftover_file_roots = {appdata};
    eopts.leftover_registry_roots = {reg.hkcu_path()};
    eopts.confirmed = {theme->id, contoso_key->id, ms_key->id};
    for (const auto& i : plan->items) {
        if (i.requires_confirmation && i.id != readme->id && i.action == PlanAction::delete_directory) {
            eopts.confirmed.insert(i.id);  // created directories in the sandbox
        }
    }
    std::vector<int> stages;
    PipelineCallbacks callbacks;
    callbacks.progress = [&](const ProgressUpdate& u) { stages.push_back(u.stage); };
    std::atomic<bool> cancel{false};
    const auto run = pipeline.execute(planned->id, eopts, callbacks, cancel);
    REQUIRE(run);
    INFO(run->result_json);
    CHECK(run->state == db::RunState::completed);
    CHECK(std::find(stages.begin(), stages.end(), 3) != stages.end());

    CHECK_FALSE(std::filesystem::exists(install_dir + L"\\photo.exe"));
    CHECK_FALSE(std::filesystem::exists(install_dir + L"\\data"));
    CHECK(test::read_text(install_dir + L"\\readme.txt") == "my own notes");  // kept: user data
    CHECK(std::filesystem::exists(install_dir));                                 // not empty
    CHECK_FALSE(reg.key_exists(L"Contoso"));
    CHECK_FALSE(reg.key_exists(L"Microsoft"));
    CHECK(reg.get_sz(L"ContosoShared", L"Theme") == L"light");  // exact Before-State

    db::SessionRepository sessions(db);
    CHECK(sessions.get(session->id)->state == SessionState::partially_uninstalled);
    db::QuarantineRepository quarantine(db);
    db::QuarantineFilter qf;
    qf.run_id = run->id;
    CHECK(quarantine.count(qf).value() >= 5);
    db::AuditLog audit(db);
    CHECK(audit.verify()->valid);

    const auto result = nlohmann::json::parse(run->result_json);
    REQUIRE(result.contains("leftovers"));
    const auto& leftovers = result["leftovers"];
    const auto cache = std::find_if(leftovers.begin(), leftovers.end(), [](const nlohmann::json& f) {
        return f["path"].get<std::string>().ends_with("\\ContosoPhoto");
    });
    REQUIRE(cache != leftovers.end());
    CHECK((*cache)["confidence"] != "low");

    SECTION("1-click restore brings everything back") {
        const auto restored = pipeline.restore_run(run->id, false);
        REQUIRE(restored);
        for (const auto& r : *restored) {
            INFO(r.message);
            CHECK(r.outcome == "success");
        }
        CHECK(test::read_text(install_dir + L"\\photo.exe") == "MZ photo");
        CHECK(test::read_text(install_dir + L"\\data\\config.json") == "{\"theme\":\"dark\"}");
        CHECK(reg.get_sz(L"Contoso\\Photo", L"InstallDir") == install_dir);
        CHECK(reg.get_sz(uninstall_key, L"DisplayName") == L"Contoso Photo");
        CHECK(reg.get_sz(L"ContosoShared", L"Theme") == L"dark");  // the pre-uninstall state
        db::RunRepository runs(db);
        CHECK(runs.get(run->id)->state == db::RunState::rolled_back);
        CHECK(sessions.get(session->id)->state == SessionState::completed);
    }
    SECTION("reviewed leftovers are archived and removed") {
        auto finding = leftover_from_json(*cache);
        REQUIRE(finding);
        const auto removed = pipeline.remove_leftovers(session->id, {*finding}, run->id, eopts);
        REQUIRE(removed);
        REQUIRE(removed->size() == 1);
        INFO((*removed)[0].message);
        CHECK((*removed)[0].outcome == "success");
        CHECK_FALSE(std::filesystem::exists(appdata + L"\\ContosoPhoto"));
        // The same finding is refused against the default roots: the sandbox lies in the
        // shared Temp folder, never a leftover by itself.
        test::write_text(appdata + L"\\ContosoPhoto\\cache.db", "cache");
        const auto refused = pipeline.remove_leftovers(session->id, {*finding}, run->id);
        REQUIRE(refused);
        CHECK((*refused)[0].outcome == "failure");
        CHECK((*refused)[0].message.starts_with("refused"));
        CHECK(std::filesystem::exists(appdata + L"\\ContosoPhoto\\cache.db"));
    }
    SECTION("a run cannot be executed twice") {
        CHECK(pipeline.execute(planned->id, eopts, callbacks, cancel).error().code == Errc::conflict);
    }
}

TEST_CASE("execution re-validates state and edits PATH-like values token by token", "[pipeline][safety]") {
    test::TempDir sandbox;
    test::RegKeySandbox reg;
    auto db = open_db();
    const auto filter = noise();
    const auto sid = security::current_user_sid();
    REQUIRE(sid);

    InstallSession s;
    s.display_name = L"Probe";
    s.state = SessionState::completed;
    s.user_sid = *sid;
    db::SessionRepository sessions(db);
    REQUIRE(sessions.insert(s));

    const auto file = (sandbox / L"tool.dll").wstring();
    test::write_text(file, "original");
    const auto sha = crypto::sha256_hex("original").value();
    reg.set_sz(L"Env", L"Path", L"C:\\A;C:\\Installer\\bin;D:\\mine");
    reg.set_sz(L"Cfg", L"Mode", L"user-changed");

    nlohmann::json items = nlohmann::json::array();
    items.push_back({{"itemId", 1}, {"stage", 3}, {"category", "file"}, {"action", "delete_file"},
                     {"target", str::to_utf8(file)}, {"quarantine", true}, {"defaultSelected", true},
                     {"data", {{"path", str::to_utf8(file)}, {"sha256", sha}}}});
    items.push_back({{"itemId", 2}, {"stage", 3}, {"category", "environment"}, {"action", "remove_path_tokens"},
                     {"target", "Path"}, {"quarantine", true}, {"defaultSelected", true},
                     {"data", {{"key", str::to_utf8(reg.hkcu_path() + L"\\Env")}, {"value", "Path"},
                               {"before", "C:\\A"}, {"after", "C:\\A;C:\\Installer\\bin"}}}});
    const auto before_mode = snapshot::make_string_value(L"original", REG_SZ);
    const auto after_mode = snapshot::make_string_value(L"installer", REG_SZ);
    items.push_back({{"itemId", 3}, {"stage", 3}, {"category", "registry"}, {"action", "restore_registry_value"},
                     {"target", "Mode"}, {"quarantine", true}, {"defaultSelected", true},
                     {"data", {{"key", str::to_utf8(reg.hkcu_path() + L"\\Cfg")}, {"value", "Mode"},
                               {"before", {{"type", REG_SZ}, {"data", str::base64_encode(before_mode.data)}}},
                               {"after", {{"type", REG_SZ}, {"data", str::base64_encode(after_mode.data)}}}}}});
    db::UninstallRun run;
    run.session_id = s.id;
    run.plan_json = nlohmann::json{{"sessionId", s.id}, {"items", items}}.dump();
    db::RunRepository runs(db);
    REQUIRE(runs.insert(run));

    // The file changes after the plan was made.
    test::write_text(file, "self-updated");

    vault::VaultConfig vcfg;
    vcfg.root = sandbox.path() / L"vault";
    auto vault = vault::Vault::open(db, vcfg);
    REQUIRE(vault);
    UninstallPipeline pipeline(db, **vault, filter, "test");
    ExecuteOptions eopts;
    eopts.scan_leftovers = false;
    std::atomic<bool> cancel{false};
    const auto done = pipeline.execute(run.id, eopts, {}, cancel);
    REQUIRE(done);
    const auto results = nlohmann::json::parse(done->result_json)["results"];
    auto outcome = [&](int id) {
        for (const auto& r : results) {
            if (r["itemId"] == id) return r["outcome"].get<std::string>();
        }
        return std::string("missing");
    };
    CHECK(outcome(1) == "skipped");  // modified since the plan: never silently deleted
    CHECK(test::read_text(file) == "self-updated");
    CHECK(outcome(2) == "success");
    CHECK(reg.get_sz(L"Env", L"Path") == L"C:\\A;D:\\mine");  // user's token kept
    CHECK(outcome(3) == "skipped");  // changed by the user since the install: not overwritten
    CHECK(reg.get_sz(L"Cfg", L"Mode") == L"user-changed");
}

namespace {

struct Harness {
    test::TempDir sandbox;
    db::Database db = open_db();
    std::shared_ptr<const track::NoiseFilter> filter = noise();
    InstallSession session;
    std::unique_ptr<vault::Vault> vault;
    std::unique_ptr<UninstallPipeline> pipeline;

    Harness() {
        const auto sid = security::current_user_sid();
        REQUIRE(sid);
        session.display_name = L"Probe";
        session.product_name = L"Contoso Probe";
        session.state = SessionState::completed;
        session.user_sid = *sid;
        db::SessionRepository sessions(db);
        REQUIRE(sessions.insert(session));
        vault::VaultConfig vcfg;
        vcfg.root = sandbox.path() / L"vault";
        auto v = vault::Vault::open(db, vcfg);
        REQUIRE(v);
        vault = std::move(*v);
        pipeline = std::make_unique<UninstallPipeline>(db, *vault, filter, "test");
    }

    // Records `items` as a planned run and executes it; returns the run and its results.
    std::pair<db::UninstallRun, nlohmann::json> execute(const nlohmann::json& items, ExecuteOptions eopts) {
        db::UninstallRun run;
        run.session_id = session.id;
        run.plan_json = nlohmann::json{{"sessionId", session.id}, {"items", items}}.dump();
        db::RunRepository runs(db);
        REQUIRE(runs.insert(run));
        eopts.scan_leftovers = false;
        std::atomic<bool> cancel{false};
        const auto done = pipeline->execute(run.id, eopts, {}, cancel);
        REQUIRE(done);
        return {*done, nlohmann::json::parse(done->result_json)};
    }
};

std::string outcome_of(const nlohmann::json& result, int id) {
    for (const auto& r : result["results"]) {
        if (r["itemId"] == id) return r["outcome"].get<std::string>() + ": " + r["message"].get<std::string>();
    }
    return "missing";
}

nlohmann::json file_item(int id, const std::wstring& file, nlohmann::json data_extra = nlohmann::json::object()) {
    nlohmann::json data = {{"path", str::to_utf8(file)}};
    data.update(data_extra);
    return {{"itemId", id},     {"stage", 3},           {"category", "file"},     {"action", "delete_file"},
            {"target", str::to_utf8(file)}, {"quarantine", true}, {"defaultSelected", true}, {"data", data}};
}

nlohmann::json state_of(const std::wstring& file) {
    const auto st = fs::query_file_state(file, fs::QueryOptions{true});
    REQUIRE(st);
    return {{"sha256", *st->sha256}, {"size", st->size}, {"mtime", st->last_write_time}, {"fileId", st->file_id}};
}

bool pending_rename_mentions(const std::wstring& file) {
    HKEY key = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, KEY_READ,
                        &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD size = 0;
    bool found = false;
    if (::RegQueryValueExW(key, L"PendingFileRenameOperations", nullptr, nullptr, nullptr, &size) == ERROR_SUCCESS) {
        std::wstring data(size / sizeof(wchar_t) + 1, L'\0');
        if (::RegQueryValueExW(key, L"PendingFileRenameOperations", nullptr, nullptr,
                               reinterpret_cast<BYTE*>(data.data()), &size) == ERROR_SUCCESS) {
            found = str::icontains(data, L"\\??\\" + file);
        }
    }
    ::RegCloseKey(key);
    return found;
}

// A folder below ProgramData that only SYSTEM and Administrators can change (owner
// Administrators, protected DACL). Needs an elevated process.
class AdminOnlyDir {
public:
    AdminOnlyDir() {
        wchar_t data[MAX_PATH] = {};
        REQUIRE(::GetEnvironmentVariableW(L"ProgramData", data, MAX_PATH) > 0);
        path_ = path::normalize(std::wstring(data) + L"\\UnmarkTest-" + str::to_wide(new_uuid()));
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
                                                                       SDDL_REVISION_1, &sd, nullptr));
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        const BOOL made = ::CreateDirectoryW(path_.c_str(), &sa);
        ::LocalFree(sd);
        REQUIRE(made);
    }
    AdminOnlyDir(const AdminOnlyDir&) = delete;
    AdminOnlyDir& operator=(const AdminOnlyDir&) = delete;
    ~AdminOnlyDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
    // Creates `name` owned by Administrators.
    std::wstring file(const std::wstring& name, std::string_view content) const {
        const auto p = path_ + L"\\" + name;
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
                                                                       SDDL_REVISION_1, &sd, nullptr));
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        wil::unique_hfile h(::CreateFileW(p.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        ::LocalFree(sd);
        REQUIRE(h);
        DWORD written = 0;
        REQUIRE(::WriteFile(h.get(), content.data(), static_cast<DWORD>(content.size()), &written, nullptr));
        return p;
    }

private:
    std::wstring path_;
};

}  // namespace

TEST_CASE("files above the hash limit are compared by size and time before deletion", "[pipeline][safety]") {
    Harness h;
    const auto changed = (h.sandbox / L"big.bin").wstring();
    const auto unchanged = (h.sandbox / L"same.bin").wstring();
    test::write_text(changed, "original content");
    test::write_text(unchanged, "unchanged content");
    nlohmann::json items = nlohmann::json::array();
    items.push_back(file_item(1, changed, state_of(changed)));
    items.push_back(file_item(2, unchanged, state_of(unchanged)));
    test::write_text(changed, "rewritten by the application");  // after planning

    ExecuteOptions eopts;
    eopts.max_hash_bytes = 4;  // both files are "too large to hash"
    const auto [run, result] = h.execute(items, eopts);
    INFO(result.dump());
    CHECK(outcome_of(result, 1).starts_with("skipped"));
    CHECK(test::read_text(changed) == "rewritten by the application");
    CHECK(outcome_of(result, 2).starts_with("success"));
    CHECK_FALSE(std::filesystem::exists(unchanged));
}

TEST_CASE("a confirmation covers only the state the user reviewed", "[pipeline][safety]") {
    Harness h;
    test::RegKeySandbox reg;
    const auto unflagged = (h.sandbox / L"tool.dll").wstring();
    const auto reviewed = (h.sandbox / L"notes.txt").wstring();
    const auto changed_again = (h.sandbox / L"journal.txt").wstring();
    const auto large = (h.sandbox / L"large.bin").wstring();
    test::write_text(unflagged, "installed");
    test::write_text(reviewed, "installed");
    test::write_text(changed_again, "installed");
    test::write_text(large, "installed");
    const auto installed = state_of(unflagged);

    nlohmann::json items = nlohmann::json::array();
    // 1: unmodified at planning, modified afterwards; confirmed anyway.
    items.push_back(file_item(1, unflagged, {{"sha256", installed["sha256"]}}));
    // 2 and 3: modified since the install, reviewed and confirmed in the state planned.
    test::write_text(reviewed, "user edit");
    test::write_text(changed_again, "user edit");
    for (const auto& [id, file] : {std::pair{2, reviewed}, std::pair{3, changed_again}}) {
        auto item = file_item(id, file, {{"sha256", installed["sha256"]}, {"planned", state_of(file)}});
        item["flags"] = nlohmann::json::array({"modified_since_install", "user_data"});
        item["requiresConfirmation"] = true;
        item["defaultSelected"] = false;
        items.push_back(item);
    }
    // 4: a value the install wrote and someone deleted since: not re-created unconfirmed.
    const auto before = snapshot::make_string_value(L"original", REG_SZ);
    const auto after = snapshot::make_string_value(L"installer", REG_SZ);
    items.push_back({{"itemId", 4}, {"stage", 3}, {"category", "registry"}, {"action", "restore_registry_value"},
                     {"target", "Mode"}, {"quarantine", true}, {"defaultSelected", true},
                     {"data", {{"key", str::to_utf8(reg.hkcu_path() + L"\\Cfg")}, {"value", "Mode"},
                               {"before", {{"type", REG_SZ}, {"data", str::base64_encode(before.data)}}},
                               {"after", {{"type", REG_SZ}, {"data", str::base64_encode(after.data)}}}}}});
    // 5: cannot be archived, unchanged, not confirmed.
    auto big = file_item(5, large, state_of(large));
    big["quarantine"] = false;
    items.push_back(big);

    test::write_text(unflagged, "self-updated");
    test::write_text(changed_again, "edited again after the review");

    ExecuteOptions eopts;
    eopts.confirmed = {1, 2, 3};
    const auto [run, result] = h.execute(items, eopts);
    INFO(result.dump());
    CHECK(outcome_of(result, 1).starts_with("skipped"));
    CHECK(test::read_text(unflagged) == "self-updated");
    CHECK(outcome_of(result, 2).starts_with("success"));
    CHECK_FALSE(std::filesystem::exists(reviewed));
    CHECK(outcome_of(result, 3).starts_with("skipped"));
    CHECK(test::read_text(changed_again) == "edited again after the review");
    CHECK(outcome_of(result, 4).starts_with("skipped"));
    CHECK_FALSE(reg.get_sz(L"Cfg", L"Mode"));
    CHECK(outcome_of(result, 5).starts_with("skipped"));
    CHECK(std::filesystem::exists(large));
}

TEST_CASE("rename_back moves content only into a verified original folder", "[pipeline][reparse][safety]") {
    Harness h;
    const auto root = h.sandbox.wstr();
    std::filesystem::create_directories(root + L"\\victim");
    std::filesystem::create_directories(root + L"\\orig2");
    test::write_text(root + L"\\moved\\data.txt", "pre-existing content");
    test::write_text(root + L"\\moved2\\b.txt", "second");
    test::write_text(root + L"\\moved3\\c.txt", "third");
    // The original folder of data.txt was swapped for a junction to another folder.
    REQUIRE(fs::create_junction(root + L"\\orig", root + L"\\victim"));

    auto rename_item = [&](int id, const std::wstring& from, const std::wstring& to, nlohmann::json planned) {
        return nlohmann::json{{"itemId", id},
                              {"stage", 3},
                              {"category", "file"},
                              {"action", "rename_back"},
                              {"target", str::to_utf8(from)},
                              {"requiresConfirmation", true},
                              {"defaultSelected", false},
                              {"data", {{"path", str::to_utf8(from)}, {"renamedFrom", str::to_utf8(to)}, {"planned", planned}}}};
    };
    nlohmann::json items = nlohmann::json::array();
    items.push_back(rename_item(1, root + L"\\moved\\data.txt", root + L"\\orig\\data.txt",
                                state_of(root + L"\\moved\\data.txt")));
    items.push_back(rename_item(2, root + L"\\moved2\\b.txt", root + L"\\orig2\\b.txt",
                                state_of(root + L"\\moved2\\b.txt")));
    auto other = state_of(root + L"\\moved2\\b.txt");  // a different file's identity
    items.push_back(rename_item(3, root + L"\\moved3\\c.txt", root + L"\\orig2\\c.txt", other));

    ExecuteOptions eopts;
    eopts.confirmed = {1, 2, 3};
    const auto [run, result] = h.execute(items, eopts);
    INFO(result.dump());
    CHECK(outcome_of(result, 1).starts_with("failure"));
    CHECK(test::read_text(root + L"\\moved\\data.txt") == "pre-existing content");
    CHECK_FALSE(std::filesystem::exists(root + L"\\victim\\data.txt"));
    CHECK(outcome_of(result, 2).starts_with("success"));
    CHECK(test::read_text(root + L"\\orig2\\b.txt") == "second");
    CHECK(outcome_of(result, 3).starts_with("skipped"));
    CHECK(std::filesystem::exists(root + L"\\moved3\\c.txt"));
}

TEST_CASE("remove_leftovers re-validates every finding", "[pipeline][leftovers][safety]") {
    Harness h;
    test::RegKeySandbox reg;
    const auto appdata = h.sandbox.wstr() + L"\\AppData\\Roaming";
    test::write_text(appdata + L"\\ContosoProbe\\cache.db", "cache");
    test::write_text(appdata + L"\\Microsoft\\shared.dat", "shared");
    test::write_text(h.sandbox.wstr() + L"\\Outside\\ContosoProbe\\data.txt", "not a leftover root");
    reg.set_sz(L"ContosoProbe", L"Seen", L"1");
    reg.set_sz(L"Microsoft", L"Shared", L"1");

    ExecuteOptions eopts;
    eopts.leftover_file_roots = {appdata};
    eopts.leftover_registry_roots = {reg.hkcu_path()};
    auto finding = [](std::int64_t id, std::wstring p, LeftoverKind kind) {
        LeftoverFinding f;
        f.id = id;
        f.path = std::move(p);
        f.kind = kind;
        return f;
    };
    const std::vector<LeftoverFinding> findings{
        finding(1, h.sandbox.wstr() + L"\\Outside\\ContosoProbe", LeftoverKind::directory),
        finding(2, appdata, LeftoverKind::directory),
        finding(3, appdata + L"\\Microsoft", LeftoverKind::directory),
        finding(4, reg.hkcu_path() + L"\\Microsoft", LeftoverKind::registry_key),
        finding(5, reg.hkcu_path(), LeftoverKind::registry_key),
        finding(6, L"HKCU\\Software\\UnmarkTests\\not-this-sandbox", LeftoverKind::registry_key),
        finding(7, appdata + L"\\ContosoProbe", LeftoverKind::directory),
        finding(8, reg.hkcu_path() + L"\\ContosoProbe", LeftoverKind::registry_key),
    };
    const auto removed = h.pipeline->remove_leftovers(h.session.id, findings, std::nullopt, eopts);
    REQUIRE(removed);
    REQUIRE(removed->size() == findings.size());
    for (std::size_t i = 0; i < 6; ++i) {
        INFO("finding " << i + 1 << ": " << (*removed)[i].message);
        CHECK((*removed)[i].outcome == "failure");
        CHECK((*removed)[i].message.starts_with("refused"));
    }
    CHECK(std::filesystem::exists(h.sandbox.wstr() + L"\\Outside\\ContosoProbe\\data.txt"));
    CHECK(std::filesystem::exists(appdata + L"\\Microsoft\\shared.dat"));
    CHECK(reg.key_exists(L"Microsoft"));
    INFO((*removed)[6].message);
    CHECK((*removed)[6].outcome == "success");
    CHECK_FALSE(std::filesystem::exists(appdata + L"\\ContosoProbe"));
    INFO((*removed)[7].message);
    CHECK((*removed)[7].outcome == "success");
    CHECK_FALSE(reg.key_exists(L"ContosoProbe"));

    // A protected key is refused even below an explicitly configured root.
    ExecuteOptions system_roots;
    system_roots.leftover_registry_roots = {L"HKLM\\SYSTEM\\CurrentControlSet\\Services"};
    const auto protected_key = h.pipeline->remove_leftovers(
        h.session.id,
        {finding(9, L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\UnmarkNoSuchService", LeftoverKind::registry_key)},
        std::nullopt, system_roots);
    REQUIRE(protected_key);
    CHECK((*protected_key)[0].message == "refused: a protected registry key");
}

TEST_CASE("in-use files a standard user could redirect are not scheduled for deletion at restart",
          "[pipeline][safety]") {
    Harness h;  // the sandbox lies in the current user's %TEMP%
    const auto file = path::normalize((h.sandbox / L"busy.dll").wstring());
    test::write_text(file, "in use");
    nlohmann::json items = nlohmann::json::array();
    items.push_back(file_item(1, file, state_of(file)));
    HANDLE busy = ::CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    REQUIRE(busy != INVALID_HANDLE_VALUE);
    auto close = wil::scope_exit([&] { ::CloseHandle(busy); });

    ExecuteOptions eopts;
    eopts.locking_apps = LockPolicy::never;
    const auto [run, result] = h.execute(items, eopts);
    INFO(result.dump());
    // Refused before anything is registered (so this holds without elevation, too).
    CHECK(outcome_of(result, 1).starts_with("failure: in use; cannot be scheduled safely for deletion at restart; "
                                            "left in place"));
    CHECK(result["rebootDeletes"].empty());
    CHECK_FALSE(result["rebootRequired"].get<bool>());
    CHECK_FALSE(pending_rename_mentions(file));
    close.reset();
    CHECK(test::read_text(file) == "in use");
}

TEST_CASE("a cancelled run whose only change was a queued reboot deletion changed nothing", "[pipeline]") {
    Harness h;
    const auto busy_file = path::normalize((h.sandbox / L"busy.dll").wstring());
    test::write_text(busy_file, "in use");
    nlohmann::json items = nlohmann::json::array();
    items.push_back(file_item(1, busy_file, state_of(busy_file)));
    items.push_back(file_item(2, (h.sandbox / L"never-reached.dll").wstring()));
    HANDLE busy = ::CreateFileW(busy_file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    REQUIRE(busy != INVALID_HANDLE_VALUE);
    auto close = wil::scope_exit([&] { ::CloseHandle(busy); });

    db::UninstallRun run;
    run.session_id = h.session.id;
    run.plan_json = nlohmann::json{{"sessionId", h.session.id}, {"items", items}}.dump();
    db::RunRepository runs(h.db);
    REQUIRE(runs.insert(run));
    ExecuteOptions eopts;
    eopts.locking_apps = LockPolicy::never;
    eopts.scan_leftovers = false;
    std::atomic<bool> cancel{false};
    PipelineCallbacks callbacks;
    // Cancelled while item 1 runs: it is queued for stage 4, which then never runs.
    callbacks.progress = [&](const ProgressUpdate& u) {
        if (u.stage == 3) cancel = true;
    };
    const auto done = h.pipeline->execute(run.id, eopts, callbacks, cancel);
    REQUIRE(done);
    const auto result = nlohmann::json::parse(done->result_json);
    INFO(result.dump());
    CHECK(done->state == db::RunState::cancelled);
    CHECK(outcome_of(result, 1).starts_with("skipped"));
    db::SessionRepository sessions(h.db);
    CHECK(sessions.get(h.session.id)->state == SessionState::completed);
    close.reset();
    CHECK(test::read_text(busy_file) == "in use");
}

TEST_CASE("a run with deletions nobody archived is never marked rolled back", "[pipeline][safety]") {
    Harness h;
    const auto archived = (h.sandbox / L"small.dll").wstring();
    const auto large = (h.sandbox / L"large.bin").wstring();
    test::write_text(archived, "small");
    test::write_text(large, "too large to archive");
    nlohmann::json items = nlohmann::json::array();
    items.push_back(file_item(1, archived, state_of(archived)));
    auto big = file_item(2, large, state_of(large));
    big["quarantine"] = false;  // above the vault limit at planning
    items.push_back(big);

    ExecuteOptions eopts;
    eopts.confirmed = {2};  // "delete it without a backup"
    const auto [run, result] = h.execute(items, eopts);
    INFO(result.dump());
    REQUIRE(outcome_of(result, 1).starts_with("success"));
    REQUIRE(outcome_of(result, 2).starts_with("success"));
    CHECK_FALSE(std::filesystem::exists(large));

    const auto restored = h.pipeline->restore_run(run.id, false);
    REQUIRE(restored);
    CHECK(test::read_text(archived) == "small");
    const auto note = std::find_if(restored->begin(), restored->end(), [](const RestoreResult& r) { return r.entry_id == 0; });
    REQUIRE(note != restored->end());
    CHECK(note->message.find("without an archive") != std::string::npos);
    db::RunRepository runs(h.db);
    CHECK(runs.get(run.id)->state != db::RunState::rolled_back);
}

TEST_CASE("restores put base files back before their alternate streams", "[pipeline][vault]") {
    Harness h;
    const auto file = (h.sandbox / L"doc.txt").wstring();
    test::write_text(file, "base content");
    test::write_text(file + L":meta", "stream content");
    // Archived base first, stream second (as leftover removal does): newest first alone
    // would restore the stream before its base.
    vault::StoreOptions o;
    o.session_id = h.session.id;
    const auto base = h.vault->store_file(file, o);
    const auto stream = h.vault->store_file(file + L":meta", o);
    REQUIRE(base);
    REQUIRE(stream);
    REQUIRE(stream->id > base->id);
    REQUIRE(::DeleteFileW(file.c_str()));

    const auto restored = h.pipeline->restore_entries({*stream, *base}, false);
    REQUIRE(restored);
    REQUIRE(restored->size() == 2);
    CHECK((*restored)[0].entry_id == base->id);
    for (const auto& r : *restored) {
        INFO(r.message);
        CHECK(r.outcome == "success");
    }
    CHECK(test::read_text(file) == "base content");
    CHECK(test::read_text(file + L":meta") == "stream content");
}

TEST_CASE("restore_run cancels the reboot deletions it registered", "[pipeline][admin]") {
    UNMARK_REQUIRE_ELEVATION();
    Harness h;
    // Only a folder no standard user can change is scheduled for deletion at restart.
    AdminOnlyDir admin;
    const auto file = admin.file(L"busy.dll", "in use");
    nlohmann::json items = nlohmann::json::array();
    items.push_back(file_item(1, file, state_of(file)));
    // Held open without delete sharing: it can only be deleted at reboot.
    HANDLE busy = ::CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    REQUIRE(busy != INVALID_HANDLE_VALUE);
    auto close = wil::scope_exit([&] { ::CloseHandle(busy); });

    ExecuteOptions eopts;
    eopts.locking_apps = LockPolicy::never;
    const auto [run, result] = h.execute(items, eopts);
    INFO(result.dump());
    REQUIRE(outcome_of(result, 1).starts_with("scheduled_reboot"));
    CHECK(result["rebootDeletes"].size() == 1);
    CHECK(pending_rename_mentions(file));

    const auto restored = h.pipeline->restore_run(run.id, false);
    REQUIRE(restored);
    for (const auto& r : *restored) {
        INFO(r.message);
        CHECK(r.outcome == "success");
    }
    CHECK_FALSE(pending_rename_mentions(file));
    CHECK(test::read_text(file) == "in use");
}

TEST_CASE("user-writable uninstallers never run as SYSTEM", "[pipeline][uninstaller][safety]") {
    test::TempDir dir;
    const auto exe = (dir / L"Vendor\\App\\uninst.exe").wstring();
    test::write_text(exe, "MZ");
    InstallSession s;
    s.uninstall_key_path = L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Probe";
    UninstallCommand cmd;
    cmd.executable = exe;
    cmd.quiet = true;
    // Owned by (and writable for) the current user, as is every folder above it up to %TEMP%.
    CHECK(is_user_writable_path(exe));
    CHECK(choose_run_as(s, cmd, /*as_system=*/true) == RunAs::interactive_user);
    CHECK(choose_run_as(s, cmd, /*as_system=*/false) == RunAs::current_context);

    wchar_t system[MAX_PATH] = {};
    REQUIRE(::GetSystemDirectoryW(system, MAX_PATH) > 0);
    cmd.executable = std::wstring(system) + L"\\msiexec.exe";
    cmd.is_msi = true;
    CHECK_FALSE(is_user_writable_path(cmd.executable));
    CHECK(choose_run_as(s, cmd, /*as_system=*/true) == RunAs::current_context);
    cmd.quiet = false;  // a UI uninstaller always runs on the user's desktop
    CHECK(choose_run_as(s, cmd, /*as_system=*/true) == RunAs::interactive_user);
}

TEST_CASE("uninstall command arguments are judged before running as SYSTEM", "[pipeline][uninstaller][safety]") {
    test::TempDir dir;  // owned by (and writable for) the current user
    const auto dll = (dir / L"X\\u.dll").wstring();
    const auto bat = (dir / L"u.bat").wstring();
    const auto ps1 = (dir / L"u.ps1").wstring();
    test::write_text(dll, "MZ");
    test::write_text(bat, "@echo off");
    test::write_text(ps1, "exit 0");
    wchar_t system_dir[MAX_PATH] = {};
    REQUIRE(::GetSystemDirectoryW(system_dir, MAX_PATH) > 0);
    const std::wstring sys(system_dir);
    InstallSession s;
    s.uninstall_key_path = L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Probe";
    auto command = [&](const std::wstring& exe, const std::wstring& args) {
        UninstallCommand c;
        c.executable = exe;
        c.arguments = args;
        c.quiet = true;
        return c;
    };
    const std::wstring guid = L"{01234567-89AB-CDEF-0123-456789ABCDEF}";

    SECTION("user-writable code behind a system binary is refused") {
        const std::vector<UninstallCommand> unsafe{
            command(sys + L"\\rundll32.exe", L"\"" + dll + L"\",Run"),
            command(sys + L"\\rundll32.exe", dll + L",Run /S"),
            command(sys + L"\\regsvr32.exe", L"/u /s \"" + dll + L"\""),
            command(sys + L"\\cmd.exe", L"/c \"" + bat + L"\""),
            command(sys + L"\\cmd.exe", L"/c del /q x & calc"),
            command(sys + L"\\WindowsPowerShell\\v1.0\\powershell.exe",
                    L"-NoProfile -ExecutionPolicy Bypass -File \"" + ps1 + L"\""),
            command(sys + L"\\WindowsPowerShell\\v1.0\\powershell.exe", L"-NoProfile -Command \"& { exit 0 }\""),
            command(sys + L"\\wscript.exe", L"//B \"" + (dir / L"u.vbs").wstring() + L"\""),
            command(sys + L"\\mshta.exe", L"vbscript:Execute(\"close\")"),
            command(sys + L"\\wbem\\wmic.exe", L"product where name=\"Probe\" call uninstall"),
            command(sys + L"\\msiexec.exe", L"/i \"" + (dir / L"setup.msi").wstring() + L"\" /qn"),
            command(sys + L"\\msiexec.exe", L"/i setup.msi /qn"),
            // A path in a "key=value" or "/opt:value" argument, existing or plantable.
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" TRANSFORMS=\"" + dll + L"\" /qn"),
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" /qn /l*v:" + (dir / L"new\\u.log").wstring()),
            // A relative "dll,Entry" that resolves nowhere.
            command(sys + L"\\rundll32.exe", L"no-such-unmark.dll,Run"),
            // A path glued to an option name (InstallShield "-f1<response file>").
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" -f1" + (dir / L"setup.iss").wstring()),
            // Shell-resolved targets: URL handlers, file: URIs, shortcuts, encoded paths.
            command(sys + L"\\rundll32.exe", L"url.dll,FileProtocolHandler " + dll),
            command(sys + L"\\rundll32.exe", L"shell32.dll,ShellExec_RunDLL " + bat),
            command(sys + L"\\cmd.exe", L"/c \"" + (dir / L"u.lnk").wstring() + L"\""),
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" LOG=file:///C|/Users/Public/x.log"),
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" CFG=C%3A%5CUsers%5CPublic%5Cx.ini"),
            // Forward-slash UNC paths and parent-directory escapes.
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" TRANSFORMS=//server/share/x.mst"),
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" CFG=..\\..\\Users\\Public\\x.ini"),
            // cmd's own expansions cannot be judged.
            command(sys + L"\\cmd.exe", L"/c %UNMARK_NO_SUCH_VAR:~0%"),
            command(sys + L"\\cmd.exe", L"/v:on /c !X!"),
        };
        for (const auto& c : unsafe) {
            INFO(str::to_utf8(c.command_line()));
            CHECK(command_targets_user_writable(c));
            CHECK(choose_run_as(s, c, /*as_system=*/true) == RunAs::interactive_user);
        }
    }
    SECTION("an executable below a user-writable folder is refused") {
        const auto exe = (dir / L"Vendor\\uninst.exe").wstring();
        test::write_text(exe, "MZ");
        const auto c = command(exe, L"/S");
        CHECK(command_targets_user_writable(c));
        CHECK(choose_run_as(s, c, /*as_system=*/true) == RunAs::interactive_user);
    }
    SECTION("admin-only commands still run as SYSTEM") {
        std::vector<UninstallCommand> safe{
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" /qn /norestart"),
            command(sys + L"\\msiexec.exe", L"/x" + guid + L" /qn"),
            command(sys + L"\\rundll32.exe", L"shell32.dll,Control_RunDLL"),
            command(sys + L"\\cmd.exe", L"/c msiexec.exe /x " + guid + L" /qn"),
            // A path in an admin-only folder, also when it does not exist (yet).
            command(sys + L"\\msiexec.exe", L"/x " + guid + L" LOGDIR=\"" + sys + L"\" /l*v " + sys +
                                                L"\\unmark-no-such-file.log"),
        };
        // NSIS-style unquoted path with spaces ("_?=C:\Program Files\Vendor").
        wchar_t program_files[MAX_PATH] = {};
        if (::GetEnvironmentVariableW(L"ProgramFiles", program_files, MAX_PATH) > 0) {
            const auto common = std::wstring(program_files) + L"\\Common Files";
            if (std::filesystem::is_directory(common)) {
                safe.push_back(command(sys + L"\\msiexec.exe", L"/x " + guid + L" _?=" + common));
            }
        }
        for (const auto& c : safe) {
            INFO(str::to_utf8(c.command_line()));
            CHECK_FALSE(command_targets_user_writable(c));
            CHECK(choose_run_as(s, c, /*as_system=*/true) == RunAs::current_context);
        }
    }
}
