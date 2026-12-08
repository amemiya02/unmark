#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <fstream>

#include <wil/resource.h>

#include "test_support.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/persist/migrations.hpp"
#include "unmark/persist/repositories.hpp"
#include "unmark/reconcile/tracking_session.hpp"

using namespace unmark;
using namespace unmark::reconcile;

namespace {

// A suspended child process stands in for the launched installer (a real, attachable PID).
class SuspendedProcess {
public:
    SuspendedProcess() {
        wchar_t cmd[] = L"cmd.exe /c exit 0";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        REQUIRE(::CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
                                 nullptr, &si, &pi_));
    }
    ~SuspendedProcess() {
        ::TerminateProcess(pi_.hProcess, 0);
        ::CloseHandle(pi_.hThread);
        ::CloseHandle(pi_.hProcess);
    }
    [[nodiscard]] std::uint32_t pid() const { return pi_.dwProcessId; }

private:
    PROCESS_INFORMATION pi_{};
};

struct RegistryBox {
    std::wstring subkey = L"Software\\UnmarkTests\\" + str::to_wide(new_uuid());
    ~RegistryBox() { ::RegDeleteTreeW(HKEY_CURRENT_USER, subkey.c_str()); }
    void set_sz(const std::wstring& rel, const std::wstring& name, const std::wstring& value) const {
        wil::unique_hkey k;
        REQUIRE(::RegCreateKeyExW(HKEY_CURRENT_USER, (subkey + L"\\" + rel).c_str(), 0, nullptr, 0, KEY_ALL_ACCESS,
                                  nullptr, &k, nullptr) == ERROR_SUCCESS);
        REQUIRE(::RegSetValueExW(k.get(), name.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
                                 static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
    }
};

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

etw::EtwEvent file_event(etw::EventKind kind, std::uint32_t pid, const std::wstring& path) {
    etw::EtwEvent e;
    e.kind = kind;
    e.pid = pid;
    e.path = path;
    e.file_object = std::hash<std::wstring>{}(path);
    e.create_disposition = etw::k_file_create;
    e.timestamp = now_filetime();
    return e;
}

}  // namespace

TEST_CASE("an install is tracked, reconciled, attributed and persisted", "[tracking]") {
    test::TempDir sandbox;
    RegistryBox reg;
    const auto sid = security::current_user_sid();
    REQUIRE(sid);
    auto db = open_db();

    const std::wstring root = path::normalize(sandbox.wstr());
    const std::wstring install_dir = root + L"\\Program Files\\Contoso\\Photo";
    const std::wstring outside = root + L"\\Users\\someone\\Documents";
    std::filesystem::create_directories(outside);
    { std::ofstream(outside + L"\\before.txt") << "pre-existing"; }

    TrackingOptions opts;
    opts.display_name = L"Contoso Photo";
    opts.use_usn = false;      // non-elevated: directory snapshots replace the journal
    opts.capture_etw = false;  // ETW evidence is replayed below
    opts.scan_roots = {root};
    opts.registry_roots = {{L"HKCU\\" + reg.subkey, L"HKU\\" + *sid + L"\\" + reg.subkey}};
    opts.system = snapshot::CollectorOptions{false, false, false, false, false, {}};
    opts.settle = std::chrono::milliseconds(0);

    std::vector<std::string> phases;
    auto session = TrackingSession::begin(db, opts, noise(), [&](const TrackingProgress& p) { phases.push_back(p.phase); });
    REQUIRE(session);
    SuspendedProcess installer;
    const auto image = (*session)->attach_process(installer.pid());
    REQUIRE(image);
    CHECK(str::iends_with(*image, L"cmd.exe"));

    // ---- the "install" ----
    std::filesystem::create_directories(install_dir + L"\\data");
    { std::ofstream(install_dir + L"\\photo.exe", std::ios::binary) << "MZ binary"; }
    { std::ofstream(install_dir + L"\\data\\config.json") << "{}"; }
    { std::ofstream(root + L"\\setup-temp.tmp") << "transient"; }
    std::filesystem::remove(root + L"\\setup-temp.tmp");
    { std::ofstream(outside + L"\\notes.txt") << "typed by the user meanwhile"; }
    { std::ofstream(outside + L"\\before.txt") << "overwritten by the installer"; }
    reg.set_sz(L"Contoso\\Photo", L"InstallDir", install_dir);
    reg.set_sz(L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\ContosoPhoto", L"DisplayName", L"Contoso Photo");
    reg.set_sz(L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\ContosoPhoto", L"Publisher", L"Contoso Ltd");
    reg.set_sz(L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\ContosoPhoto", L"DisplayVersion", L"2.1.0");
    reg.set_sz(L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\ContosoPhoto", L"InstallLocation", install_dir);
    reg.set_sz(L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\ContosoPhoto", L"UninstallString",
               L"\"" + install_dir + L"\\uninstall.exe\"");

    // ETW evidence: the installer wrote photo.exe and before.txt; another process wrote notes.txt.
    (*session)->on_etw_event(file_event(etw::EventKind::file_create, installer.pid(), install_dir + L"\\photo.exe"));
    (*session)->on_etw_event(file_event(etw::EventKind::file_create, installer.pid(), outside + L"\\before.txt"));
    (*session)->on_etw_event(file_event(etw::EventKind::file_create, 4242424, outside + L"\\notes.txt"));

    const auto result = (*session)->end();
    REQUIRE(result);
    CHECK(result->state == SessionState::completed);
    CHECK(result->product_name == L"Contoso Photo");
    CHECK(result->publisher == L"Contoso Ltd");
    CHECK(result->product_version == L"2.1.0");
    CHECK(result->install_location == install_dir);
    CHECK(phases.front() == "baseline");
    CHECK(phases.back() == "done");

    db::ArtifactRepository repo(db);
    const auto files = repo.files(result->id, /*include_excluded=*/true);
    REQUIRE(files);
    auto file = [&](const std::wstring& p) -> const FileArtifact* {
        const auto it = std::find_if(files->begin(), files->end(),
                                     [&](const FileArtifact& f) { return str::iequals(f.path, p); });
        return it == files->end() ? nullptr : &*it;
    };
    const auto* exe = file(install_dir + L"\\photo.exe");
    REQUIRE(exe);
    CHECK(exe->op == OpType::created);
    CHECK(exe->provenance.attribution == Attribution::process);
    CHECK(exe->provenance.confidence == Confidence::high);
    CHECK(exe->provenance.pid == installer.pid());
    CHECK(exe->post_install_sha256 == crypto::sha256_hex("MZ binary").value());
    CHECK(exe->post_install_size == 9u);

    const auto* config = file(install_dir + L"\\data\\config.json");
    REQUIRE(config);
    CHECK(config->provenance.attribution == Attribution::correlated);  // inside InstallLocation
    CHECK(config->provenance.confidence == Confidence::high);
    CHECK_FALSE(config->provenance.excluded);

    const auto* dir = file(install_dir);
    REQUIRE(dir);
    CHECK(dir->is_directory);
    CHECK_FALSE(dir->post_install_sha256.has_value());

    const auto* before = file(outside + L"\\before.txt");
    REQUIRE(before);
    CHECK(before->op == OpType::modified);
    CHECK(before->provenance.attribution == Attribution::process);

    const auto* notes = file(outside + L"\\notes.txt");
    REQUIRE(notes);
    CHECK(notes->provenance.excluded);  // written by an unrelated process
    CHECK(notes->provenance.attribution == Attribution::unattributed);

    CHECK_FALSE(file(root + L"\\setup-temp.tmp"));  // net-zero transient

    // Registry artifacts live in the user's hive with exact After-State.
    const auto registry = repo.registry(result->id, true);
    REQUIRE(registry);
    const auto install_value = std::find_if(registry->begin(), registry->end(), [](const RegistryArtifact& r) {
        return r.value_name && *r.value_name == L"InstallDir";
    });
    REQUIRE(install_value != registry->end());
    CHECK(install_value->hive == L"HKU");
    CHECK(install_value->subkey.starts_with(*sid + L"\\Software\\UnmarkTests\\"));
    CHECK(install_value->op == OpType::created);
    CHECK(install_value->provenance.attribution == Attribution::correlated);
    CHECK(install_value->provenance.confidence == Confidence::high);

    const auto system = repo.system(result->id, true);
    REQUIRE(system);
    CHECK(std::any_of(system->begin(), system->end(), [](const SystemArtifact& s) {
        return s.type == SystemArtifactType::uninstall_entry && s.op == OpType::created;
    }));

    const auto processes = repo.processes(result->id);
    REQUIRE(processes);
    REQUIRE(processes->size() == 1);
    CHECK((*processes)[0].is_root);
    CHECK((*processes)[0].pid == installer.pid());

    const auto stats = nlohmann::json::parse(result->stats_json);
    CHECK(stats["files"]["created"].get<int>() >= 4);
    CHECK(stats.contains("durationMs"));

    db::AuditLog audit(db);
    const auto entries = audit.query({});
    REQUIRE(entries);
    REQUIRE_FALSE(entries->empty());
    CHECK(entries->front().action == "tracking.completed");

    // A finished session refuses further work.
    CHECK((*session)->end().error().code == Errc::conflict);
    CHECK((*session)->attach_process(installer.pid()).error().code == Errc::conflict);
}

TEST_CASE("a cancelled session is recorded as cancelled", "[tracking]") {
    test::TempDir sandbox;
    auto db = open_db();
    TrackingOptions opts;
    opts.display_name = L"Cancelled";
    opts.use_usn = false;
    opts.capture_etw = false;
    opts.scan_roots = {sandbox.wstr()};
    opts.registry_roots = {};
    opts.system = snapshot::CollectorOptions{false, false, false, false, false, {}};
    opts.registry_roots = {{L"HKCU\\Software\\UnmarkTests\\none", L"HKU\\S-1-0-0\\none"}};
    auto session = TrackingSession::begin(db, opts, noise());
    REQUIRE(session);
    REQUIRE((*session)->cancel());
    db::SessionRepository sessions(db);
    CHECK(sessions.get((*session)->id())->state == SessionState::cancelled);
}

TEST_CASE("tracking without administrator rights fails cleanly", "[tracking]") {
    if (test::is_elevated()) {
        SKIP("running elevated");
    }
    auto db = open_db();
    TrackingOptions opts;
    opts.display_name = L"Needs admin";
    opts.system = snapshot::CollectorOptions{false, false, false, false, false, {}};
    const auto session = TrackingSession::begin(db, opts, noise());
    REQUIRE_FALSE(session);
    CHECK(session.error().code == Errc::access_denied);
    db::SessionRepository sessions(db);
    const auto all = sessions.list({});
    REQUIRE(all->size() == 1);
    CHECK(all->front().state == SessionState::failed);
}

TEST_CASE("full ETW + USN tracking of a real child process", "[tracking][admin]") {
    UNMARK_REQUIRE_ELEVATION();
    test::TempDir sandbox;
    auto db = open_db();
    const auto target = path::normalize(sandbox.wstr()) + L"\\EtwInstall";
    TrackingOptions opts;
    opts.display_name = L"ETW probe";
    opts.system = snapshot::CollectorOptions{false, false, false, false, false, {}};
    opts.registry_roots = {{L"HKLM\\SOFTWARE\\UnmarkTestsNone", L"HKLM\\SOFTWARE\\UnmarkTestsNone"}};
    opts.settle = std::chrono::milliseconds(1500);
    auto session = TrackingSession::begin(db, opts, noise());
    REQUIRE(session);

    std::wstring cmd = L"cmd.exe /c mkdir \"" + target + L"\" && echo installed>\"" + target + L"\\app.txt\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    REQUIRE(::CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
                             nullptr, &si, &pi));
    REQUIRE((*session)->attach_process(pi.dwProcessId));
    ::ResumeThread(pi.hThread);
    ::WaitForSingleObject(pi.hProcess, 30'000);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);

    const auto result = (*session)->end();
    REQUIRE(result);
    db::ArtifactRepository repo(db);
    const auto files = repo.files(result->id, true);
    REQUIRE(files);
    const auto it = std::find_if(files->begin(), files->end(),
                                 [&](const FileArtifact& f) { return str::iequals(f.path, target + L"\\app.txt"); });
    REQUIRE(it != files->end());
    CHECK(it->op == OpType::created);
    CHECK(it->provenance.attribution == Attribution::process);
}
