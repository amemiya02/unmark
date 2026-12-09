// unmark-setup against the real file system (temp directories, junctions, an image-mapped
// file) with the OS integration replaced by a fake: install, update activation with rollback,
// cleanup of old versions and uninstall. Plus SystemPlatform's registry and shortcut code
// against HKCU / a temp directory, and process launching.

#include <catch2/catch_test_macros.hpp>

#include <windows.h>
#include <ncrypt.h>
#include <objbase.h>
#include <wincrypt.h>

#include <wil/resource.h>

#include <filesystem>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "http.hpp"
#include "layout.hpp"
#include "log.hpp"
#include "operations.hpp"
#include "platform.hpp"
#include "test_support.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/fs/file_info.hpp"

using namespace unmark;
using namespace unmark::setup;

namespace {

Version ver(std::string_view s) { return parse_version(s).value(); }

bool exists(const std::wstring& p) { return ::GetFileAttributesW(path::to_extended(p).c_str()) != INVALID_FILE_ATTRIBUTES; }

// A package whose "executables" carry their version as text ("unmark <ver>").
void make_package(const std::filesystem::path& dir, std::string_view version, std::string_view service_version = {}) {
    const std::string tag = "unmark " + std::string(version);
    test::write_text(dir / L"unmark-setup.exe", tag);
    test::write_text(dir / L"unmark-service.exe",
                     "unmark " + std::string(service_version.empty() ? version : service_version));
    test::write_text(dir / L"unmark.exe", tag);
    test::write_text(dir / L"app" / L"Unmark.exe", tag);
    test::write_text(dir / L"app" / L"Assets" / L"logo.png", "png");
    test::write_text(dir / L"LICENSE", "license");
}

struct FakePlatform final : Platform {
    std::optional<InstallRecord> record;
    std::optional<UninstallEntry> arp;
    std::optional<std::wstring> shortcut;
    bool settings_deleted = false;
    bool updates_disabled = false;
    bool shortcut_fails = false;
    bool service_installed = false;
    bool service_deleted = false;
    std::wstring service_exe;
    std::vector<std::wstring> installs;
    int stops = 0;
    int closed_processes = 0;
    BusyInfo busy;
    std::function<bool(const std::wstring&)> service_starts = [](const std::wstring&) { return true; };
    std::map<std::wstring, crypto::SignatureInfo> signatures;

    Result<std::optional<InstallRecord>> read_install_record() override { return record; }
    Status write_install_record(const InstallRecord& r) override {
        record = r;
        return {};
    }
    Status delete_install_record() override {
        record.reset();
        return {};
    }
    Status write_uninstall_entry(const UninstallEntry& e) override {
        arp = e;
        return {};
    }
    Status delete_uninstall_entry() override {
        arp.reset();
        return {};
    }
    Status create_shortcut(const std::wstring& target) override {
        if (shortcut_fails) return fail(Errc::access_denied, "the Start Menu folder is not writable");
        shortcut = target;
        return {};
    }
    Status delete_shortcut() override {
        shortcut.reset();
        return {};
    }
    Status delete_machine_settings() override {
        settings_deleted = true;
        return {};
    }
    bool update_checks_disabled() override { return updates_disabled; }
    Result<ServiceInfo> query_service() override {
        ServiceInfo i;
        i.state = service_installed ? ServiceState::running : ServiceState::not_installed;
        i.binary_path = service_exe.empty() ? std::wstring() : L"\"" + service_exe + L"\"";  // as the SCM reports it
        return i;
    }
    Status stop_service() override {
        ++stops;
        return {};
    }
    Status install_service(const std::wstring& exe) override {
        installs.push_back(exe);
        if (!exists(exe)) return fail(Errc::not_found, "no such service binary");
        service_installed = true;
        service_exe = exe;
        if (!service_starts(exe)) return fail(Errc::internal, "the service stopped during start");
        return {};
    }
    Status delete_service() override {
        service_installed = false;
        service_deleted = true;
        return {};
    }
    BusyInfo query_busy(const std::wstring&) override { return busy; }
    Result<Version> file_version(const std::wstring& file) override {
        const auto text = test::read_text(file);
        if (!text.starts_with("unmark ")) return fail(Errc::parse_error, "no version");
        const auto v = parse_version(std::string_view(text).substr(7));
        if (!v) return fail(Errc::parse_error, "bad version");
        return *v;
    }
    crypto::SignatureInfo signature(const std::wstring& file) override {
        const auto it = signatures.find(path::normalized_key(file));
        return it != signatures.end() ? it->second : crypto::SignatureInfo{true, false, {}, {}, "unsigned"};
    }
    void close_processes_under(const std::wstring&, Log&) override { ++closed_processes; }
};

struct Env {
    test::TempDir tmp;
    FakePlatform platform;
    Log log;
    std::wstring root = path::normalize((tmp.path() / L"Program Files" / L"Unmark").wstring());
    Context ctx{platform, log, Layout{root}, false, false};

    Env() { log.capture(true); }

    std::filesystem::path package(std::string_view version, std::string_view service_version = {}) {
        const auto dir = tmp.path() / (L"pkg-" + str::to_wide(version));
        make_package(dir, version, service_version);
        return dir;
    }
    // A staged "<ver>.partial" as an update would extract it.
    void stage(std::string_view version, std::string_view service_version = {}) {
        make_package(std::filesystem::path(Layout{root}.staging_dir(ver(version))), version, service_version);
    }
    Outcome<Activation> install(std::string_view version) {
        InstallOptions o;
        o.package_dir = package(version).wstring();
        o.version = ver(version);
        return install_package(ctx, o);
    }
};

}  // namespace

TEST_CASE("package validation refuses incomplete trees and reparse points", "[setup][layout]") {
    test::TempDir tmp;
    const auto pkg = tmp.path() / L"pkg";
    make_package(pkg, "0.1.0");
    const auto stats = validate_package(pkg.wstring());
    REQUIRE(stats);
    CHECK(stats->files == 6);
    CHECK(stats->directories == 2);

    SECTION("missing required file") {
        std::filesystem::remove(pkg / L"app" / L"Unmark.exe");
        const auto r = validate_package(pkg.wstring());
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::not_found);
    }
    SECTION("a directory where a file belongs") {
        std::filesystem::remove(pkg / L"unmark.exe");
        std::filesystem::create_directories(pkg / L"unmark.exe");
        CHECK_FALSE(validate_package(pkg.wstring()));
    }
    SECTION("a junction anywhere in the tree") {
        const auto outside = tmp.path() / L"outside";
        std::filesystem::create_directories(outside);
        REQUIRE(fs::create_junction((pkg / L"app" / L"link").wstring(), outside.wstring()));
        const auto r = validate_package(pkg.wstring());
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::precondition_failed);
        const auto c = copy_tree(pkg.wstring(), (tmp.path() / L"copy").wstring());
        REQUIRE_FALSE(c);
        CHECK(c.error().code == Errc::precondition_failed);
    }
    SECTION("the package directory itself is a junction") {
        const auto link = tmp.path() / L"pkg-link";
        REQUIRE(fs::create_junction(link.wstring(), pkg.wstring()));
        const auto r = validate_package(link.wstring());
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::precondition_failed);
    }
    SECTION("hard-linked files are not copied") {
        REQUIRE(::CreateHardLinkW((pkg / L"app" / L"hardlink.txt").c_str(), (pkg / L"LICENSE").c_str(), nullptr));
        const auto c = copy_tree(pkg.wstring(), (tmp.path() / L"copy").wstring());
        REQUIRE_FALSE(c);
        CHECK(c.error().code == Errc::precondition_failed);
    }
    SECTION("a package extracted next to unrelated files is refused") {
        test::write_text(pkg / L"tax-return.pdf", "private");
        const auto r = validate_package(pkg.wstring());
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::precondition_failed);
        CHECK(r.error().message.find("tax-return.pdf") != std::string::npos);
    }
    SECTION("copy_tree reproduces the tree and refuses an existing target") {
        const auto copy = tmp.path() / L"copy";
        const auto c = copy_tree(pkg.wstring(), copy.wstring());
        REQUIRE(c);
        CHECK(c->files == 6);
        CHECK(test::read_text(copy / L"app" / L"Unmark.exe") == "unmark 0.1.0");
        CHECK_FALSE(copy_tree(pkg.wstring(), copy.wstring()));
    }
}

TEST_CASE("remove_tree never follows links and moves in-use images aside", "[setup][layout]") {
    test::TempDir tmp;
    const auto tree = tmp.path() / L"tree";
    const auto outside = tmp.path() / L"outside";
    test::write_text(outside / L"keep.txt", "precious");
    test::write_text(tree / L"a" / L"b.txt", "x");
    REQUIRE(fs::create_junction((tree / L"a" / L"junction").wstring(), outside.wstring()));
    // An image section (as for a running program) blocks deletion but not renaming.
    const auto image = tree / L"a" / L"image.exe";
    REQUIRE(::CopyFileW(UNMARK_SETUP_EXE, image.c_str(), TRUE));
    HMODULE mapped = ::LoadLibraryExW(image.c_str(), nullptr, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    REQUIRE(mapped != nullptr);
    CHECK_FALSE(::DeleteFileW(image.c_str()));

    const auto trash = tmp.path() / L"trash";
    std::filesystem::create_directories(trash);
    const auto report = remove_tree(tree.wstring(), RemoveOptions{trash.wstring(), false});
    CHECK(report.failed.empty());
    CHECK(report.moved_to_trash == 1);
    CHECK_FALSE(exists(tree.wstring()));
    CHECK(test::read_text(outside / L"keep.txt") == "precious");  // the junction target survived
    ::FreeLibrary(mapped);
    CHECK(remove_tree(trash.wstring()).failed.empty());
    CHECK(remove_tree((tmp.path() / L"missing").wstring()).failed.empty());
}

TEST_CASE("a running program's own image can be copied (uninstaller relocation)", "[setup][layout]") {
    test::TempDir tmp;
    const auto copy = (tmp.path() / L"unmark-setup.exe").wstring();
    REQUIRE(copy_file_no_follow(own_image_path(), copy));
    CHECK(std::filesystem::file_size(copy) == std::filesystem::file_size(own_image_path()));
    const auto again = copy_file_no_follow(own_image_path(), copy);  // never overwrites
    REQUIRE_FALSE(again);
    CHECK(again.error().is_win32(ERROR_FILE_EXISTS));
}

TEST_CASE("private directories are created fresh with unpredictable names", "[setup][layout]") {
    test::TempDir tmp;
    const auto a = create_private_directory(tmp.wstr(), L"unmark-test-", nullptr);
    const auto b = create_private_directory(tmp.wstr(), L"unmark-test-", nullptr);
    REQUIRE(a);
    REQUIRE(b);
    CHECK(*a != *b);
    CHECK(path::filename(*a).size() == std::wstring(L"unmark-test-").size() + 16);
    const auto again = create_directory_with_sddl(*a, nullptr);
    REQUIRE_FALSE(again);
    CHECK(again.error().is_win32(ERROR_ALREADY_EXISTS));
    CHECK(same_volume(*a, tmp.wstr()));
}

TEST_CASE("the built unmark-setup.exe carries the project version", "[setup][layout]") {
    const auto v = read_file_version(UNMARK_SETUP_EXE);
    REQUIRE(v);
    CHECK(v->same_core(own_version()));
    test::TempDir tmp;
    test::write_text(tmp.path() / L"plain.txt", "no resources");
    CHECK_FALSE(read_file_version((tmp.path() / L"plain.txt").wstring()));
}

TEST_CASE("install copies the package and registers it", "[setup][flow]") {
    Env env;
    const auto r = env.install("0.1.0");
    INFO(env.log.captured());
    REQUIRE(r);
    const auto dir = env.root;
    CHECK(r->version_dir == dir);
    CHECK(test::read_text(std::filesystem::path(dir) / L"app" / L"Unmark.exe") == "unmark 0.1.0");
    CHECK_FALSE(exists(Layout{env.root}.staging_dir(ver("0.1.0"))));
    CHECK(env.platform.installs == std::vector<std::wstring>{dir + L"\\unmark-service.exe"});
    CHECK(env.platform.stops >= 1);
    CHECK(env.platform.closed_processes >= 1);
    REQUIRE(env.platform.record);
    CHECK(env.platform.record->install_root == env.root);
    CHECK(env.platform.record->current_dir == dir);
    CHECK(env.platform.record->version.text() == "0.1.0");
    REQUIRE(env.platform.arp);
    CHECK(env.platform.arp->version_dir == dir);
    CHECK(env.platform.arp->estimated_size_kb == 0);  // a few bytes
    CHECK(env.platform.shortcut == dir + L"\\app\\Unmark.exe");

    SECTION("a reinstall of the same version replaces the tree cleanly") {
        test::write_text(std::filesystem::path(dir) / L"app" / L"stale.txt", "old");
        REQUIRE(env.install("0.1.0"));
        CHECK_FALSE(exists(dir + L"\\app\\stale.txt"));
        CHECK(exists(dir + L"\\unmark-service.exe"));
    }
    SECTION("an older package does not replace a newer installation") {
        env.platform.record->version = ver("0.3.0");
        const auto old = env.install("0.0.9");
        REQUIRE_FALSE(old);
        CHECK(old.error().exit_code == exit_code::up_to_date);
    }
    SECTION("a busy service blocks the installation") {
        env.platform.busy = {BusyInfo::State::busy, "1 install(s) being tracked"};
        const auto busy = env.install("0.1.1");
        REQUIRE_FALSE(busy);
        CHECK(busy.error().exit_code == exit_code::busy);
        CHECK_FALSE(exists(Layout{env.root}.staging_dir(ver("0.1.1"))));
        CHECK(test::read_text(std::filesystem::path(dir) / L"unmark-service.exe") == "unmark 0.1.0");
    }
    SECTION("an unanswerable service blocks unless forced") {
        env.platform.busy = {BusyInfo::State::unknown, "the running service could not be asked"};
        CHECK(env.install("0.1.1").error().exit_code == exit_code::busy);
        env.ctx.force = true;
        CHECK(env.install("0.1.1"));
        CHECK(test::read_text(std::filesystem::path(dir) / L"unmark-service.exe") == "unmark 0.1.1");
    }
}

TEST_CASE("update activation swaps in place, cleans leftovers and rolls back", "[setup][flow]") {
    Env env;
    REQUIRE(env.install("0.1.0"));

    env.stage("0.2.0");
    auto r = activate_staged(env.ctx, ver("0.2.0"), env.platform.record, {});
    INFO(env.log.captured());
    REQUIRE(r);
    CHECK(r->previous->text() == "0.1.0");
    CHECK(env.platform.record->current_dir == env.root);
    CHECK(env.platform.record->version.text() == "0.2.0");
    CHECK(env.platform.service_exe == env.root + L"\\unmark-service.exe");
    CHECK(test::read_text(std::filesystem::path(env.root) / L"unmark-service.exe") == "unmark 0.2.0");
    CHECK(test::read_text(std::filesystem::path(env.root) / L"app" / L"Unmark.exe") == "unmark 0.2.0");

    // Leftover legacy version dirs, staging, retired and backup trees are all removed; unrelated files stay.
    test::write_text(std::filesystem::path(env.root) / L"0.1.0" / L"unmark-service.exe", "unmark 0.1.0");
    test::write_text(std::filesystem::path(env.root) / L"0.1.1" / L"unmark-service.exe", "unmark 0.1.1");
    test::write_text(std::filesystem::path(env.root) / L"0.2.5.partial" / L"x", "x");
    test::write_text(std::filesystem::path(env.root) / L".staging-0.2.6" / L"x", "x");
    test::write_text(std::filesystem::path(env.root) / L".backup-0011223344556677" / L"x", "x");
    test::write_text(std::filesystem::path(env.root) / L"0.1.0.retired-0011223344556677" / L"x", "x");
    test::write_text(std::filesystem::path(env.root) / L"notes" / L"x", "unrelated");
    env.stage("0.3.0");
    r = activate_staged(env.ctx, ver("0.3.0"), env.platform.record, {});
    REQUIRE(r);
    CHECK(r->removed_versions == 2);
    CHECK_FALSE(exists(env.root + L"\\0.1.0"));
    CHECK_FALSE(exists(env.root + L"\\0.1.1"));
    CHECK_FALSE(exists(env.root + L"\\0.2.5.partial"));
    CHECK_FALSE(exists(env.root + L"\\.staging-0.2.6"));
    CHECK_FALSE(exists(env.root + L"\\.backup-0011223344556677"));
    CHECK_FALSE(exists(env.root + L"\\0.1.0.retired-0011223344556677"));
    CHECK(exists(env.root + L"\\notes\\x"));
    CHECK(test::read_text(std::filesystem::path(env.root) / L"unmark-service.exe") == "unmark 0.3.0");

    SECTION("a new service that does not start is rolled back from backup") {
        env.platform.service_starts = [](const std::wstring& exe) {
            return test::read_text(exe).find("0.4.0") == std::string::npos;
        };
        env.stage("0.4.0");
        const auto failed = activate_staged(env.ctx, ver("0.4.0"), env.platform.record, {});
        REQUIRE_FALSE(failed);
        CHECK(failed.error().exit_code == exit_code::rolled_back);
        CHECK(env.platform.service_exe == env.root + L"\\unmark-service.exe");
        CHECK(test::read_text(std::filesystem::path(env.root) / L"unmark-service.exe") == "unmark 0.3.0");
        CHECK(test::read_text(std::filesystem::path(env.root) / L"app" / L"Unmark.exe") == "unmark 0.3.0");
        CHECK(env.platform.record->version.text() == "0.3.0");
        CHECK_FALSE(exists(Layout{env.root}.staging_dir(ver("0.4.0"))));
    }
    SECTION("an in-use unmark-setup.exe is replaced and disposed into trash_dir") {
        const auto setup_exe = env.root + L"\\unmark-setup.exe";
        REQUIRE(::CopyFileW(UNMARK_SETUP_EXE, setup_exe.c_str(), FALSE));
        HMODULE mapped = ::LoadLibraryExW(setup_exe.c_str(), nullptr, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        REQUIRE(mapped != nullptr);
        const auto trash = env.tmp.path() / L"trash";
        std::filesystem::create_directories(trash);

        env.stage("0.4.0");
        const auto upgraded = activate_staged(env.ctx, ver("0.4.0"), env.platform.record, {}, trash.wstring());
        ::FreeLibrary(mapped);
        INFO(env.log.captured());
        REQUIRE(upgraded);
        CHECK(test::read_text(std::filesystem::path(env.root) / L"unmark-setup.exe") == "unmark 0.4.0");
        // No leftover .backup-* directory under the install root.
        for (const auto& entry : std::filesystem::directory_iterator(env.root)) {
            CHECK(classify_root_entry(entry.path().filename().wstring()).kind == EntryKind::other);
        }
        CHECK(remove_tree(trash.wstring()).failed.empty());
    }
    SECTION("a staged package with the wrong service version is refused before anything stops") {
        const int stops = env.platform.stops;
        env.stage("0.5.0", "0.4.9");
        const auto bad = activate_staged(env.ctx, ver("0.5.0"), env.platform.record, {});
        REQUIRE_FALSE(bad);
        CHECK(bad.error().exit_code == exit_code::integrity);
        CHECK(env.platform.stops == stops);
        CHECK_FALSE(exists(Layout{env.root}.staging_dir(ver("0.5.0"))));
        CHECK(env.platform.record->version.text() == "0.3.0");
    }
    SECTION("a staged package containing a junction is refused") {
        env.stage("0.5.0");
        const auto outside = env.tmp.path() / L"outside";
        std::filesystem::create_directories(outside);
        REQUIRE(fs::create_junction(Layout{env.root}.staging_dir(ver("0.5.0")) + L"\\app\\x", outside.wstring()));
        const auto bad = activate_staged(env.ctx, ver("0.5.0"), env.platform.record, {});
        REQUIRE_FALSE(bad);
        CHECK(bad.error().exit_code == exit_code::integrity);
        CHECK(exists(outside.wstring()));
    }
    SECTION("signer continuity: unsigned binaries are refused when the installation is signed") {
        env.stage("0.5.0");
        const auto bad = activate_staged(env.ctx, ver("0.5.0"), env.platform.record, SignerPolicy{"ab12", "Unmark"});
        REQUIRE_FALSE(bad);
        CHECK(bad.error().exit_code == exit_code::integrity);

        env.stage("0.5.0");
        const auto staged = Layout{env.root}.staging_dir(ver("0.5.0"));
        for (const wchar_t* rel : k_required_files) {
            env.platform.signatures[path::normalized_key(staged + L"\\" + rel)] = {true, true, "AB12", "Unmark", "valid"};
        }
        env.platform.signatures[path::normalized_key(staged + L"\\unmark.exe")] = {true, true, "ffff", "Other", "valid"};
        const auto other = activate_staged(env.ctx, ver("0.5.0"), env.platform.record, SignerPolicy{"ab12", "Unmark"});
        REQUIRE_FALSE(other);
        CHECK(other.error().exit_code == exit_code::integrity);

        env.stage("0.5.0");
        env.platform.signatures[path::normalized_key(staged + L"\\unmark.exe")] = {true, true, "ab12", "Unmark", "valid"};
        CHECK(activate_staged(env.ctx, ver("0.5.0"), env.platform.record, SignerPolicy{"ab12", "Unmark"}));
    }
}

TEST_CASE("migrating from legacy 0.1.x versioned folders moves to fixed layout and rolls back safely", "[setup][flow]") {
    Env env;
    const auto v11 = env.root + L"\\0.1.1";
    const auto v12 = env.root + L"\\0.1.2";
    make_package(v11, "0.1.1");
    make_package(v12, "0.1.2");
    env.platform.service_installed = true;
    env.platform.service_exe = v12 + L"\\unmark-service.exe";
    env.platform.record = InstallRecord{env.root, ver("0.1.2"), v12, {}};

    SECTION("successful migration removes all legacy version folders") {
        env.stage("0.1.3");
        const auto r = activate_staged(env.ctx, ver("0.1.3"), env.platform.record, {});
        INFO(env.log.captured());
        REQUIRE(r);
        CHECK(r->removed_versions == 2);
        CHECK(r->version_dir == env.root);
        CHECK(env.platform.service_exe == env.root + L"\\unmark-service.exe");
        CHECK(env.platform.record->current_dir == env.root);
        CHECK(env.platform.record->version.text() == "0.1.3");
        CHECK(env.platform.shortcut == env.root + L"\\app\\Unmark.exe");
        CHECK(test::read_text(std::filesystem::path(env.root) / L"app" / L"Unmark.exe") == "unmark 0.1.3");
        CHECK_FALSE(exists(v11));
        CHECK_FALSE(exists(v12));
    }
    SECTION("failed migration rolls back to the legacy 0.1.x service") {
        env.platform.service_starts = [](const std::wstring& exe) {
            return test::read_text(exe).find("0.1.3") == std::string::npos;
        };
        env.stage("0.1.3");
        const auto failed = activate_staged(env.ctx, ver("0.1.3"), env.platform.record, {});
        REQUIRE_FALSE(failed);
        CHECK(failed.error().exit_code == exit_code::rolled_back);
        CHECK(env.platform.service_exe == v12 + L"\\unmark-service.exe");
        CHECK_FALSE(exists(env.root + L"\\unmark-service.exe"));
        CHECK(exists(v12 + L"\\unmark-service.exe"));
    }
    SECTION("without an install record, rollback falls back to the SCM service binary inside root") {
        env.platform.record.reset();
        env.platform.service_starts = [](const std::wstring& exe) {
            return test::read_text(exe).find("0.1.3") == std::string::npos;
        };
        env.stage("0.1.3");
        const auto failed = activate_staged(env.ctx, ver("0.1.3"), std::nullopt, {});
        REQUIRE_FALSE(failed);
        CHECK(failed.error().exit_code == exit_code::rolled_back);
        CHECK(env.platform.service_exe == v12 + L"\\unmark-service.exe");
    }
    SECTION("a rollback target outside the install root is never run") {
        env.platform.record->current_dir = env.tmp.wstr();
        env.platform.service_exe = (env.tmp.path() / L"unmark-service.exe").wstring();
        test::write_text(env.tmp.path() / L"unmark-service.exe", "unmark 0.1.2");
        env.platform.service_starts = [](const std::wstring& exe) {
            return test::read_text(exe).find("0.1.3") == std::string::npos;
        };
        env.stage("0.1.3");
        const auto failed = activate_staged(env.ctx, ver("0.1.3"), env.platform.record, {});
        REQUIRE_FALSE(failed);
        CHECK(failed.error().exit_code == exit_code::io);
        CHECK(env.platform.installs.back() == env.root + L"\\unmark-service.exe");
    }
}

TEST_CASE("a late registration failure after the switch is 'installed with warnings'", "[setup][flow]") {
    Env env;
    REQUIRE(env.install("0.1.0"));
    env.platform.shortcut_fails = true;
    env.stage("0.2.0");
    const auto r = activate_staged(env.ctx, ver("0.2.0"), env.platform.record, {});
    INFO(env.log.captured());
    REQUIRE_FALSE(r);
    CHECK(r.error().exit_code == exit_code::installed_with_warnings);
    CHECK(r.error().message.find("Start Menu shortcut") != std::string::npos);
    // The new version is in place and registered as far as possible.
    CHECK(env.platform.service_exe == env.root + L"\\unmark-service.exe");
    REQUIRE(env.platform.record);
    CHECK(env.platform.record->version.text() == "0.2.0");
    CHECK(env.platform.record->current_dir == env.root);
    REQUIRE(env.platform.arp);
    CHECK(env.platform.arp->version.text() == "0.2.0");
    CHECK(std::string_view(describe_exit_code(exit_code::installed_with_warnings)).starts_with("installed"));
}

TEST_CASE("update checks disabled by policy: no lookup of the latest release", "[setup][flow][policy]") {
    Env env;
    REQUIRE(env.install("0.1.0"));
    env.platform.updates_disabled = true;
    const auto before = env.platform.installs.size();

    // These would contact GitHub otherwise; the policy refuses them first.
    const auto check = check_for_update(env.platform);
    REQUIRE_FALSE(check);
    CHECK(check.error().exit_code == exit_code::disabled_by_policy);
    CHECK(check.error().message.find("DisableUpdateCheck") != std::string::npos);
    UpdateOptions latest;
    latest.staging_parent = env.tmp.wstr();
    const auto refused = update(env.ctx, latest);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().exit_code == exit_code::disabled_by_policy);
    CHECK(env.platform.installs.size() == before);
    CHECK(ensure_update_checks_allowed(env.platform).error().exit_code == exit_code::disabled_by_policy);

    // An explicit version (an administrator's choice) is not an update check. 0.1.0 is installed
    // already, so this ends before any download.
    UpdateOptions given = latest;
    given.requested = ver("0.1.0");
    const auto explicit_version = update(env.ctx, given);
    REQUIRE_FALSE(explicit_version);
    CHECK(explicit_version.error().exit_code == exit_code::up_to_date);

    env.platform.updates_disabled = false;
    CHECK(ensure_update_checks_allowed(env.platform));
}

TEST_CASE("uninstall removes the installation and keeps data unless purged", "[setup][flow]") {
    Env env;
    REQUIRE(env.install("0.1.0"));
    const auto data = env.tmp.path() / L"ProgramData" / L"Unmark";
    test::write_text(data / L"vault" / L"1.uqv", "quarantined");
    const auto outside = env.tmp.path() / L"outside";
    test::write_text(outside / L"keep.txt", "precious");
    REQUIRE(fs::create_junction(env.root + L"\\app\\junction", outside.wstring()));
    const auto trash = env.tmp.path() / L"trash";
    std::filesystem::create_directories(trash);

    UninstallOptions o;
    o.data_dir = data.wstring();
    o.trash_dir = trash.wstring();

    SECTION("default: data kept") {
        // The running uninstaller's own image is in use: it is moved into the trash directory.
        const auto image = env.root + L"\\unmark-setup.exe";
        REQUIRE(::CopyFileW(UNMARK_SETUP_EXE, (image + L".running").c_str(), FALSE));
        HMODULE mapped = ::LoadLibraryExW((image + L".running").c_str(), nullptr, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        REQUIRE(mapped != nullptr);
        const auto r = uninstall(env.ctx, o);
        ::FreeLibrary(mapped);
        INFO(env.log.captured());
        REQUIRE(r);
        CHECK(r->files.moved_to_trash == 1);
        CHECK_FALSE(r->data_purged);
        CHECK_FALSE(exists(env.root));
        CHECK(env.platform.service_deleted);
        CHECK_FALSE(env.platform.record);
        CHECK_FALSE(env.platform.arp);
        CHECK_FALSE(env.platform.shortcut);
        CHECK_FALSE(env.platform.settings_deleted);
        CHECK(test::read_text(data / L"vault" / L"1.uqv") == "quarantined");
        CHECK(test::read_text(outside / L"keep.txt") == "precious");
        CHECK(env.log.captured().find("Kept") != std::string::npos);
    }
    SECTION("--purge-data") {
        o.purge_data = true;
        const auto r = uninstall(env.ctx, o);
        REQUIRE(r);
        CHECK(r->data_purged);
        CHECK_FALSE(exists(data.wstring()));
        CHECK(env.platform.settings_deleted);
        CHECK(test::read_text(outside / L"keep.txt") == "precious");
    }
    SECTION("--purge-data never enters a data directory that is a link") {
        o.purge_data = true;
        const auto real = env.tmp.path() / L"real-data";
        test::write_text(real / L"keep.txt", "precious");
        const auto link = env.tmp.path() / L"ProgramData" / L"UnmarkLink";
        REQUIRE(fs::create_junction(link.wstring(), real.wstring()));
        o.data_dir = link.wstring();
        const auto r = uninstall(env.ctx, o);
        REQUIRE_FALSE(r);
        CHECK(r.error().exit_code == exit_code::io);
        CHECK(r.error().message.find("NOT deleted") != std::string::npos);
        CHECK(test::read_text(real / L"keep.txt") == "precious");
        CHECK_FALSE(exists(link.wstring()));  // the link itself was renamed aside
        CHECK_FALSE(exists(env.root));        // the program was still removed
    }
    SECTION("refused while the service is busy") {
        env.platform.busy = {BusyInfo::State::busy, "1 uninstall run(s) in progress"};
        const auto r = uninstall(env.ctx, o);
        REQUIRE_FALSE(r);
        CHECK(r.error().exit_code == exit_code::busy);
        CHECK(exists(env.root + L"\\unmark-service.exe"));
        CHECK_FALSE(env.platform.service_deleted);
    }
}

TEST_CASE("SystemPlatform registry records and shortcut (HKCU sandbox)", "[setup][platform]") {
    test::RegKeySandbox reg;
    test::TempDir tmp;
    SystemPlatformConfig cfg;
    cfg.hive = HKEY_CURRENT_USER;
    cfg.install_key = reg.subkey() + L"\\Machine\\Install";
    cfg.machine_key = reg.subkey() + L"\\Machine";
    cfg.uninstall_key = reg.subkey() + L"\\Uninstall\\Unmark";
    cfg.shortcut_path = (tmp.path() / L"Unmark.lnk").wstring();
    cfg.service_name = L"UnmarkSvcTest-" + str::to_wide(new_uuid());
    SystemPlatform platform(cfg);

    CHECK_FALSE(*platform.read_install_record());
    const InstallRecord record{L"C:\\Program Files\\Unmark", ver("0.2.0"), L"C:\\Program Files\\Unmark"};
    REQUIRE(platform.write_install_record(record));
    CHECK(reg.get_sz(L"Machine\\Install", L"CurrentDir") == L"C:\\Program Files\\Unmark");
    CHECK(reg.get_sz(L"Machine\\Install", L"CurrentVersion") == L"0.2.0");
    CHECK(reg.get_sz(L"Machine\\Install", L"InstallRoot") == L"C:\\Program Files\\Unmark");
    const auto back = platform.read_install_record();
    REQUIRE(back);
    REQUIRE(*back);
    CHECK((*back)->current_dir == record.current_dir);
    CHECK((*back)->version == record.version);

    // Legacy 0.1.x versioned CurrentDir is still accepted so upgrades migrate smoothly.
    reg.set_sz(L"Machine\\Install", L"CurrentDir", L"C:\\Program Files\\Unmark\\0.2.0");
    const auto legacy = platform.read_install_record();
    REQUIRE(legacy);
    REQUIRE(*legacy);
    CHECK((*legacy)->current_dir == L"C:\\Program Files\\Unmark\\0.2.0");

    reg.set_sz(L"Machine\\Install", L"CurrentDir", L"C:\\Users\\Public\\evil");
    const auto inconsistent = platform.read_install_record();
    REQUIRE_FALSE(inconsistent);
    CHECK(inconsistent.error().code == Errc::parse_error);

    UninstallEntry e;
    e.version = ver("0.2.0");
    e.install_root = record.install_root;
    e.version_dir = record.current_dir;
    e.estimated_size_kb = 42;
    e.install_date = L"20261208";
    REQUIRE(platform.write_uninstall_entry(e));
    CHECK(reg.get_sz(L"Uninstall\\Unmark", L"UninstallString") ==
          L"\"C:\\Program Files\\Unmark\\unmark-setup.exe\" uninstall");
    CHECK(reg.get_sz(L"Uninstall\\Unmark", L"DisplayName") == L"Unmark");
    REQUIRE(platform.delete_uninstall_entry());
    CHECK_FALSE(reg.key_exists(L"Uninstall\\Unmark"));
    CHECK(platform.delete_uninstall_entry());  // idempotent

    REQUIRE(platform.delete_machine_settings());
    CHECK_FALSE(reg.key_exists(L"Machine"));
    CHECK(platform.delete_install_record());

    // Signer continuity: recorded, read back, validated.
    InstallRecord signed_record = record;
    signed_record.signer_sha256 = std::string(64, 'a');
    REQUIRE(platform.write_install_record(signed_record));
    CHECK((*platform.read_install_record())->signer_sha256 == std::string(64, 'a'));
    reg.set_sz(L"Machine\\Install", L"SignerSha256", L"not-a-thumbprint");
    CHECK_FALSE(platform.read_install_record());
    REQUIRE(platform.write_install_record(record));  // unsigned again: the value is removed
    CHECK((*platform.read_install_record())->signer_sha256.empty());
    CHECK_FALSE(reg.get_sz(L"Machine\\Install", L"SignerSha256"));
    REQUIRE(platform.delete_install_record());

    REQUIRE(platform.create_shortcut(L"C:\\Windows\\System32\\notepad.exe"));
    CHECK(exists(cfg.shortcut_path));
    REQUIRE(platform.delete_shortcut());
    CHECK_FALSE(exists(cfg.shortcut_path));
    CHECK(platform.delete_shortcut());

    // A service that does not exist: nothing to stop, delete or ask.
    CHECK(platform.query_service()->state == ServiceState::not_installed);
    CHECK(platform.stop_service());
    CHECK(platform.delete_service());
    CHECK(platform.query_busy({}).state == BusyInfo::State::not_running);
    CHECK_FALSE(platform.signature(UNMARK_SETUP_EXE).trusted);  // development builds are unsigned
}

TEST_CASE("SystemPlatform reads the DisableUpdateCheck policy (HKCU sandbox)", "[setup][platform][policy]") {
    test::RegKeySandbox reg;
    SystemPlatformConfig cfg;
    cfg.hive = HKEY_CURRENT_USER;
    cfg.machine_key = reg.subkey() + L"\\Machine";
    SystemPlatform platform(cfg);

    CHECK_FALSE(platform.update_checks_disabled());  // no Policy key
    reg.set_dword(L"Machine\\Policy", L"RequireSignedClients", 1);
    CHECK_FALSE(platform.update_checks_disabled());  // key without the value
    reg.set_dword(L"Machine\\Policy", L"DisableUpdateCheck", 1);
    CHECK(platform.update_checks_disabled());
    CHECK(check_for_update(platform).error().exit_code == exit_code::disabled_by_policy);
    reg.set_dword(L"Machine\\Policy", L"DisableUpdateCheck", 0);
    CHECK_FALSE(platform.update_checks_disabled());
    reg.set_dword(L"Machine\\Policy", L"DisableUpdateCheck", 2);
    CHECK_FALSE(platform.update_checks_disabled());  // only 1 disables, as in the UI
    reg.set_sz(L"Machine\\Policy", L"DisableUpdateCheck", L"1");
    CHECK_FALSE(platform.update_checks_disabled());  // a DWORD only
}

namespace {

// A self-signed certificate that no store trusts (generated once; its private key was discarded).
constexpr char k_untrusted_root_b64[] =
    "MIIBqjCCAVCgAwIBAgIQGJLOJ0VYl4RJeAoL6grFdDAKBggqhkjOPQQDAjAtMSswKQYDVQQDDCJVbm1hcmsgdGVzdCByb290ICh0cnVzdGVk"
    "IG5vd2hlcmUpMCAXDTI1MTIzMTE1MDAwMFoYDzIwNzUxMjMxMTUwMDAwWjAtMSswKQYDVQQDDCJVbm1hcmsgdGVzdCByb290ICh0cnVzdGVk"
    "IG5vd2hlcmUpMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAElbgkdSZkapFFY+yxSVjyre8yG4Dpu2ow9CnMVBmDa702QySRENSudTEVeCDi"
    "7LRp84MF7WJDu0oyHaJNbe+GWKNQME4wDgYDVR0PAQH/BAQDAgIEMB0GA1UdJQQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATAdBgNVHQ4EFgQU"
    "SN/ZE6CmTqBKSTmuKGwkOgWkPc0wCgYIKoZIzj0EAwIDSAAwRQIhAKXkvycHRe5HmoMaaxZeYEii8ojwQD2dXTUlPW3nNALrAiAzODwP6XL2"
    "81QUi66T+EVjg0c793WLUW985cG1ZKbMAA==";

PCCERT_CONTEXT untrusted_root() {
    DWORD size = 0;
    REQUIRE(::CryptStringToBinaryA(k_untrusted_root_b64, 0, CRYPT_STRING_BASE64, nullptr, &size, nullptr, nullptr));
    std::vector<BYTE> der(size);
    REQUIRE(::CryptStringToBinaryA(k_untrusted_root_b64, 0, CRYPT_STRING_BASE64, der.data(), &size, nullptr, nullptr));
    const PCCERT_CONTEXT cert = ::CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), size);
    REQUIRE(cert != nullptr);
    return cert;
}

PCCERT_CHAIN_CONTEXT machine_chain(PCCERT_CONTEXT cert) {
    CERT_CHAIN_PARA para{};
    para.cbSize = sizeof(para);
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    REQUIRE(::CertGetCertificateChain(HCCE_LOCAL_MACHINE, cert, nullptr, cert->hCertStore, &para, 0, nullptr, &chain));
    return chain;
}

}  // namespace

TEST_CASE("TLS: the chain must end in a root of the local machine's Root store", "[setup][security]") {
    HCERTSTORE machine = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                         CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG |
                                             CERT_STORE_OPEN_EXISTING_FLAG,
                                         L"ROOT");
    REQUIRE(machine != nullptr);
    HCERTSTORE other = ::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);  // e.g. a user's own roots
    REQUIRE(other != nullptr);

    // A machine root whose chain is the root alone.
    PCCERT_CONTEXT root = nullptr;
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    for (PCCERT_CONTEXT c = ::CertEnumCertificatesInStore(machine, nullptr); c != nullptr;
         c = ::CertEnumCertificatesInStore(machine, c)) {
        chain = machine_chain(c);
        if (chain->cChain == 1 && chain->rgpChain[0]->cElement == 1) {
            root = ::CertDuplicateCertificateContext(c);
            ::CertFreeCertificateContext(c);
            break;
        }
        ::CertFreeCertificateChain(chain);
        chain = nullptr;
    }
    REQUIRE(root != nullptr);
    CHECK(chain_root_in_store(chain, machine));
    CHECK_FALSE(chain_root_in_store(chain, other));  // a root trusted elsewhere only
    REQUIRE(::CertAddCertificateContextToStore(other, root, CERT_STORE_ADD_ALWAYS, nullptr));
    CHECK(chain_root_in_store(chain, other));        // matched by thumbprint, not by store or handle
    CHECK_FALSE(chain_root_in_store(nullptr, machine));
    CHECK_FALSE(chain_root_in_store(chain, nullptr));
    // A root is no server certificate for github.com (wrong name, no server-auth chain): refused.
    CHECK_FALSE(verify_machine_trusted_root(root, L"github.com"));

    // A certificate no machine store knows: refused, even once another store holds it.
    PCCERT_CONTEXT stranger = untrusted_root();
    PCCERT_CHAIN_CONTEXT stranger_chain = machine_chain(stranger);
    CHECK_FALSE(chain_root_in_store(stranger_chain, machine));
    REQUIRE(::CertAddCertificateContextToStore(other, stranger, CERT_STORE_ADD_ALWAYS, nullptr));
    CHECK(chain_root_in_store(stranger_chain, other));
    const auto refused = verify_machine_trusted_root(stranger, L"github.com");
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code == Errc::access_denied);
    CHECK_FALSE(verify_machine_trusted_root(nullptr, L"github.com"));

    ::CertFreeCertificateChain(stranger_chain);
    ::CertFreeCertificateContext(stranger);
    ::CertFreeCertificateChain(chain);
    ::CertFreeCertificateContext(root);
    ::CertCloseStore(other, 0);
    ::CertCloseStore(machine, 0);
}

namespace {

// A server certificate for `host` whose issuer NAME is `issuer`'s subject but which is signed by
// an unrelated, freshly generated key: what an attacker can mint without the CA's private key.
// (Paired with a fake root of the same name in a user's own Root store, WinHTTP's user-context
// validation would accept it; the machine check must not.)
PCCERT_CONTEXT forge_server_certificate(PCCERT_CONTEXT issuer, const wchar_t* host) {
    NCRYPT_PROV_HANDLE provider = 0;
    REQUIRE(::NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS);
    auto free_provider = wil::scope_exit([&] { ::NCryptFreeObject(provider); });
    NCRYPT_KEY_HANDLE key = 0;  // no name: an ephemeral key, nothing is persisted
    REQUIRE(::NCryptCreatePersistedKey(provider, &key, NCRYPT_RSA_ALGORITHM, nullptr, 0, 0) == ERROR_SUCCESS);
    auto free_key = wil::scope_exit([&] { ::NCryptFreeObject(key); });
    DWORD bits = 2048;
    REQUIRE(::NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits), sizeof(bits), 0) ==
            ERROR_SUCCESS);
    REQUIRE(::NCryptFinalizeKey(key, 0) == ERROR_SUCCESS);

    DWORD public_size = 0;
    REQUIRE(::CryptExportPublicKeyInfo(key, 0, X509_ASN_ENCODING, nullptr, &public_size));
    std::vector<BYTE> public_info(public_size);
    REQUIRE(::CryptExportPublicKeyInfo(key, 0, X509_ASN_ENCODING,
                                       reinterpret_cast<PCERT_PUBLIC_KEY_INFO>(public_info.data()), &public_size));

    const std::wstring x500 = std::wstring(L"CN=") + host;
    DWORD name_size = 0;
    REQUIRE(::CertStrToNameW(X509_ASN_ENCODING, x500.c_str(), CERT_X500_NAME_STR, nullptr, nullptr, &name_size, nullptr));
    std::vector<BYTE> name(name_size);
    REQUIRE(::CertStrToNameW(X509_ASN_ENCODING, x500.c_str(), CERT_X500_NAME_STR, nullptr, name.data(), &name_size,
                             nullptr));

    CERT_ALT_NAME_ENTRY dns{};
    dns.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
    dns.pwszDNSName = const_cast<wchar_t*>(host);
    CERT_ALT_NAME_INFO alt{1, &dns};
    BYTE* alt_der = nullptr;
    DWORD alt_size = 0;
    REQUIRE(::CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &alt, CRYPT_ENCODE_ALLOC_FLAG, nullptr,
                                  &alt_der, &alt_size));
    auto free_alt = wil::scope_exit([&] { ::LocalFree(alt_der); });
    CERT_EXTENSION extension{const_cast<LPSTR>(szOID_SUBJECT_ALT_NAME2), FALSE, {alt_size, alt_der}};

    FILETIME now{};
    ::GetSystemTimeAsFileTime(&now);
    ULARGE_INTEGER t{{now.dwLowDateTime, now.dwHighDateTime}};
    constexpr ULONGLONG k_day = 24ULL * 3600 * 10'000'000;
    ULARGE_INTEGER from{}, to{};
    from.QuadPart = t.QuadPart - k_day;
    to.QuadPart = t.QuadPart + 30 * k_day;

    BYTE serial[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08};
    CRYPT_ALGORITHM_IDENTIFIER algorithm{const_cast<LPSTR>(szOID_RSA_SHA256RSA), {}};
    CERT_INFO info{};
    info.dwVersion = CERT_V3;
    info.SerialNumber = {sizeof(serial), serial};
    info.SignatureAlgorithm = algorithm;
    info.Issuer = issuer->pCertInfo->Subject;  // claims the trusted root as its issuer
    info.NotBefore = {from.LowPart, from.HighPart};
    info.NotAfter = {to.LowPart, to.HighPart};
    info.Subject = {name_size, name.data()};
    info.SubjectPublicKeyInfo = *reinterpret_cast<PCERT_PUBLIC_KEY_INFO>(public_info.data());
    info.cExtension = 1;
    info.rgExtension = &extension;

    DWORD der_size = 0;
    REQUIRE(::CryptSignAndEncodeCertificate(key, 0, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &info, &algorithm,
                                            nullptr, nullptr, &der_size));
    std::vector<BYTE> der(der_size);
    REQUIRE(::CryptSignAndEncodeCertificate(key, 0, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &info, &algorithm,
                                            nullptr, der.data(), &der_size));
    const PCCERT_CONTEXT cert = ::CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), der_size);
    REQUIRE(cert != nullptr);
    return cert;
}

}  // namespace

TEST_CASE("TLS: a forged certificate that only names a machine root as its issuer is refused", "[setup][security]") {
    HCERTSTORE machine = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                         CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG |
                                             CERT_STORE_OPEN_EXISTING_FLAG,
                                         L"ROOT");
    REQUIRE(machine != nullptr);
    auto close_machine = wil::scope_exit([&] { ::CertCloseStore(machine, 0); });

    // A valid, self-contained machine root to impersonate.
    PCCERT_CONTEXT root = nullptr;
    for (PCCERT_CONTEXT c = ::CertEnumCertificatesInStore(machine, nullptr); c != nullptr;
         c = ::CertEnumCertificatesInStore(machine, c)) {
        PCCERT_CHAIN_CONTEXT own = machine_chain(c);
        const bool usable = own->cChain == 1 && own->rgpChain[0]->cElement == 1 && own->TrustStatus.dwErrorStatus == 0;
        ::CertFreeCertificateChain(own);
        if (usable) {
            root = ::CertDuplicateCertificateContext(c);
            ::CertFreeCertificateContext(c);
            break;
        }
    }
    REQUIRE(root != nullptr);
    auto free_root = wil::scope_exit([&] { ::CertFreeCertificateContext(root); });

    const PCCERT_CONTEXT forged = forge_server_certificate(root, L"github.com");
    auto free_forged = wil::scope_exit([&] { ::CertFreeCertificateContext(forged); });
    PCCERT_CHAIN_CONTEXT chain = machine_chain(forged);
    auto free_chain = wil::scope_exit([&] { ::CertFreeCertificateChain(chain); });

    // The chain engine links the forgery to the real root by name, flagging the bad signature:
    // looking only at the root of the chain would accept it.
    INFO("chain trust error status 0x" << std::hex << chain->TrustStatus.dwErrorStatus);
    CHECK(chain_root_in_store(chain, machine));
    CHECK((chain->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_SIGNATURE_VALID) != 0);

    const auto ssl = verify_ssl_chain(chain, L"github.com");
    REQUIRE_FALSE(ssl);
    CHECK(ssl.error().code == Errc::access_denied);
    const auto refused = verify_machine_trusted_root(forged, L"github.com");
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code == Errc::access_denied);
    CHECK_FALSE(verify_ssl_chain(nullptr, L"github.com"));
}

TEST_CASE("the signer recorded at installation is required even when unverifiable", "[setup][flow]") {
    FakePlatform platform;
    InstallRecord record{L"C:\\Program Files\\Unmark", ver("0.2.0"), L"C:\\Program Files\\Unmark\\0.2.0",
                         std::string(64, 'b')};
    const auto policy = signer_policy(platform, record, L"C:\\nowhere\\unmark-setup.exe");
    CHECK(policy.sha256 == std::string(64, 'b'));
    record.signer_sha256.clear();
    CHECK(signer_policy(platform, record, L"C:\\nowhere\\unmark-setup.exe").sha256.empty());
}

// Helper for the cross-process lock test below: run by that test as a separate process.
TEST_CASE("(helper) hold the setup lock for a while", "[.lockholder]") {
    // The parent polls with short-lived acquisitions of its own: retry until this one wins.
    auto lock = SetupLock::acquire();
    for (int i = 0; i < 100 && lock->state() != SetupLock::State::acquired; ++i) {
        ::Sleep(50);
        lock = SetupLock::acquire();
    }
    REQUIRE(lock->state() == SetupLock::State::acquired);
    ::Sleep(20000);
}

TEST_CASE("only administrators can create the setup lock", "[setup][platform][security]") {
    auto lock = SetupLock::acquire();
    if (!test::is_elevated()) {
        // A standard (or UAC-filtered) user cannot create the Administrators-bound namespace,
        // so nobody but an administrator can squat the lock.
        CHECK(lock->state() == SetupLock::State::unavailable);
        INFO(lock->detail());
        return;
    }
    REQUIRE(lock->state() == SetupLock::State::acquired);
    lock.reset();

    // Another process holding the lock: this one must see it as held elsewhere.
    wchar_t self[MAX_PATH]{};
    REQUIRE(::GetModuleFileNameW(nullptr, self, MAX_PATH) > 0);
    std::wstring cmdline = L"\"" + std::wstring(self) + L"\" \"[.lockholder]\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    REQUIRE(::CreateProcessW(self, cmdline.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
    wil::unique_handle process(pi.hProcess);
    wil::unique_handle thread(pi.hThread);
    auto stop_holder = wil::scope_exit([&] {
        ::TerminateProcess(process.get(), 0);
        ::WaitForSingleObject(process.get(), 10000);
    });
    SetupLock::State seen = SetupLock::State::acquired;
    for (int i = 0; i < 100 && seen != SetupLock::State::held_elsewhere; ++i) {
        ::Sleep(100);
        seen = SetupLock::acquire()->state();
    }
    CHECK(seen == SetupLock::State::held_elsewhere);
    stop_holder.reset();
    CHECK(SetupLock::acquire()->state() == SetupLock::State::acquired);  // released with the holder
}

TEST_CASE("child processes run by absolute path with bounded waits", "[setup][platform]") {
    const auto cmd = system_directory() + L"\\cmd.exe";
    ProcessOptions capture;
    capture.capture_output = true;
    capture.timeout = std::chrono::seconds(30);
    const auto echo = run_process(cmd, L"/d /c echo hello", capture);
    REQUIRE(echo);
    CHECK(echo->exit_code == 0);
    CHECK(echo->output.starts_with("hello"));

    const auto code = run_process(cmd, L"/d /c exit 7", capture);
    REQUIRE(code);
    CHECK(code->exit_code == 7);

    ProcessOptions brief;
    brief.timeout = std::chrono::milliseconds(300);
    brief.capture_output = true;
    const auto slow = run_process(system_directory() + L"\\ping.exe", L"-n 30 127.0.0.1", brief);
    REQUIRE_FALSE(slow);
    CHECK(slow.error().code == Errc::timeout);

    CHECK_FALSE(run_process(L"cmd.exe", L"/c exit 0"));  // never searched on PATH
}

TEST_CASE("release assets download through the GitHub redirect", "[.network][setup]") {
    // Any public release asset exercises the github.com -> *.githubusercontent.com hop.
    HttpRequest req;
    req.url = "https://github.com/catchorg/Catch2/releases/download/v3.7.1/catch_amalgamated.hpp";
    req.max_bytes = 8 * 1024 * 1024;
    std::uint64_t bytes = 0;
    const auto r = http_get(req, [&](std::span<const std::byte> chunk) -> Status {
        bytes += chunk.size();
        return {};
    });
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(r->bytes == bytes);
    CHECK(bytes > 1000);
    CHECK(r->final_url.find(".githubusercontent.com/") != std::string::npos);

    req.max_bytes = 1000;  // the cap aborts the transfer
    CHECK_FALSE(http_get(req, [](std::span<const std::byte>) -> Status { return {}; }));
}

TEST_CASE("check for updates against GitHub", "[.network][setup]") {
    test::RegKeySandbox reg;
    SystemPlatformConfig cfg;
    cfg.hive = HKEY_CURRENT_USER;
    cfg.install_key = reg.subkey() + L"\\Install";
    SystemPlatform platform(cfg);
    const auto c = check_for_update(platform);
    REQUIRE(c);
    CHECK(c->reference == own_version());
    if (c->latest) CHECK(c->update_available == (c->latest->version > own_version()));
}
