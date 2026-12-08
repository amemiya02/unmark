#include <catch2/catch_test_macros.hpp>

#include <windows.h>
#include <sddl.h>

#include <wil/resource.h>

#include "test_support.hpp"
#include "unmark/core/path.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/uninstall/official_uninstaller.hpp"
#include "unmark/uninstall/restart_manager.hpp"
#include "unmark/uninstall/safe_delete.hpp"

using namespace unmark;
using namespace unmark::uninstall;

namespace {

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
        const BOOL made = ::CreateDirectoryW(path::to_extended(path_).c_str(), &sa);
        ::LocalFree(sd);
        REQUIRE(made);
    }
    AdminOnlyDir(const AdminOnlyDir&) = delete;
    AdminOnlyDir& operator=(const AdminOnlyDir&) = delete;
    ~AdminOnlyDir() {
        std::error_code ec;
        std::filesystem::remove_all(path::to_extended(path_), ec);
    }
    // Creates `name` (any name, through the extended form) owned by Administrators.
    std::wstring file(const std::wstring& name, std::string_view content) const {
        const auto p = path_ + L"\\" + name;
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
                                                                       SDDL_REVISION_1, &sd, nullptr));
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        wil::unique_hfile h(::CreateFileW(path::to_extended(p).c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW,
                                          FILE_ATTRIBUTE_NORMAL, nullptr));
        ::LocalFree(sd);
        REQUIRE(h);
        DWORD written = 0;
        REQUIRE(::WriteFile(h.get(), content.data(), static_cast<DWORD>(content.size()), &written, nullptr));
        return p;
    }
    [[nodiscard]] const std::wstring& path() const noexcept { return path_; }

private:
    std::wstring path_;
};

std::wstring pending_renames() {
    wil::unique_hkey key;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, KEY_READ,
                        &key) != ERROR_SUCCESS) {
        return {};
    }
    DWORD size = 0;
    if (::RegQueryValueExW(key.get(), L"PendingFileRenameOperations", nullptr, nullptr, nullptr, &size) !=
        ERROR_SUCCESS) {
        return {};
    }
    std::wstring data(size / sizeof(wchar_t) + 1, L'\0');
    if (::RegQueryValueExW(key.get(), L"PendingFileRenameOperations", nullptr, nullptr,
                           reinterpret_cast<BYTE*>(data.data()), &size) != ERROR_SUCCESS) {
        return {};
    }
    // NUL-separated entries: compare against "|" + name + "|".
    for (auto& c : data) {
        if (c == L'\0') c = L'|';
    }
    return L"|" + data;
}

}  // namespace

TEST_CASE("delete_object removes exactly one object", "[safe_delete]") {
    test::TempDir dir;
    const auto file = dir / L"a.txt";
    test::write_text(file, "x");
    CHECK(delete_object(file.wstring()).outcome == DeleteOutcome::deleted);
    CHECK_FALSE(std::filesystem::exists(file));
    CHECK(delete_object(file.wstring()).outcome == DeleteOutcome::not_found);

    test::write_text(dir / L"ro.txt", "x");
    ::SetFileAttributesW((dir / L"ro.txt").c_str(), FILE_ATTRIBUTE_READONLY);
    CHECK(delete_object((dir / L"ro.txt").wstring()).outcome == DeleteOutcome::deleted);

    test::write_text(dir / L"s.txt", "base");
    test::write_text(dir / L"s.txt:extra", "stream");
    CHECK(delete_object((dir / L"s.txt").wstring() + L":extra").outcome == DeleteOutcome::deleted);
    CHECK(std::filesystem::exists(dir / L"s.txt"));
    CHECK(fs::list_streams((dir / L"s.txt").wstring())->empty());

    std::filesystem::create_directories(dir / L"full\\child");
    CHECK(delete_object((dir / L"full").wstring()).outcome == DeleteOutcome::not_empty);
    CHECK(delete_object((dir / L"full\\child").wstring()).outcome == DeleteOutcome::deleted);
    CHECK(delete_object((dir / L"full").wstring()).outcome == DeleteOutcome::deleted);

    CHECK(delete_object(L"C:\\").outcome == DeleteOutcome::refused);
    CHECK(delete_object(L"relative.txt").outcome == DeleteOutcome::refused);
}

TEST_CASE("junctions are removed as links; their targets survive", "[safe_delete][reparse]") {
    test::TempDir dir;
    std::filesystem::create_directories(dir / L"target");
    test::write_text(dir / L"target\\precious.txt", "keep me");
    const auto link = (dir / L"link").wstring();
    REQUIRE(fs::create_junction(link, (dir / L"target").wstring()));

    const auto r = delete_object(link);
    CHECK(r.outcome == DeleteOutcome::deleted);
    CHECK(r.was_reparse_point);
    CHECK(test::read_text(dir / L"target\\precious.txt") == "keep me");

    // delete_tree of a tree containing a junction never descends into it.
    std::filesystem::create_directories(dir / L"tree\\sub");
    test::write_text(dir / L"tree\\sub\\file.bin", "x");
    REQUIRE(fs::create_junction((dir / L"tree\\escape").wstring(), (dir / L"target").wstring()));
    const auto t = delete_tree((dir / L"tree").wstring());
    CHECK(t.ok());
    CHECK_FALSE(std::filesystem::exists(dir / L"tree"));
    CHECK(test::read_text(dir / L"target\\precious.txt") == "keep me");
}

TEST_CASE("a parent swapped for a junction makes deletion refuse", "[safe_delete][reparse][safety]") {
    test::TempDir dir;
    std::filesystem::create_directories(dir / L"victim");
    test::write_text(dir / L"victim\\x.dll", "victim data");
    // The manifest recorded <dir>\app\x.dll; an attacker replaced "app" with a junction to "victim".
    REQUIRE(fs::create_junction((dir / L"app").wstring(), (dir / L"victim").wstring()));
    const auto r = delete_object((dir / L"app\\x.dll").wstring());
    INFO(r.message);
    CHECK(r.outcome == DeleteOutcome::refused);
    CHECK(test::read_text(dir / L"victim\\x.dll") == "victim data");
}

TEST_CASE("reboot deletions are verified before they are registered", "[safe_delete][reparse][safety]") {
    test::TempDir dir;
    std::filesystem::create_directories(dir / L"victim");
    test::write_text(dir / L"victim\\x.dll", "victim data");
    REQUIRE(fs::create_junction((dir / L"app").wstring(), (dir / L"victim").wstring()));
    // Session Manager deletes by name at boot: a path through a link, or a link itself, is
    // refused before anything is registered (the check runs even without admin rights).
    const auto through = schedule_delete_on_reboot((dir / L"app\\x.dll").wstring());
    REQUIRE_FALSE(through);
    CHECK(through.error().code == Errc::precondition_failed);
    const auto link = schedule_delete_on_reboot((dir / L"app").wstring());
    REQUIRE_FALSE(link);
    CHECK(link.error().code == Errc::precondition_failed);
    CHECK(schedule_delete_on_reboot((dir / L"missing.dll").wstring()).error().code == Errc::not_found);
    CHECK(test::read_text(dir / L"victim\\x.dll") == "victim data");
}

TEST_CASE("reboot deletions are refused where a standard user could redirect them", "[safe_delete][reparse][safety]") {
    // %TEMP% belongs to the current (standard) user: until the restart, the folder holding the
    // file could be emptied and turned into a junction (e.g. to "\RPC Control"), so Session
    // Manager would delete whatever the name then resolves to. Refused before any registry
    // write, so this runs without elevation.
    test::TempDir dir;
    const auto file = (dir / L"app\\locked.dll").wstring();
    test::write_text(file, "x");
    test::write_text(file + L":meta", "stream");
    REQUIRE(is_user_writable_path(file));
    for (const auto& target : {file, file + L":meta", (dir / L"app").wstring()}) {
        INFO(str::to_utf8(target));
        const auto st = schedule_delete_on_reboot(target);
        REQUIRE_FALSE(st);
        CHECK(st.error().code == Errc::precondition_failed);
        CHECK(st.error().message.find("standard user") != std::string::npos);
    }
    CHECK(pending_renames().find(L"\\??\\" + path::normalize(file)) == std::wstring::npos);
    CHECK(test::read_text(file) == "x");
}

TEST_CASE("reboot deletions register the exact verified name and are cancelled by it", "[safe_delete][admin]") {
    UNMARK_REQUIRE_ELEVATION();
    AdminOnlyDir dir;
    // A trailing dot survives only through the extended form.
    const auto file = dir.file(L"trail.", "x");
    REQUIRE(fs::query_file_state(file)->exists);
    REQUIRE_FALSE(is_user_writable_path(file));
    REQUIRE(schedule_delete_on_reboot(file));
    auto cleanup = wil::scope_exit([&] {
        const std::wstring p = file;
        (void)cancel_delete_on_reboot(std::span<const std::wstring>(&p, 1));
        ::DeleteFileW(path::to_extended(file).c_str());
    });
    CHECK(str::icontains(pending_renames(), L"|\\??\\" + file + L"|"));

    // Compared in canonical NT form: the extended spelling and another case match too.
    const std::vector<std::wstring> spelled{L"\\\\?\\" + str::to_lower(file)};
    const auto removed = cancel_delete_on_reboot(spelled);
    REQUIRE(removed);
    CHECK(*removed == 1);
    CHECK_FALSE(str::icontains(pending_renames(), L"|\\??\\" + file + L"|"));
    // Nothing left to cancel: reported, not a silent success.
    const auto again = cancel_delete_on_reboot(spelled);
    REQUIRE_FALSE(again);
    CHECK(again.error().code == Errc::not_found);
}

TEST_CASE("handle-relative primitives never leave the verified directory", "[safe_delete][reparse][safety]") {
    test::TempDir dir;
    std::filesystem::create_directories(dir / L"real\\inner");
    std::filesystem::create_directories(dir / L"victim");
    REQUIRE(fs::create_junction((dir / L"link").wstring(), (dir / L"victim").wstring()));
    CHECK(fs::open_directory_chain((dir / L"real\\inner").wstring(), false));
    CHECK(fs::open_directory_chain((dir / L"link").wstring(), false).error().code == Errc::precondition_failed);
    CHECK(fs::open_directory_chain((dir / L"link\\new").wstring(), true).error().code == Errc::precondition_failed);
    CHECK(std::filesystem::is_empty(dir / L"victim"));

    auto parent = fs::open_directory_chain((dir / L"real").wstring(), false);
    REQUIRE(parent);
    CHECK(fs::open_relative(parent->get(), L"..\\victim", FILE_READ_ATTRIBUTES, 0, fs::Disposition::open)
              .error()
              .code == Errc::invalid_argument);
    auto made = fs::open_relative(parent->get(), L"a.txt", GENERIC_WRITE | DELETE, 0, fs::Disposition::create,
                                  fs::ObjectKind::file);
    REQUIRE(made);
    CHECK(made->created);
    CHECK(fs::open_relative(parent->get(), L"a.txt", FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
                                                                              FILE_SHARE_DELETE,
                            fs::Disposition::create)
              .error()
              .code == Errc::already_exists);
    REQUIRE(fs::rename_relative(made->handle.get(), parent->get(), L"b.txt", false));
    made->handle.reset();
    CHECK(std::filesystem::exists(dir / L"real\\b.txt"));
    CHECK_FALSE(std::filesystem::exists(dir / L"real\\a.txt"));
}

TEST_CASE("files held open without delete sharing report as locked", "[safe_delete][restart_manager]") {
    test::TempDir dir;
    const auto file = (dir / L"busy.dat").wstring();
    test::write_text(file, "x");
    HANDLE h = ::CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    REQUIRE(h != INVALID_HANDLE_VALUE);
    CHECK(delete_object(file).outcome == DeleteOutcome::locked);

    const std::vector<std::wstring> paths{file};
    const auto report = query_locks(paths);
    REQUIRE(report);
    CHECK(std::any_of(report->processes.begin(), report->processes.end(),
                      [](const LockingProcess& p) { return p.pid == ::GetCurrentProcessId(); }));
    ::CloseHandle(h);
    CHECK(delete_object(file).outcome == DeleteOutcome::deleted);
    CHECK(query_locks(paths)->processes.empty());
}
