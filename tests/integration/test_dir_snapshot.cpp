#include <catch2/catch_test_macros.hpp>

#include <windows.h>
#include <sddl.h>

#include <fstream>
#include <thread>

#include "test_support.hpp"
#include "unmark/core/path.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/snapshot/dir_snapshot.hpp"

using namespace unmark;
using namespace unmark::snapshot;
using track::NetState;
using track::ObjectClass;

namespace {
// Protected DACL that grants everything except listing to Everyone (the owner keeps
// WRITE_DAC implicitly, so the test can undo it).
PSECURITY_DESCRIPTOR deny_list_descriptor() {
    static PSECURITY_DESCRIPTOR sd = [] {
        PSECURITY_DESCRIPTOR p = nullptr;
        ::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(D;;0x1;;;WD)(A;OICI;FA;;;WD)", SDDL_REVISION_1,
                                                               &p, nullptr);
        return p;
    }();
    return sd;
}
void restore_access(const std::wstring& dir) {
    PSECURITY_DESCRIPTOR p = nullptr;
    ::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;FA;;;WD)", SDDL_REVISION_1, &p, nullptr);
    ::SetFileSecurityW(dir.c_str(), DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, p);
    ::LocalFree(p);
}
}  // namespace

TEST_CASE("directory snapshots diff into net changes", "[dir_snapshot]") {
    test::TempDir dir;
    const auto base = path::normalize(dir.wstr());
    std::filesystem::create_directories(dir / L"keep");
    { std::ofstream(dir / L"keep\\same.txt") << "same"; }
    { std::ofstream(dir / L"keep\\edit.txt") << "v1"; }
    { std::ofstream(dir / L"doomed.txt") << "bye"; }
    std::filesystem::create_directories(dir / L"target");
    REQUIRE(fs::create_junction((dir / L"link").wstring(), (dir / L"target").wstring()));
    { std::ofstream(dir / L"target\\inside.txt") << "x"; }

    const auto before = take_dir_snapshot(dir.wstr());
    REQUIRE(before);
    // The junction is recorded but its target is not traversed through it.
    CHECK(std::any_of(before->entries.begin(), before->entries.end(),
                      [&](const DirEntry& e) { return e.path == base + L"\\link"; }));
    CHECK(std::none_of(before->entries.begin(), before->entries.end(),
                       [&](const DirEntry& e) { return e.path == base + L"\\link\\inside.txt"; }));

    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    { std::ofstream(dir / L"keep\\edit.txt") << "version two"; }
    std::filesystem::remove(dir / L"doomed.txt");
    std::filesystem::create_directories(dir / L"new\\deep");
    { std::ofstream(dir / L"new\\deep\\file.bin") << "payload"; }

    const auto after = take_dir_snapshot(dir.wstr());
    REQUIRE(after);
    track::NetChangeTracker t;
    for (const auto& e : diff_dir_snapshots(*before, *after)) {
        t.apply(e);
    }
    CHECK(t.find(ObjectClass::file, base + L"\\keep\\edit.txt")->state == NetState::modified);
    CHECK(t.find(ObjectClass::file, base + L"\\doomed.txt")->state == NetState::deleted);
    CHECK(t.find(ObjectClass::directory, base + L"\\new")->state == NetState::created);
    CHECK(t.find(ObjectClass::directory, base + L"\\new\\deep")->state == NetState::created);
    CHECK(t.find(ObjectClass::file, base + L"\\new\\deep\\file.bin")->state == NetState::created);
    CHECK_FALSE(t.find(ObjectClass::file, base + L"\\keep\\same.txt"));
    CHECK(t.results().size() == 5);

    // A directory that becomes unreadable yields no phantom removals beneath it.
    std::filesystem::create_directories(dir / L"locked");
    { std::ofstream(dir / L"locked\\inside.txt") << "x"; }
    const auto b2 = take_dir_snapshot(dir.wstr());
    REQUIRE(b2);
    const auto locked = (dir / L"locked").wstring();
    REQUIRE(::SetFileSecurityW(locked.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                               deny_list_descriptor()));
    const auto a2 = take_dir_snapshot(dir.wstr());
    restore_access(locked);
    REQUIRE(a2);
    CHECK_FALSE(a2->incomplete_dirs.empty());
    for (const auto& e : diff_dir_snapshots(*b2, *a2)) {
        CHECK_FALSE(e.identity.starts_with(base + L"\\locked\\"));
    }

    const auto missing = take_dir_snapshot(dir.wstr() + L"\\does-not-exist");
    REQUIRE(missing);
    CHECK(missing->entries.empty());
    CHECK_FALSE(take_dir_snapshot((dir / L"link").wstring()));  // a reparse point is never a scan root
}
