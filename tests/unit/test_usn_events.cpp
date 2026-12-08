#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include "unmark/snapshot/usn_events.hpp"

using namespace unmark;
using namespace unmark::snapshot;
using namespace unmark::snapshot::usn_reason;
using track::NetState;
using track::ObjectClass;

namespace {

constexpr std::uint64_t k_root = 5;
constexpr std::uint64_t k_program_files = 100;

RawUsnRecord rec(std::uint64_t frn, std::uint64_t parent, std::wstring name, std::uint32_t reason, bool dir = false) {
    static std::int64_t usn = 1000;
    RawUsnRecord r;
    r.usn = usn++;
    r.timestamp = r.usn;
    r.frn = FileId128::from_u64(frn);
    r.parent_frn = FileId128::from_u64(parent);
    r.name = std::move(name);
    r.reason = reason;
    r.attributes = dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
    r.major_version = 3;
    return r;
}

std::optional<std::wstring> resolver(const FileId128& id) {
    if (id == FileId128::from_u64(k_root)) return L"C:\\";
    if (id == FileId128::from_u64(k_program_files)) return L"C:\\Program Files";
    return std::nullopt;
}

track::NetChangeTracker fold(const UsnBuildResult& r) {
    track::NetChangeTracker t;
    for (const auto& e : r.events) t.apply(e);
    return t;
}

}  // namespace

TEST_CASE("USN records reconstruct an installer's file system delta", "[usn]") {
    std::vector<RawUsnRecord> records{
        // New directory C:\Program Files\App
        rec(200, k_program_files, L"App", file_create, true),
        rec(200, k_program_files, L"App", file_create | close, true),
        // New file extracted under a temporary name, written, then renamed into place.
        rec(300, 200, L"a.tmp", file_create),
        rec(300, 200, L"a.tmp", file_create | data_extend),
        rec(300, 200, L"a.tmp", file_create | data_extend | close),
        rec(300, 200, L"a.tmp", rename_old_name),
        rec(300, 200, L"a.dll", rename_old_name | rename_new_name),
        rec(300, 200, L"a.dll", rename_old_name | rename_new_name | close),
        // Transient file in the volume root.
        rec(400, k_root, L"x.tmp", file_create),
        rec(400, k_root, L"x.tmp", file_create | data_extend),
        rec(400, k_root, L"x.tmp", file_create | data_extend | file_delete | close),
        // Pre-existing file rewritten.
        rec(500, k_program_files, L"config.ini", data_overwrite),
        rec(500, k_program_files, L"config.ini", data_overwrite | close),
        // Pre-existing directory renamed.
        rec(600, k_program_files, L"Old", rename_old_name, true),
        rec(600, k_program_files, L"Old.bak", rename_old_name | rename_new_name, true),
        // Pre-existing file only touched (attributes): not a content change.
        rec(700, k_program_files, L"readme.txt", basic_info_change | close),
    };
    const auto built = build_change_events(records, resolver, nullptr);
    CHECK(built.records == records.size());
    CHECK(built.unresolved_paths == 0);

    const auto t = fold(built);
    CHECK(t.find(ObjectClass::directory, L"C:\\Program Files\\App")->state == NetState::created);
    const auto dll = t.find(ObjectClass::file, L"C:\\Program Files\\App\\a.dll");
    REQUIRE(dll);
    CHECK(dll->state == NetState::created);
    CHECK_FALSE(t.find(ObjectClass::file, L"C:\\Program Files\\App\\a.tmp"));
    CHECK_FALSE(t.find(ObjectClass::file, L"C:\\x.tmp"));
    CHECK(t.find(ObjectClass::file, L"C:\\Program Files\\config.ini")->state == NetState::modified);
    CHECK(t.find(ObjectClass::directory, L"C:\\Program Files\\Old")->state == NetState::deleted);
    const auto bak = t.find(ObjectClass::directory, L"C:\\Program Files\\Old.bak");
    REQUIRE(bak);
    CHECK(bak->state == NetState::created);
    CHECK(bak->renamed_from == L"C:\\Program Files\\Old");
    CHECK_FALSE(t.find(ObjectClass::file, L"C:\\Program Files\\readme.txt"));
    CHECK(t.results().size() == 5);

    CHECK(built.final_paths.at(FileId128::from_u64(300)) == L"C:\\Program Files\\App\\a.dll");
    CHECK_FALSE(built.final_paths.contains(FileId128::from_u64(400)));
}

TEST_CASE("accumulated reason bits produce one event per change", "[usn]") {
    std::vector<RawUsnRecord> records{
        rec(800, k_program_files, L"log.txt", data_extend),
        rec(800, k_program_files, L"log.txt", data_extend),
        rec(800, k_program_files, L"log.txt", data_extend | close),
        rec(800, k_program_files, L"log.txt", data_extend),  // new handle: a new change
    };
    const auto built = build_change_events(records, resolver, nullptr);
    REQUIRE(built.events.size() == 2);
    CHECK(built.events[0].kind == track::ChangeKind::modify);
}

TEST_CASE("files created in a directory renamed later end up under the new name", "[usn]") {
    std::vector<RawUsnRecord> records{
        rec(900, k_program_files, L"Setup.tmp", file_create | close, true),
        rec(901, 900, L"core.dll", file_create | data_extend | close),
        rec(900, k_program_files, L"Setup.tmp", rename_old_name, true),
        rec(900, k_program_files, L"Contoso", rename_old_name | rename_new_name | close, true),
        rec(902, 900, L"late.dll", file_create | close),
    };
    const auto t = fold(build_change_events(records, resolver, nullptr));
    CHECK(t.find(ObjectClass::file, L"C:\\Program Files\\Contoso\\core.dll")->state == NetState::created);
    CHECK(t.find(ObjectClass::file, L"C:\\Program Files\\Contoso\\late.dll")->state == NetState::created);
    CHECK(t.find(ObjectClass::directory, L"C:\\Program Files\\Contoso")->state == NetState::created);
    CHECK(t.results().size() == 3);
}

TEST_CASE("unresolvable parents are reported, metadata changes are opt-in", "[usn]") {
    std::vector<RawUsnRecord> records{
        rec(1000, 4242, L"orphan.txt", file_create | close),
        rec(1001, k_program_files, L"attrs.txt", security_change | close),
    };
    auto built = build_change_events(records, resolver, nullptr);
    CHECK(built.unresolved_paths >= 1);
    REQUIRE(built.events.size() == 1);
    CHECK(built.events[0].identity.starts_with(L"\\\\?\\unresolved\\"));

    UsnEventOptions opts;
    opts.metadata_counts_as_modify = true;
    built = build_change_events(records, resolver, nullptr, opts);
    CHECK(built.events.size() == 2);
}

TEST_CASE("hard link changes are classified by current existence", "[usn]") {
    std::vector<RawUsnRecord> records{
        rec(1100, k_program_files, L"link.exe", hard_link_change | close),
        rec(1100, k_program_files, L"gone.exe", hard_link_change | close),
    };
    const auto exists = [](const std::wstring& p) { return p == L"C:\\Program Files\\link.exe"; };
    const auto t = fold(build_change_events(records, resolver, exists));
    CHECK(t.find(ObjectClass::file, L"C:\\Program Files\\link.exe")->state == NetState::created);
    CHECK(t.find(ObjectClass::file, L"C:\\Program Files\\gone.exe")->state == NetState::deleted);
}
