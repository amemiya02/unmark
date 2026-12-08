#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <fstream>

#include "test_support.hpp"
#include "unmark/core/path.hpp"
#include "unmark/snapshot/usn_events.hpp"
#include "unmark/snapshot/usn_journal.hpp"

using namespace unmark;
using namespace unmark::snapshot;

TEST_CASE("cursor JSON round-trips", "[usn]") {
    UsnCursor c;
    c.volume_guid_path = L"\\\\?\\Volume{1234}\\";
    c.root = L"C:\\";
    c.volume_serial = 77;
    c.journal_id = 0x01D9ABCDEF012345ull;
    c.next_usn = 123456789;
    c.lowest_valid_usn = 1000;
    c.max_size = 1u << 25;
    c.taken_at = 133'800'000'000'000'000LL;
    const auto back = usn_cursor_from_json(to_json(c));
    REQUIRE(back);
    CHECK(back->journal_id == c.journal_id);
    CHECK(back->next_usn == c.next_usn);
    CHECK(back->volume_guid_path == c.volume_guid_path);
    CHECK(back->taken_at == c.taken_at);
    CHECK_FALSE(usn_cursor_from_json(nlohmann::json::object()));
}

TEST_CASE("opening a volume journal without elevation fails cleanly", "[usn]") {
    if (test::is_elevated()) {
        SKIP("running elevated");
    }
    test::TempDir dir;
    const auto volumes = journaled_fixed_volumes();
    REQUIRE(volumes);
    const auto vol = volume_for_path(*volumes, dir.wstr());
    REQUIRE(vol);
    const auto j = UsnJournal::open(*vol);
    REQUIRE_FALSE(j);
    CHECK(j.error().code == Errc::access_denied);
}

TEST_CASE("USN delta captures an install-like file sequence", "[usn][admin]") {
    UNMARK_REQUIRE_ELEVATION();
    test::TempDir dir;
    const auto volumes = journaled_fixed_volumes();
    REQUIRE(volumes);
    const auto vol = volume_for_path(*volumes, dir.wstr());
    REQUIRE(vol);
    auto journal = UsnJournal::open(*vol);
    REQUIRE(journal);
    const auto start = journal->query(false);
    REQUIRE(start);

    std::filesystem::create_directories(dir / L"App\\bin");
    { std::ofstream(dir / L"App\\bin\\core.tmp", std::ios::binary) << "payload"; }
    std::filesystem::rename(dir / L"App\\bin\\core.tmp", dir / L"App\\bin\\core.dll");
    { std::ofstream(dir / L"scratch.tmp", std::ios::binary) << "transient"; }
    std::filesystem::remove(dir / L"scratch.tmp");

    const auto end = journal->query(false);
    REQUIRE(end);
    const auto delta = journal->read_range(*start, end->next_usn);
    REQUIRE(delta);
    CHECK_FALSE(delta->truncated);
    CHECK_FALSE(delta->journal_reset);
    REQUIRE_FALSE(delta->records.empty());

    const auto resolver = [&](const FileId128& id) -> std::optional<std::wstring> {
        auto p = journal->path_from_id(id);
        return p ? *p : std::nullopt;
    };
    const auto exists = [](const std::wstring& p) {
        return ::GetFileAttributesW(path::to_extended(p).c_str()) != INVALID_FILE_ATTRIBUTES;
    };
    const auto built = build_change_events(delta->records, resolver, exists);
    track::NetChangeTracker t;
    for (const auto& e : built.events) {
        t.apply(e);
    }
    const auto base = path::normalize(dir.wstr());
    CHECK(t.find(track::ObjectClass::directory, base + L"\\App")->state == track::NetState::created);
    CHECK(t.find(track::ObjectClass::directory, base + L"\\App\\bin")->state == track::NetState::created);
    const auto dll = t.find(track::ObjectClass::file, base + L"\\App\\bin\\core.dll");
    REQUIRE(dll);
    CHECK(dll->state == track::NetState::created);
    CHECK_FALSE(t.find(track::ObjectClass::file, base + L"\\App\\bin\\core.tmp"));
    CHECK_FALSE(t.find(track::ObjectClass::file, base + L"\\scratch.tmp"));
}
