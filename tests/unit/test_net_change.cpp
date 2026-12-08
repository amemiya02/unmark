#include <catch2/catch_test_macros.hpp>

#include "unmark/track/net_change.hpp"

using namespace unmark;
using namespace unmark::track;

namespace {

// Authoritative producers (USN FILE_CREATE, snapshot diffs) always state that a created
// object is new; the helpers mirror that unless a test overrides the hint.
ChangeEvent file_ev(ChangeKind kind, std::wstring path, std::uint32_t pid = 100, FileTime ts = 1000,
                    std::optional<bool> existed = std::nullopt) {
    ChangeEvent e;
    e.object_class = ObjectClass::file;
    e.kind = kind;
    e.identity = std::move(path);
    e.pid = pid;
    e.timestamp = ts;
    e.existed_before = (kind == ChangeKind::create && !existed) ? std::optional<bool>(false) : existed;
    return e;
}

ChangeEvent unhinted(ChangeEvent e) {
    e.existed_before.reset();
    return e;
}

ChangeEvent dir_ev(ChangeKind kind, std::wstring path, std::optional<bool> existed = std::nullopt) {
    auto e = file_ev(kind, std::move(path), 100, 1000, existed);
    e.object_class = ObjectClass::directory;
    return e;
}

ChangeEvent rename_ev(ObjectClass c, std::wstring from, std::wstring to, std::optional<bool> dest_existed = false) {
    ChangeEvent e;
    e.object_class = c;
    e.kind = ChangeKind::rename;
    e.identity = std::move(from);
    e.new_identity = std::move(to);
    e.timestamp = 2000;
    e.pid = 100;
    e.existed_before = dest_existed;
    return e;
}

ChangeEvent key_ev(ChangeKind kind, std::wstring key, std::optional<bool> existed = std::nullopt) {
    ChangeEvent e;
    e.object_class = ObjectClass::registry_key;
    e.kind = kind;
    e.identity = std::move(key);
    e.existed_before = (kind == ChangeKind::create && !existed) ? std::optional<bool>(false) : existed;
    return e;
}

ChangeEvent value_ev(ChangeKind kind, std::wstring key, std::wstring value, std::optional<bool> existed = {}) {
    ChangeEvent e;
    e.object_class = ObjectClass::registry_value;
    e.kind = kind;
    e.identity = std::move(key);
    e.value_name = std::move(value);
    e.existed_before = (kind == ChangeKind::create && !existed) ? std::optional<bool>(false) : existed;
    return e;
}

}  // namespace

TEST_CASE("transient Create -> Write -> Delete collapses to a no-op", "[net_change]") {
    NetChangeTracker t;
    t.apply(file_ev(ChangeKind::create, L"C:\\Users\\u\\AppData\\Local\\Temp\\is-1\\setup.tmp"));
    t.apply(file_ev(ChangeKind::modify, L"C:\\Users\\u\\AppData\\Local\\Temp\\is-1\\setup.tmp"));
    t.apply(file_ev(ChangeKind::modify, L"C:\\Users\\u\\AppData\\Local\\Temp\\is-1\\setup.tmp"));
    t.apply(file_ev(ChangeKind::remove, L"C:\\Users\\u\\AppData\\Local\\Temp\\is-1\\setup.tmp"));
    CHECK(t.results().empty());
    CHECK(t.tracked_objects() == 1);
    CHECK(t.net_zero_objects() == 1);
    CHECK(t.stats().events_applied == 4);
}

TEST_CASE("basic net states", "[net_change]") {
    NetChangeTracker t;
    t.apply(file_ev(ChangeKind::create, L"C:\\App\\app.exe", 10, 5));
    t.apply(file_ev(ChangeKind::modify, L"C:\\App\\app.exe", 11, 7));
    t.apply(file_ev(ChangeKind::modify, L"C:\\Windows\\win.ini"));
    t.apply(file_ev(ChangeKind::remove, L"C:\\Old\\legacy.dll"));

    const auto created = t.find(ObjectClass::file, L"c:\\app\\APP.EXE");
    REQUIRE(created);
    CHECK(created->state == NetState::created);
    CHECK(created->pids == std::vector<std::uint32_t>{10, 11});
    CHECK(created->first_seen == 5);
    CHECK(created->last_seen == 7);
    CHECK(created->event_count == 2);

    CHECK(t.find(ObjectClass::file, L"C:\\Windows\\win.ini")->state == NetState::modified);
    CHECK(t.find(ObjectClass::file, L"C:\\Old\\legacy.dll")->state == NetState::deleted);
    CHECK(t.results().size() == 3);
}

TEST_CASE("a pre-existing file deleted and re-created is modified", "[net_change]") {
    NetChangeTracker t;
    t.apply(file_ev(ChangeKind::remove, L"C:\\App\\config.ini"));
    t.apply(file_ev(ChangeKind::create, L"C:\\App\\config.ini"));
    const auto r = t.find(ObjectClass::file, L"C:\\App\\config.ini");
    REQUIRE(r);
    CHECK(r->state == NetState::modified);
}

TEST_CASE("producer existence hints override defaults on first sight", "[net_change]") {
    NetChangeTracker t;
    // Supersede of an existing file (e.g. CREATE_ALWAYS) is a modification.
    t.apply(file_ev(ChangeKind::create, L"C:\\Shared\\common.dll", 1, 1, /*existed=*/true));
    CHECK(t.find(ObjectClass::file, L"C:\\Shared\\common.dll")->state == NetState::modified);
    // A delete reported for an object known to be new is net-zero.
    t.apply(file_ev(ChangeKind::remove, L"C:\\Temp\\x.tmp", 1, 1, /*existed=*/false));
    CHECK_FALSE(t.find(ObjectClass::file, L"C:\\Temp\\x.tmp"));
    // A write to an object known to be new is a creation.
    t.apply(file_ev(ChangeKind::modify, L"C:\\New\\y.dat", 1, 1, /*existed=*/false));
    CHECK(t.find(ObjectClass::file, L"C:\\New\\y.dat")->state == NetState::created);
}

TEST_CASE("identity matching is case-insensitive and keeps the latest spelling", "[net_change]") {
    NetChangeTracker t;
    t.apply(file_ev(ChangeKind::create, L"C:\\Temp\\A.TXT"));
    t.apply(file_ev(ChangeKind::modify, L"c:\\temp\\a.txt"));
    const auto r = t.find(ObjectClass::file, L"C:\\TEMP\\A.txt");
    REQUIRE(r);
    CHECK(r->identity == L"c:\\temp\\a.txt");
    t.apply(file_ev(ChangeKind::remove, L"C:\\temp\\A.txt"));
    CHECK(t.results().empty());
}

TEST_CASE("renames carry content provenance", "[net_change]") {
    SECTION("renaming a file created in-session moves the creation") {
        NetChangeTracker t;
        t.apply(file_ev(ChangeKind::create, L"C:\\App\\tmp123.dll"));
        t.apply(rename_ev(ObjectClass::file, L"C:\\App\\tmp123.dll", L"C:\\App\\real.dll"));
        CHECK_FALSE(t.find(ObjectClass::file, L"C:\\App\\tmp123.dll"));
        const auto r = t.find(ObjectClass::file, L"C:\\App\\real.dll");
        REQUIRE(r);
        CHECK(r->state == NetState::created);
        CHECK_FALSE(r->renamed_from.has_value());
    }
    SECTION("renaming a pre-existing file records where it came from") {
        NetChangeTracker t;
        t.apply(rename_ev(ObjectClass::file, L"C:\\App\\old.cfg", L"C:\\App\\old.cfg.bak"));
        CHECK(t.find(ObjectClass::file, L"C:\\App\\old.cfg")->state == NetState::deleted);
        const auto r = t.find(ObjectClass::file, L"C:\\App\\old.cfg.bak");
        REQUIRE(r);
        CHECK(r->state == NetState::created);
        REQUIRE(r->renamed_from.has_value());
        CHECK(*r->renamed_from == L"C:\\App\\old.cfg");
    }
    SECTION("rename over an existing destination is a modification of the destination") {
        NetChangeTracker t;
        t.apply(file_ev(ChangeKind::create, L"C:\\App\\new.dll"));
        t.apply(rename_ev(ObjectClass::file, L"C:\\App\\new.dll", L"C:\\App\\core.dll", /*dest_existed=*/true));
        CHECK(t.find(ObjectClass::file, L"C:\\App\\core.dll")->state == NetState::modified);
        CHECK_FALSE(t.find(ObjectClass::file, L"C:\\App\\new.dll"));
    }
    SECTION("case-only rename of a pre-existing file is not a change") {
        NetChangeTracker t;
        t.apply(rename_ev(ObjectClass::file, L"C:\\App\\readme.txt", L"C:\\App\\README.txt"));
        CHECK(t.results().empty());
    }
    SECTION("rename without destination is ignored") {
        NetChangeTracker t;
        t.apply(rename_ev(ObjectClass::file, L"C:\\a", L""));
        CHECK(t.stats().events_ignored == 1);
        CHECK(t.results().empty());
    }
}

TEST_CASE("removing a created directory cascades to known descendants", "[net_change]") {
    NetChangeTracker t;
    t.apply(dir_ev(ChangeKind::create, L"C:\\Temp\\extract"));
    t.apply(file_ev(ChangeKind::create, L"C:\\Temp\\extract\\a.bin"));
    t.apply(dir_ev(ChangeKind::create, L"C:\\Temp\\extract\\sub"));
    t.apply(file_ev(ChangeKind::create, L"C:\\Temp\\extract\\sub\\b.bin"));
    t.apply(file_ev(ChangeKind::create, L"C:\\Temp\\extract2\\keep.bin"));  // sibling with shared prefix
    t.apply(dir_ev(ChangeKind::remove, L"C:\\Temp\\extract"));

    const auto r = t.results();
    REQUIRE(r.size() == 1);
    CHECK(r[0].identity == L"C:\\Temp\\extract2\\keep.bin");
    CHECK(t.stats().cascaded == 3);
}

TEST_CASE("removing a pre-existing directory deletes it and nets out its new children", "[net_change]") {
    NetChangeTracker t;
    t.apply(file_ev(ChangeKind::create, L"C:\\Data\\new.txt"));
    t.apply(dir_ev(ChangeKind::remove, L"C:\\Data"));
    const auto r = t.results();
    REQUIRE(r.size() == 1);
    CHECK(r[0].object_class == ObjectClass::directory);
    CHECK(r[0].state == NetState::deleted);
}

TEST_CASE("a pre-existing directory removed and re-created is unchanged", "[net_change]") {
    NetChangeTracker t;
    t.apply(dir_ev(ChangeKind::remove, L"C:\\Cache"));
    t.apply(dir_ev(ChangeKind::create, L"C:\\Cache"));
    CHECK(t.results().empty());
}

TEST_CASE("renaming a directory moves its known descendants", "[net_change]") {
    NetChangeTracker t;
    t.apply(dir_ev(ChangeKind::create, L"C:\\Program Files\\App.tmp"));
    t.apply(file_ev(ChangeKind::create, L"C:\\Program Files\\App.tmp\\bin\\app.exe"));
    t.apply(rename_ev(ObjectClass::directory, L"C:\\Program Files\\App.tmp", L"C:\\Program Files\\App"));

    CHECK_FALSE(t.find(ObjectClass::directory, L"C:\\Program Files\\App.tmp"));
    CHECK_FALSE(t.find(ObjectClass::file, L"C:\\Program Files\\App.tmp\\bin\\app.exe"));
    CHECK(t.find(ObjectClass::directory, L"C:\\Program Files\\App")->state == NetState::created);
    const auto moved = t.find(ObjectClass::file, L"C:\\Program Files\\App\\bin\\app.exe");
    REQUIRE(moved);
    CHECK(moved->state == NetState::created);
    CHECK(moved->identity == L"C:\\Program Files\\App\\bin\\app.exe");
}

TEST_CASE("registry keys and values follow the same rules", "[net_change][registry]") {
    NetChangeTracker t;
    t.apply(key_ev(ChangeKind::create, L"HKLM\\SOFTWARE\\Contoso"));
    t.apply(key_ev(ChangeKind::create, L"HKLM\\SOFTWARE\\Contoso\\Settings"));
    t.apply(value_ev(ChangeKind::create, L"HKLM\\SOFTWARE\\Contoso", L"InstallDir"));
    t.apply(value_ev(ChangeKind::create, L"HKLM\\SOFTWARE\\Contoso\\Settings", L""));
    t.apply(value_ev(ChangeKind::modify, L"HKLM\\SOFTWARE\\Contoso2", L"Other"));  // sibling key
    t.apply(value_ev(ChangeKind::modify, L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", L"Contoso"));

    CHECK(t.find(ObjectClass::registry_value, L"HKLM\\SOFTWARE\\Contoso", L"installdir")->state == NetState::created);
    CHECK(t.find(ObjectClass::registry_value, L"HKLM\\SOFTWARE\\Contoso\\Settings", L"")->state == NetState::created);

    SECTION("deleting the created key nets out the key, subkeys and values") {
        t.apply(key_ev(ChangeKind::remove, L"HKLM\\SOFTWARE\\Contoso"));
        const auto r = t.results();
        REQUIRE(r.size() == 2);
        CHECK(r[0].identity == L"HKLM\\SOFTWARE\\Contoso2");
        CHECK(r[1].value_name == L"Contoso");
    }
    SECTION("opening an existing key is not a change") {
        t.apply(key_ev(ChangeKind::create, L"HKLM\\SOFTWARE\\Microsoft", /*existed=*/true));
        CHECK_FALSE(t.find(ObjectClass::registry_key, L"HKLM\\SOFTWARE\\Microsoft"));
    }
    SECTION("value names are case-insensitive and distinct from the default value") {
        t.apply(value_ev(ChangeKind::remove, L"HKLM\\SOFTWARE\\Contoso", L"INSTALLDIR"));
        CHECK_FALSE(t.find(ObjectClass::registry_value, L"HKLM\\SOFTWARE\\Contoso", L"InstallDir"));
        CHECK(t.find(ObjectClass::registry_key, L"HKLM\\SOFTWARE\\Contoso"));
    }
}

TEST_CASE("PID list is bounded and distinct", "[net_change]") {
    NetChangeTracker t;
    for (std::uint32_t pid = 1; pid <= 20; ++pid) {
        t.apply(file_ev(ChangeKind::modify, L"C:\\busy.log", pid));
        t.apply(file_ev(ChangeKind::modify, L"C:\\busy.log", pid));
    }
    const auto r = t.find(ObjectClass::file, L"C:\\busy.log");
    REQUIRE(r);
    CHECK(r->pids.size() == NetChangeTracker::k_max_pids_per_object);
    CHECK(r->event_count == 40);
}

TEST_CASE("missing existence hints never claim a pre-existing object as created", "[net_change][safety]") {
    NetChangeTracker t;
    // e.g. CREATE_ALWAYS over System32\msvcp140.dll reported without knowledge of prior state
    t.apply(unhinted(file_ev(ChangeKind::create, L"C:\\Windows\\System32\\msvcp140.dll")));
    CHECK(t.find(ObjectClass::file, L"C:\\Windows\\System32\\msvcp140.dll")->state == NetState::modified);
    // RegCreateKeyEx opening an existing key: no change at all.
    t.apply(unhinted(key_ev(ChangeKind::create, L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")));
    CHECK_FALSE(t.find(ObjectClass::registry_key, L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"));
    // Rename onto a destination of unknown prior state is a modification, not a creation.
    t.apply(file_ev(ChangeKind::create, L"C:\\App\\new.tmp"));
    t.apply(rename_ev(ObjectClass::file, L"C:\\App\\new.tmp", L"C:\\App\\shared.dll", std::nullopt));
    CHECK(t.find(ObjectClass::file, L"C:\\App\\shared.dll")->state == NetState::modified);
}

TEST_CASE("renamed pre-existing content records whether it was rewritten first", "[net_change][safety]") {
    NetChangeTracker t;
    t.apply(file_ev(ChangeKind::modify, L"C:\\App\\cfg.ini"));
    t.apply(rename_ev(ObjectClass::file, L"C:\\App\\cfg.ini", L"C:\\App\\cfg.bak"));
    const auto bak = t.find(ObjectClass::file, L"C:\\App\\cfg.bak");
    REQUIRE(bak);
    CHECK(bak->renamed_from == L"C:\\App\\cfg.ini");
    CHECK(bak->origin_modified);

    t.apply(rename_ev(ObjectClass::file, L"C:\\App\\pristine.ini", L"C:\\App\\pristine.bak"));
    CHECK_FALSE(t.find(ObjectClass::file, L"C:\\App\\pristine.bak")->origin_modified);
}

TEST_CASE("trailing separators do not split identities or corrupt renames", "[net_change]") {
    NetChangeTracker t;
    t.apply(dir_ev(ChangeKind::create, L"C:\\A\\", false));
    t.apply(file_ev(ChangeKind::create, L"C:\\A\\x"));
    t.apply(rename_ev(ObjectClass::directory, L"C:\\A\\", L"C:\\B"));
    CHECK(t.find(ObjectClass::file, L"C:\\B\\x"));
    CHECK_FALSE(t.find(ObjectClass::file, L"C:\\Bx"));
    CHECK(t.find(ObjectClass::directory, L"C:\\B\\")->state == NetState::created);
}

TEST_CASE("results are ordered and clear() resets state", "[net_change]") {
    NetChangeTracker t;
    t.apply(file_ev(ChangeKind::create, L"C:\\b"));
    t.apply(file_ev(ChangeKind::create, L"C:\\A"));
    const auto r = t.results();
    REQUIRE(r.size() == 2);
    CHECK(r[0].identity == L"C:\\A");
    t.clear();
    CHECK(t.results().empty());
    CHECK(t.stats().events_applied == 0);
}
