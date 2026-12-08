#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <algorithm>

#include "test_support.hpp"
#include "unmark/persist/migrations.hpp"
#include "unmark/persist/repositories.hpp"

using namespace unmark;
using namespace unmark::db;

namespace {

Database migrated_memory_db() {
    auto db = Database::open_memory();
    REQUIRE(db);
    const auto version = apply_embedded_migrations(*db);
    REQUIRE(version);
    CHECK(*version >= 1);
    return std::move(*db);
}

InstallSession sample_session(std::wstring name = L"Contoso Photo") {
    InstallSession s;
    s.display_name = std::move(name);
    s.product_name = L"Contoso Photo Editor";
    s.publisher = L"Contoso Ltd.";
    s.state = SessionState::tracking;
    s.user_sid = L"S-1-5-21-1-2-3-1001";
    return s;
}

RegistryValueData sz(std::wstring_view text) {
    RegistryValueData v;
    v.type = REG_SZ;
    const auto* p = reinterpret_cast<const std::byte*>(text.data());
    v.data.assign(p, p + (text.size() + 1) * sizeof(wchar_t));
    return v;
}

}  // namespace

TEST_CASE("migrations are applied once, checksummed and versioned", "[db]") {
    auto db = migrated_memory_db();
    CHECK(current_schema_version(db).value() == 1);
    CHECK(apply_embedded_migrations(db).value() == 1);  // idempotent

    SECTION("an edited migration is detected") {
        REQUIRE(db.exec("UPDATE schema_migrations SET checksum = '" + std::string(64, 'a') + "' WHERE version = 1"));
        const auto r = apply_embedded_migrations(db);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::integrity_violation);
    }
    SECTION("a database from a newer build is refused") {
        REQUIRE(db.exec("INSERT INTO schema_migrations VALUES (999, '999_future', '" + std::string(64, 'b') +
                        "', 0)"));
        const auto r = apply_embedded_migrations(db);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::precondition_failed);
    }
}

TEST_CASE("file databases use WAL, enforce foreign keys and STRICT tables", "[db]") {
    test::TempDir dir;
    auto db = Database::open(dir.path() / L"unmark.db");
    REQUIRE(db);
    REQUIRE(apply_embedded_migrations(*db));
    CHECK(db->pragma_text("PRAGMA journal_mode").value() == "wal");
    CHECK(db->pragma_text("PRAGMA foreign_keys").value() == "1");
    CHECK(db->pragma_text("PRAGMA synchronous").value() == "2");  // FULL

    // STRICT: a text value in an INTEGER column is rejected.
    CHECK_FALSE(db->exec("INSERT INTO settings (key, value_json, updated_at) VALUES ('k', '1', 'not-a-number')"));
    // Foreign keys: artifacts cannot reference a missing session.
    const auto orphan = db->exec(
        "INSERT INTO file_artifacts (session_id, path, path_key, op_type, attribution, confidence) "
        "VALUES (424242, 'C:\\x', 'C:\\X', 'created', 'process', 'high')");
    REQUIRE_FALSE(orphan);
    CHECK(orphan.error().code == Errc::conflict);
}

TEST_CASE("sessions: insert, read, update, filter and delete", "[db]") {
    auto db = migrated_memory_db();
    SessionRepository sessions(db);

    auto a = sample_session(L"Contoso Photo");
    auto b = sample_session(L"Fabrikam 100%_Tools");
    b.publisher = L"Fabrikam";
    REQUIRE(sessions.insert(a));
    REQUIRE(sessions.insert(b));
    CHECK(a.id > 0);
    CHECK(is_uuid(a.uuid));
    CHECK(a.created_at > 0);

    auto loaded = sessions.get(a.id);
    REQUIRE(loaded);
    CHECK(loaded->display_name == L"Contoso Photo");
    CHECK(loaded->publisher == L"Contoso Ltd.");
    CHECK(loaded->state == SessionState::tracking);
    CHECK_FALSE(loaded->ended_at.has_value());

    loaded->state = SessionState::completed;
    loaded->ended_at = loaded->started_at + 10;
    loaded->stats_json = R"({"files":3})";
    loaded->msi_product_code = L"{11111111-2222-3333-4444-555555555555}";
    REQUIRE(sessions.update(*loaded));
    CHECK(sessions.get(a.id)->stats_json == R"({"files":3})");

    SessionFilter f;
    CHECK(sessions.count(f).value() == 2);
    f.state = SessionState::completed;
    CHECK(sessions.count(f).value() == 1);
    f = {};
    f.search = L"100%_";  // LIKE wildcards are escaped
    const auto found = sessions.list(f);
    REQUIRE(found);
    REQUIRE(found->size() == 1);
    CHECK((*found)[0].id == b.id);

    REQUIRE(sessions.set_state(b.id, SessionState::failed, "baseline failed"));
    CHECK(sessions.get(b.id)->error_message == "baseline failed");

    REQUIRE(sessions.remove(a.id));
    CHECK_FALSE(sessions.find(a.id).value().has_value());
    CHECK(sessions.get(a.id).error().code == Errc::not_found);
    CHECK(sessions.remove(a.id).error().code == Errc::not_found);

    auto bad = sample_session(L"x");
    bad.installer_sha256 = "short";
    CHECK_FALSE(sessions.insert(bad));  // CHECK constraint on hash length
}

TEST_CASE("artifacts round-trip with exact registry Before-State", "[db]") {
    auto db = migrated_memory_db();
    SessionRepository sessions(db);
    ArtifactRepository artifacts(db);
    auto s = sample_session();
    REQUIRE(sessions.insert(s));

    std::wstring odd_name = L"C:\\Program Files\\Contoso\\\u5b89\u88c5";
    odd_name.push_back(static_cast<wchar_t>(0xD800));  // lone surrogate survives (WTF-8)

    std::vector<FileArtifact> files(3);
    files[0].session_id = s.id;
    files[0].path = L"C:\\Program Files\\Contoso\\app.exe";
    files[0].op = OpType::created;
    files[0].post_install_sha256 = std::string(64, 'c');
    files[0].post_install_size = 1234;
    files[0].post_install_mtime = 42;
    files[0].hard_link_count = 1;
    files[0].provenance = {Attribution::process, Confidence::high, 4321u, false, "", 10, 20};
    files[1].session_id = s.id;
    files[1].path = odd_name;
    files[1].is_directory = true;
    files[1].provenance.attribution = Attribution::broker;
    files[2].session_id = s.id;
    files[2].path = L"C:\\Program Files\\Contoso\\link";
    files[2].is_reparse_point = true;
    files[2].reparse_tag = 0xA0000003;  // IO_REPARSE_TAG_MOUNT_POINT
    files[2].reparse_target = L"D:\\Target";
    files[2].stream_name = L"Zone.Identifier";
    REQUIRE(artifacts.insert_files(files));
    CHECK(files[0].id > 0);
    CHECK(files[2].id > files[1].id);

    std::vector<RegistryArtifact> reg(4);
    reg[0] = {0, s.id, L"HKLM", L"SOFTWARE\\Contoso", RegistryArtifactKind::key, std::nullopt, 64, OpType::created};
    reg[1] = {0, s.id, L"HKLM", L"SOFTWARE\\Contoso", RegistryArtifactKind::value, L"InstallDir", 64,
              OpType::created, std::nullopt, sz(L"C:\\Program Files\\Contoso")};
    reg[2] = {0, s.id, L"HKU", L"S-1-5-21-1-2-3-1001\\Environment", RegistryArtifactKind::value, L"Path", 64,
              OpType::modified, sz(L"C:\\a"), sz(L"C:\\a;C:\\b")};
    reg[3] = {0, s.id, L"HKLM", L"SOFTWARE\\WOW6432Node\\Contoso", RegistryArtifactKind::value, L"", 32,
              OpType::deleted, RegistryValueData{REG_BINARY, {}}, std::nullopt};
    REQUIRE(artifacts.insert_registry(reg));

    std::vector<SystemArtifact> sys(1);
    sys[0].session_id = s.id;
    sys[0].type = SystemArtifactType::service;
    sys[0].identifier = L"ContosoUpdater";
    sys[0].op = OpType::created;
    sys[0].after_json = R"({"startType":"auto","binaryPath":"C:\\Program Files\\Contoso\\upd.exe"})";
    REQUIRE(artifacts.insert_system(sys));

    std::vector<SessionProcess> procs(2);
    procs[0] = {0, s.id, 100, std::nullopt, L"C:\\setup.exe", L"setup.exe /S", 5, 9, 0u, true, false};
    procs[1] = {0, s.id, 200, 100u, L"C:\\Windows\\System32\\msiexec.exe", L"msiexec /V", 6, std::nullopt,
                std::nullopt, false, true};
    REQUIRE(artifacts.insert_processes(procs));
    REQUIRE(artifacts.insert_processes(procs));  // upsert: no duplicates

    const auto counts = artifacts.counts(s.id);
    REQUIRE(counts);
    CHECK(counts->files == 2);
    CHECK(counts->directories == 1);
    CHECK(counts->registry_keys == 1);
    CHECK(counts->registry_values == 3);
    CHECK(counts->system == 1);
    CHECK(counts->processes == 2);

    const auto loaded_files = artifacts.files(s.id, true);
    REQUIRE(loaded_files);
    REQUIRE(loaded_files->size() == 3);
    const auto& app = (*loaded_files)[0];
    CHECK(app.path == L"C:\\Program Files\\Contoso\\app.exe");
    CHECK(app.post_install_size == 1234u);
    CHECK(app.provenance.pid == 4321u);
    CHECK(app.provenance.confidence == Confidence::high);
    const auto found_odd = std::find_if(loaded_files->begin(), loaded_files->end(),
                                        [&](const FileArtifact& f) { return f.is_directory; });
    REQUIRE(found_odd != loaded_files->end());
    CHECK(found_odd->path == odd_name);

    const auto loaded_reg = artifacts.registry(s.id, true);
    REQUIRE(loaded_reg);
    REQUIRE(loaded_reg->size() == 4);
    const auto path_it = std::find_if(loaded_reg->begin(), loaded_reg->end(), [](const RegistryArtifact& r) {
        return r.value_name && *r.value_name == L"Path";
    });
    REQUIRE(path_it != loaded_reg->end());
    REQUIRE(path_it->before.has_value());
    CHECK(*path_it->before == sz(L"C:\\a"));
    CHECK(*path_it->after == sz(L"C:\\a;C:\\b"));
    const auto empty_it = std::find_if(loaded_reg->begin(), loaded_reg->end(),
                                       [](const RegistryArtifact& r) { return r.op == OpType::deleted; });
    REQUIRE(empty_it != loaded_reg->end());
    REQUIRE(empty_it->before.has_value());  // zero-length blob is not NULL
    CHECK(empty_it->before->data.empty());
    CHECK(empty_it->wow64_view == 32);
    CHECK(*empty_it->value_name == L"");

    const auto loaded_sys = artifacts.system(s.id, false);
    REQUIRE(loaded_sys);
    REQUIRE(loaded_sys->size() == 1);
    CHECK((*loaded_sys)[0].identifier == L"ContosoUpdater");
    CHECK((*loaded_sys)[0].after_json->find("upd.exe") != std::string::npos);

    const auto loaded_procs = artifacts.processes(s.id);
    REQUIRE(loaded_procs);
    REQUIRE(loaded_procs->size() == 2);
    CHECK((*loaded_procs)[1].parent_pid == 100u);
    CHECK((*loaded_procs)[1].is_broker);

    SECTION("schema invariants reject unsafe rows") {
        // A modified value without its Before-State would make restoration impossible.
        std::vector<RegistryArtifact> bad(1);
        bad[0] = {0, s.id, L"HKLM", L"SOFTWARE\\X", RegistryArtifactKind::value, L"V", 64, OpType::modified,
                  std::nullopt, sz(L"after")};
        CHECK_FALSE(artifacts.insert_registry(bad));
        // Duplicate path within a session.
        std::vector<FileArtifact> dup(1);
        dup[0] = files[0];
        const auto r = artifacts.insert_files(dup);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::conflict);
    }
    SECTION("quarantine path updates and cascading delete") {
        REQUIRE(artifacts.set_file_quarantine_path(files[0].id, L"vault\\abc.uqv"));
        CHECK(artifacts.file_by_id(files[0].id).value()->quarantine_path == L"vault\\abc.uqv");
        REQUIRE(sessions.remove(s.id));
        CHECK(artifacts.counts(s.id)->files == 0);
        CHECK(artifacts.processes(s.id)->empty());
    }
}

TEST_CASE("transactions roll back unless committed and nest via savepoints", "[db]") {
    auto db = migrated_memory_db();
    SessionRepository sessions(db);
    {
        auto tx = db.transaction();
        REQUIRE(tx);
        auto s = sample_session(L"rolled back");
        REQUIRE(sessions.insert(s));
    }
    CHECK(sessions.count({}).value() == 0);
    {
        auto outer = db.transaction();
        REQUIRE(outer);
        auto s1 = sample_session(L"kept");
        REQUIRE(sessions.insert(s1));
        {
            auto inner = db.transaction();
            REQUIRE(inner);
            auto s2 = sample_session(L"inner rolled back");
            REQUIRE(sessions.insert(s2));
        }
        REQUIRE(outer->commit());
    }
    const auto all = sessions.list({});
    REQUIRE(all);
    REQUIRE(all->size() == 1);
    CHECK((*all)[0].display_name == L"kept");
    CHECK_FALSE(db.in_transaction());
}

TEST_CASE("prepare rejects multiple statements", "[db]") {
    auto db = migrated_memory_db();
    CHECK_FALSE(db.prepare("SELECT 1; SELECT 2"));
    CHECK(db.prepare("SELECT 1;  "));
}
