#include <catch2/catch_test_macros.hpp>

#include "unmark/persist/migrations.hpp"
#include "unmark/persist/repositories.hpp"

using namespace unmark;
using namespace unmark::db;

namespace {
Database fresh() {
    auto db = Database::open_memory();
    REQUIRE(db);
    REQUIRE(apply_embedded_migrations(*db));
    return std::move(*db);
}

AuditEntry entry(std::string action, std::optional<SessionId> session = std::nullopt) {
    AuditEntry e;
    e.action = std::move(action);
    e.session_id = session;
    e.stage = 3;
    e.actor_sid = "S-1-5-18";
    e.target = "C:\\Program Files\\Contoso\\app.exe";
    e.outcome = AuditOutcome::success;
    e.detail_json = R"({"bytes":1234})";
    return e;
}
}  // namespace

TEST_CASE("audit log builds a verifiable hash chain", "[audit]") {
    auto db = fresh();
    AuditLog log(db);
    const auto id1 = log.append(entry("uninstall.file.quarantine", 7));
    const auto id2 = log.append(entry("uninstall.file.delete", 7));
    const auto id3 = log.append(entry("uninstall.registry.restore", 8));
    REQUIRE(id1);
    REQUIRE(id2);
    REQUIRE(id3);
    CHECK(*id2 > *id1);

    const auto all = log.query({});
    REQUIRE(all);
    REQUIRE(all->size() == 3);
    CHECK((*all)[0].id == *id3);  // newest first
    CHECK((*all)[2].prev_hash == AuditLog::k_genesis_hash);
    CHECK((*all)[1].prev_hash == (*all)[2].row_hash);
    CHECK((*all)[0].prev_hash == (*all)[1].row_hash);

    AuditFilter by_session;
    by_session.session_id = 7;
    CHECK(log.count(by_session).value() == 2);

    const auto v = log.verify();
    REQUIRE(v);
    CHECK(v->valid);
    CHECK(v->rows_checked == 3);
}

TEST_CASE("audit rows are append-only", "[audit]") {
    auto db = fresh();
    AuditLog log(db);
    REQUIRE(log.append(entry("a")));
    CHECK_FALSE(db.exec("UPDATE audit_logs SET outcome = 'failure'"));
    CHECK_FALSE(db.exec("DELETE FROM audit_logs"));
    CHECK(log.count({}).value() == 1);
}

TEST_CASE("offline tampering is detected by chain verification", "[audit]") {
    auto db = fresh();
    AuditLog log(db);
    REQUIRE(log.append(entry("a")));
    const auto victim = log.append(entry("b"));
    REQUIRE(victim);
    REQUIRE(log.append(entry("c")));

    SECTION("modified row") {
        REQUIRE(db.exec("DROP TRIGGER trg_audit_logs_no_update"));
        REQUIRE(db.exec("UPDATE audit_logs SET target = 'C:\\innocent.txt' WHERE id = " + std::to_string(*victim)));
        const auto v = log.verify();
        REQUIRE(v);
        CHECK_FALSE(v->valid);
        CHECK(v->first_bad_id == *victim);
    }
    SECTION("removed row") {
        REQUIRE(db.exec("DROP TRIGGER trg_audit_logs_no_delete"));
        REQUIRE(db.exec("DELETE FROM audit_logs WHERE id = " + std::to_string(*victim)));
        const auto v = log.verify();
        REQUIRE(v);
        CHECK_FALSE(v->valid);
        CHECK(v->reason.find("link") != std::string::npos);
    }
}

TEST_CASE("tail truncation is detected against an external head anchor", "[audit]") {
    auto db = fresh();
    AuditLog log(db);
    REQUIRE(log.append(entry("a")));
    REQUIRE(log.append(entry("b")));
    const auto anchor = log.head();
    REQUIRE(anchor);
    CHECK(anchor->rows == 2);
    CHECK(log.verify(*anchor)->valid);

    REQUIRE(db.exec("DROP TRIGGER trg_audit_logs_no_delete"));
    REQUIRE(db.exec("DELETE FROM audit_logs WHERE id = " + std::to_string(anchor->last_id)));
    CHECK(log.verify()->valid);  // without an anchor the shortened chain still looks fine
    const auto v = log.verify(*anchor);
    REQUIRE(v);
    CHECK_FALSE(v->valid);
    CHECK(v->reason.find("truncated") != std::string::npos);
}

TEST_CASE("REPLACE cannot bypass the append-only triggers", "[audit]") {
    auto db = fresh();
    AuditLog log(db);
    const auto id = log.append(entry("a"));
    REQUIRE(id);
    CHECK_FALSE(db.exec("INSERT OR REPLACE INTO audit_logs (id, ts, action, outcome, prev_hash, row_hash) VALUES (" +
                        std::to_string(*id) + ", 1, 'forged', 'info', '" + std::string(64, '0') + "', '" +
                        std::string(64, '1') + "')"));
    CHECK(log.query({})->at(0).action == "a");
}

TEST_CASE("a keyed chain cannot be verified or forged without the key", "[audit]") {
    auto db = fresh();
    std::vector<std::byte> key(32, std::byte{0x5A});
    AuditLog keyed(db, key);
    REQUIRE(keyed.append(entry("a")));
    REQUIRE(keyed.append(entry("b")));
    CHECK(keyed.verify()->valid);
    CHECK_FALSE(AuditLog(db).verify()->valid);
    CHECK_FALSE(AuditLog(db, std::vector<std::byte>(32, std::byte{0x00})).verify()->valid);
}

TEST_CASE("the row hash covers raw bytes of non-UTF-8 targets", "[audit]") {
    auto db = fresh();
    AuditLog log(db);
    auto a = entry("x");
    auto b = entry("x");
    a.target = "C:\\\xED\xA0\x80";  // WTF-8 lone surrogate U+D800
    b.target = "C:\\\xED\xA0\x81";  // U+D801
    CHECK(log.compute_row_hash(a).value() != log.compute_row_hash(b).value());
}

TEST_CASE("audit append validates input", "[audit]") {
    auto db = fresh();
    AuditLog log(db);
    CHECK(log.append(entry("")).error().code == Errc::invalid_argument);
    auto bad = entry("x");
    bad.detail_json = "{not json";
    CHECK(log.append(bad).error().code == Errc::invalid_argument);
    auto no_detail = entry("y");
    no_detail.detail_json.reset();
    CHECK(log.append(no_detail));
}
