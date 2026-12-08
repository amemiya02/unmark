#include <format>

#include "unmark/core/uuid.hpp"
#include "unmark/persist/repositories.hpp"

namespace unmark::db {

namespace {

template <class E>
Result<E> parse(const std::string& text, std::string_view column) {
    if (const auto v = enum_parse<E>(text)) {
        return *v;
    }
    return fail(Errc::integrity_violation, std::format("unexpected value '{}' in {}", text, column));
}

std::int64_t limit_of(std::int64_t l) { return l < 0 ? -1 : l; }

constexpr std::string_view k_quarantine_columns =
    "id, uuid, session_id, run_id, entry_kind, original_identifier, vault_file, plaintext_sha256, plaintext_size, "
    "ciphertext_size, metadata_json, state, created_at, expires_at, restored_at, purged_at";

Result<QuarantineEntry> read_entry(const Statement& q) {
    QuarantineEntry e;
    e.id = q.int64(0);
    e.uuid = q.text(1);
    e.session_id = q.opt_int64(2);
    e.run_id = q.opt_int64(3);
    UM_TRY_ASSIGN(e.kind, parse<QuarantineKind>(q.text(4), "quarantine_entries.entry_kind"));
    e.original_identifier = q.wtext(5);
    e.vault_file = q.wtext(6);
    e.plaintext_sha256 = q.text(7);
    e.plaintext_size = static_cast<std::uint64_t>(q.int64(8));
    e.ciphertext_size = static_cast<std::uint64_t>(q.int64(9));
    e.metadata_json = q.text(10);
    UM_TRY_ASSIGN(e.state, parse<QuarantineState>(q.text(11), "quarantine_entries.state"));
    e.created_at = q.int64(12);
    e.expires_at = q.int64(13);
    e.restored_at = q.opt_int64(14);
    e.purged_at = q.opt_int64(15);
    return e;
}

constexpr std::string_view k_quarantine_where =
    " WHERE (?1 IS NULL OR session_id = ?1) AND (?2 IS NULL OR run_id = ?2) AND (?3 IS NULL OR state = ?3)";

Status bind_filter(Statement& q, const QuarantineFilter& f) {
    std::optional<std::string_view> state;
    if (f.state) state = enum_name(*f.state);
    return q.bind_all(f.session_id, f.run_id, state);
}

constexpr std::string_view k_run_columns =
    "id, uuid, session_id, state, current_stage, plan_json, result_json, requested_by_sid, reboot_required, "
    "created_at, started_at, ended_at";

Result<UninstallRun> read_run(const Statement& q) {
    UninstallRun r;
    r.id = q.int64(0);
    r.uuid = q.text(1);
    r.session_id = q.int64(2);
    UM_TRY_ASSIGN(r.state, parse<RunState>(q.text(3), "uninstall_runs.state"));
    r.current_stage = static_cast<int>(q.int64(4));
    r.plan_json = q.text(5);
    r.result_json = q.text(6);
    r.requested_by_sid = q.text(7);
    r.reboot_required = q.int64(8) != 0;
    r.created_at = q.int64(9);
    r.started_at = q.opt_int64(10);
    r.ended_at = q.opt_int64(11);
    return r;
}

}  // namespace

Result<std::int64_t> QuarantineRepository::insert(QuarantineEntry& e) {
    std::scoped_lock lock(db_.mutex());
    if (e.uuid.empty()) {
        e.uuid = new_uuid();
    }
    if (e.created_at == 0) {
        e.created_at = now_filetime();
    }
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "INSERT INTO quarantine_entries (uuid, session_id, run_id, entry_kind, original_identifier, vault_file, "
        "plaintext_sha256, plaintext_size, ciphertext_size, metadata_json, state, created_at, expires_at) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) RETURNING id"));
    std::optional<std::string> metadata;
    if (!e.metadata_json.empty()) metadata = e.metadata_json;
    UM_TRY(q.bind_all(e.uuid, e.session_id, e.run_id, enum_name(e.kind), e.original_identifier, e.vault_file,
                      e.plaintext_sha256, static_cast<std::int64_t>(e.plaintext_size),
                      static_cast<std::int64_t>(e.ciphertext_size), metadata, enum_name(e.state), e.created_at,
                      e.expires_at));
    UM_TRY_ASSIGN(const bool row, q.step());
    if (!row) {
        return fail(Errc::database, "insert quarantine_entries returned no id");
    }
    e.id = q.int64(0);
    return e.id;
}

Result<std::optional<QuarantineEntry>> QuarantineRepository::find(std::int64_t id) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM quarantine_entries WHERE id = ?1", k_quarantine_columns)));
    UM_TRY(q.bind(1, id));
    UM_TRY_ASSIGN(const bool row, q.step());
    if (!row) {
        return std::optional<QuarantineEntry>{};
    }
    UM_TRY_ASSIGN(auto e, read_entry(q));
    return std::optional<QuarantineEntry>(std::move(e));
}

Result<std::vector<QuarantineEntry>> QuarantineRepository::list(const QuarantineFilter& f) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM quarantine_entries{} ORDER BY id LIMIT ?4 OFFSET ?5",
                                                  k_quarantine_columns, k_quarantine_where)));
    UM_TRY(bind_filter(q, f));
    UM_TRY(q.bind(4, limit_of(f.page.limit)));
    UM_TRY(q.bind(5, f.page.offset));
    std::vector<QuarantineEntry> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        UM_TRY_ASSIGN(auto e, read_entry(q));
        out.push_back(std::move(e));
    }
    return out;
}

Result<std::int64_t> QuarantineRepository::count(const QuarantineFilter& f) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT count(*) FROM quarantine_entries{}", k_quarantine_where)));
    UM_TRY(bind_filter(q, f));
    UM_TRY_ASSIGN(const bool row, q.step());
    return row ? q.int64(0) : 0;
}

Result<std::int64_t> QuarantineRepository::stored_bytes() {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare("SELECT coalesce(sum(ciphertext_size), 0) FROM quarantine_entries "
                                      "WHERE state = 'stored'"));
    UM_TRY_ASSIGN(const bool row, q.step());
    return row ? q.int64(0) : 0;
}

Result<std::vector<QuarantineEntry>> QuarantineRepository::expired(FileTime now) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format(
                              "SELECT {} FROM quarantine_entries WHERE state = 'stored' AND expires_at <= ?1 ORDER BY id",
                              k_quarantine_columns)));
    UM_TRY(q.bind(1, now));
    std::vector<QuarantineEntry> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        UM_TRY_ASSIGN(auto e, read_entry(q));
        out.push_back(std::move(e));
    }
    return out;
}

Status QuarantineRepository::set_state(std::int64_t id, QuarantineState state, FileTime at) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "UPDATE quarantine_entries SET state = ?1, "
        "restored_at = CASE WHEN ?1 = 'restored' THEN ?2 ELSE restored_at END, "
        "purged_at = CASE WHEN ?1 = 'purged' THEN ?2 ELSE purged_at END WHERE id = ?3"));
    UM_TRY(q.bind_all(enum_name(state), at, id));
    UM_TRY(q.exec());
    if (db_.changes() != 1) {
        return fail(Errc::not_found, std::format("quarantine entry {} does not exist", id));
    }
    return {};
}

Result<RunId> RunRepository::insert(UninstallRun& r) {
    std::scoped_lock lock(db_.mutex());
    if (r.uuid.empty()) {
        r.uuid = new_uuid();
    }
    if (r.created_at == 0) {
        r.created_at = now_filetime();
    }
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "INSERT INTO uninstall_runs (uuid, session_id, state, current_stage, plan_json, result_json, requested_by_sid, "
        "reboot_required, created_at, started_at, ended_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) "
        "RETURNING id"));
    std::optional<std::string> result;
    if (!r.result_json.empty()) result = r.result_json;
    UM_TRY(q.bind_all(r.uuid, r.session_id, enum_name(r.state), r.current_stage, r.plan_json, result,
                      r.requested_by_sid, r.reboot_required, r.created_at, r.started_at, r.ended_at));
    UM_TRY_ASSIGN(const bool row, q.step());
    if (!row) {
        return fail(Errc::database, "insert uninstall_runs returned no id");
    }
    r.id = q.int64(0);
    return r.id;
}

Status RunRepository::update(const UninstallRun& r) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "UPDATE uninstall_runs SET state = ?1, current_stage = ?2, plan_json = ?3, result_json = ?4, "
        "reboot_required = ?5, started_at = ?6, ended_at = ?7 WHERE id = ?8"));
    std::optional<std::string> result;
    if (!r.result_json.empty()) result = r.result_json;
    UM_TRY(q.bind_all(enum_name(r.state), r.current_stage, r.plan_json, result, r.reboot_required, r.started_at,
                      r.ended_at, r.id));
    UM_TRY(q.exec());
    if (db_.changes() != 1) {
        return fail(Errc::not_found, std::format("uninstall run {} does not exist", r.id));
    }
    return {};
}

Result<UninstallRun> RunRepository::get(RunId id) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM uninstall_runs WHERE id = ?1", k_run_columns)));
    UM_TRY(q.bind(1, id));
    UM_TRY_ASSIGN(const bool row, q.step());
    if (!row) {
        return fail(Errc::not_found, std::format("uninstall run {} does not exist", id));
    }
    return read_run(q);
}

Result<std::vector<UninstallRun>> RunRepository::for_session(SessionId id) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format(
                              "SELECT {} FROM uninstall_runs WHERE session_id = ?1 ORDER BY id DESC", k_run_columns)));
    UM_TRY(q.bind(1, id));
    std::vector<UninstallRun> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        UM_TRY_ASSIGN(auto r, read_run(q));
        out.push_back(std::move(r));
    }
    return out;
}

}  // namespace unmark::db
