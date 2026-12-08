#include "unmark/persist/repositories.hpp"

#include <format>

#include <nlohmann/json.hpp>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/crypto/hash.hpp"

namespace unmark::db {

namespace {

std::optional<std::wstring> nullable(const std::wstring& s) {
    return s.empty() ? std::nullopt : std::optional<std::wstring>(s);
}
std::optional<std::string> nullable(const std::string& s) {
    return s.empty() ? std::nullopt : std::optional<std::string>(s);
}

std::string_view name_of(OpType v) { return enum_name(v); }
std::string_view name_of(Attribution v) { return enum_name(v); }
std::string_view name_of(Confidence v) { return enum_name(v); }

template <class E>
Result<E> parse_enum(const std::string& text, std::string_view column) {
    if (const auto v = enum_parse<E>(text)) {
        return *v;
    }
    return fail(Errc::integrity_violation, std::format("unexpected value '{}' in column {}", text, column));
}

std::string like_pattern(const std::wstring& search) {
    std::string utf8 = str::to_utf8(search);
    std::string out = "%";
    for (const char c : utf8) {
        if (c == '%' || c == '_' || c == '\\') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    out.push_back('%');
    return out;
}

std::int64_t clamp_limit(std::int64_t limit) { return limit < 0 ? -1 : limit; }

// -------- sessions --------

constexpr std::string_view k_session_columns =
    "id, uuid, display_name, product_name, publisher, product_version, msi_product_code, install_location, "
    "uninstall_string, quiet_uninstall_string, uninstall_key_path, installer_path, installer_sha256, user_sid, "
    "state, started_at, ended_at, etw_events_lost, etw_buffers_lost, usn_cursors_json, stats_json, "
    "error_message, created_at, updated_at";

Result<InstallSession> read_session(const Statement& q) {
    InstallSession s;
    s.id = q.int64(0);
    s.uuid = q.text(1);
    s.display_name = q.wtext(2);
    s.product_name = q.wtext(3);
    s.publisher = q.wtext(4);
    s.product_version = q.wtext(5);
    s.msi_product_code = q.wtext(6);
    s.install_location = q.wtext(7);
    s.uninstall_string = q.wtext(8);
    s.quiet_uninstall_string = q.wtext(9);
    s.uninstall_key_path = q.wtext(10);
    s.installer_path = q.wtext(11);
    s.installer_sha256 = q.text(12);
    s.user_sid = q.wtext(13);
    UM_TRY_ASSIGN(s.state, parse_enum<SessionState>(q.text(14), "install_sessions.state"));
    s.started_at = q.int64(15);
    s.ended_at = q.opt_int64(16);
    s.etw_events_lost = static_cast<std::uint64_t>(q.int64(17));
    s.etw_buffers_lost = static_cast<std::uint64_t>(q.int64(18));
    s.usn_cursors_json = q.text(19);
    s.stats_json = q.text(20);
    s.error_message = q.text(21);
    s.created_at = q.int64(22);
    s.updated_at = q.int64(23);
    return s;
}

Status bind_session_fields(Statement& q, const InstallSession& s) {
    // ?1..?22 in the order used by insert/update statements.
    return q.bind_all(s.uuid, s.display_name, nullable(s.product_name), nullable(s.publisher),
                      nullable(s.product_version), nullable(s.msi_product_code), nullable(s.install_location),
                      nullable(s.uninstall_string), nullable(s.quiet_uninstall_string), nullable(s.uninstall_key_path),
                      nullable(s.installer_path), nullable(s.installer_sha256), nullable(s.user_sid),
                      enum_name(s.state), s.started_at, s.ended_at, static_cast<std::int64_t>(s.etw_events_lost),
                      static_cast<std::int64_t>(s.etw_buffers_lost), nullable(s.usn_cursors_json),
                      nullable(s.stats_json), nullable(s.error_message), s.updated_at);
}

// -------- artifacts --------

Status read_provenance(const Statement& q, int first, ArtifactProvenance& p) {
    UM_TRY_ASSIGN(p.attribution, parse_enum<Attribution>(q.text(first), "attribution"));
    UM_TRY_ASSIGN(p.confidence, parse_enum<Confidence>(q.text(first + 1), "confidence"));
    if (const auto pid = q.opt_int64(first + 2)) {
        p.pid = static_cast<std::uint32_t>(*pid);
    }
    p.excluded = q.int64(first + 3) != 0;
    p.exclusion_reason = q.text(first + 4);
    p.first_seen = q.int64(first + 5);
    p.last_seen = q.int64(first + 6);
    return {};
}

constexpr std::string_view k_file_columns =
    "id, session_id, path, stream_name, op_type, is_directory, post_install_sha256, post_install_size, "
    "post_install_mtime, file_attributes, is_reparse_point, reparse_tag, reparse_target, hard_link_count, "
    "volume_serial, file_reference, renamed_from, quarantine_path, "
    "attribution, confidence, attributed_pid, is_excluded, exclusion_reason, first_seen, last_seen, renamed_origin_modified";

Result<FileArtifact> read_file(const Statement& q) {
    FileArtifact a;
    a.id = q.int64(0);
    a.session_id = q.int64(1);
    a.path = q.wtext(2);
    a.stream_name = q.wtext(3);
    UM_TRY_ASSIGN(a.op, parse_enum<OpType>(q.text(4), "file_artifacts.op_type"));
    a.is_directory = q.int64(5) != 0;
    a.post_install_sha256 = q.opt_text(6);
    if (const auto v = q.opt_int64(7)) a.post_install_size = static_cast<std::uint64_t>(*v);
    a.post_install_mtime = q.opt_int64(8);
    if (const auto v = q.opt_int64(9)) a.file_attributes = static_cast<std::uint32_t>(*v);
    a.is_reparse_point = q.int64(10) != 0;
    if (const auto v = q.opt_int64(11)) a.reparse_tag = static_cast<std::uint32_t>(*v);
    a.reparse_target = q.opt_wtext(12);
    if (const auto v = q.opt_int64(13)) a.hard_link_count = static_cast<std::uint32_t>(*v);
    if (const auto v = q.opt_int64(14)) a.volume_serial = static_cast<std::uint32_t>(*v);
    a.file_reference = q.opt_text(15);
    a.renamed_from = q.opt_wtext(16);
    a.quarantine_path = q.opt_wtext(17);
    UM_TRY(read_provenance(q, 18, a.provenance));
    a.renamed_origin_modified = q.int64(25) != 0;
    return a;
}

constexpr std::string_view k_registry_columns =
    "id, session_id, hive, subkey, artifact_kind, value_name, wow64_view, op_type, reg_type, before_reg_type, "
    "before_state_blob, after_state_blob, "
    "attribution, confidence, attributed_pid, is_excluded, exclusion_reason, first_seen, last_seen";

Result<RegistryArtifact> read_registry(const Statement& q) {
    RegistryArtifact a;
    a.id = q.int64(0);
    a.session_id = q.int64(1);
    a.hive = q.wtext(2);
    a.subkey = q.wtext(3);
    UM_TRY_ASSIGN(a.kind, parse_enum<RegistryArtifactKind>(q.text(4), "registry_artifacts.artifact_kind"));
    a.value_name = q.opt_wtext(5);
    a.wow64_view = static_cast<int>(q.int64(6));
    UM_TRY_ASSIGN(a.op, parse_enum<OpType>(q.text(7), "registry_artifacts.op_type"));
    if (!q.is_null(8) && !q.is_null(11)) {
        a.after = RegistryValueData{static_cast<std::uint32_t>(q.int64(8)), q.blob(11)};
    }
    if (!q.is_null(9) && !q.is_null(10)) {
        a.before = RegistryValueData{static_cast<std::uint32_t>(q.int64(9)), q.blob(10)};
    }
    UM_TRY(read_provenance(q, 12, a.provenance));
    return a;
}

constexpr std::string_view k_system_columns =
    "id, session_id, artifact_type, identifier, op_type, before_state_json, after_state_json, "
    "attribution, confidence, attributed_pid, is_excluded, exclusion_reason, first_seen, last_seen";

Result<SystemArtifact> read_system(const Statement& q) {
    SystemArtifact a;
    a.id = q.int64(0);
    a.session_id = q.int64(1);
    UM_TRY_ASSIGN(a.type, parse_enum<SystemArtifactType>(q.text(2), "system_artifacts.artifact_type"));
    a.identifier = q.wtext(3);
    UM_TRY_ASSIGN(a.op, parse_enum<OpType>(q.text(4), "system_artifacts.op_type"));
    a.before_json = q.opt_text(5);
    a.after_json = q.opt_text(6);
    UM_TRY(read_provenance(q, 7, a.provenance));
    return a;
}

}  // namespace

// ======================================================================================
// SessionRepository
// ======================================================================================

Result<SessionId> SessionRepository::insert(InstallSession& s) {
    std::scoped_lock lock(db_.mutex());
    if (s.uuid.empty()) {
        s.uuid = new_uuid();
    }
    const auto now = now_filetime();
    if (s.started_at == 0) {
        s.started_at = now;
    }
    s.created_at = now;
    s.updated_at = now;
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "INSERT INTO install_sessions (uuid, display_name, product_name, publisher, product_version, "
        "msi_product_code, install_location, uninstall_string, quiet_uninstall_string, uninstall_key_path, "
        "installer_path, installer_sha256, user_sid, state, started_at, ended_at, etw_events_lost, "
        "etw_buffers_lost, usn_cursors_json, stats_json, error_message, updated_at, created_at) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, "
        "?22, ?23) RETURNING id"));
    UM_TRY(bind_session_fields(q, s));
    UM_TRY(q.bind(23, s.created_at));
    UM_TRY_ASSIGN(const bool row, q.step());
    if (!row) {
        return fail(Errc::database, "insert install_sessions returned no id");
    }
    s.id = q.int64(0);
    return s.id;
}

Status SessionRepository::update(InstallSession& s) {
    std::scoped_lock lock(db_.mutex());
    s.updated_at = now_filetime();
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "UPDATE install_sessions SET uuid = ?1, display_name = ?2, product_name = ?3, publisher = ?4, "
        "product_version = ?5, msi_product_code = ?6, install_location = ?7, uninstall_string = ?8, "
        "quiet_uninstall_string = ?9, uninstall_key_path = ?10, installer_path = ?11, installer_sha256 = ?12, "
        "user_sid = ?13, state = ?14, started_at = ?15, ended_at = ?16, etw_events_lost = ?17, "
        "etw_buffers_lost = ?18, usn_cursors_json = ?19, stats_json = ?20, error_message = ?21, updated_at = ?22 "
        "WHERE id = ?23"));
    UM_TRY(bind_session_fields(q, s));
    UM_TRY(q.bind(23, s.id));
    UM_TRY(q.exec());
    if (db_.changes() != 1) {
        return fail(Errc::not_found, std::format("session {} does not exist", s.id));
    }
    return {};
}

Status SessionRepository::set_state(SessionId id, SessionState state, std::string_view error_message) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "UPDATE install_sessions SET state = ?1, error_message = coalesce(?2, error_message), updated_at = ?3 "
        "WHERE id = ?4"));
    const std::optional<std::string_view> err =
        error_message.empty() ? std::nullopt : std::optional<std::string_view>(error_message);
    UM_TRY(q.bind_all(enum_name(state), err, now_filetime(), id));
    UM_TRY(q.exec());
    if (db_.changes() != 1) {
        return fail(Errc::not_found, std::format("session {} does not exist", id));
    }
    return {};
}

Result<std::optional<InstallSession>> SessionRepository::find(SessionId id) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM install_sessions WHERE id = ?1", k_session_columns)));
    UM_TRY(q.bind(1, id));
    UM_TRY_ASSIGN(const bool row, q.step());
    if (!row) {
        return std::optional<InstallSession>{};
    }
    UM_TRY_ASSIGN(auto s, read_session(q));
    return std::optional<InstallSession>(std::move(s));
}

Result<InstallSession> SessionRepository::get(SessionId id) {
    UM_TRY_ASSIGN(auto s, find(id));
    if (!s) {
        return fail(Errc::not_found, std::format("session {} does not exist", id));
    }
    return std::move(*s);
}

namespace {
constexpr std::string_view k_session_where =
    " WHERE (?1 IS NULL OR state = ?1) AND (?2 IS NULL OR display_name LIKE ?2 ESCAPE '\\' "
    "OR product_name LIKE ?2 ESCAPE '\\' OR publisher LIKE ?2 ESCAPE '\\') AND (?5 IS NULL OR user_sid = ?5)";

Status bind_session_filter(Statement& q, const SessionFilter& f) {
    std::optional<std::string_view> state;
    if (f.state) {
        state = enum_name(*f.state);
    }
    std::optional<std::string> like;
    if (!f.search.empty()) {
        like = like_pattern(f.search);
    }
    std::optional<std::string> sid;
    if (f.user_sid) {
        sid = str::to_utf8(*f.user_sid);
    }
    UM_TRY(q.bind(1, state));
    UM_TRY(q.bind(2, like));
    return q.bind(5, sid);  // ?3/?4 are LIMIT/OFFSET in list()
}
}  // namespace

Result<std::vector<InstallSession>> SessionRepository::list(const SessionFilter& f) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM install_sessions{} ORDER BY started_at DESC, id DESC "
                                                  "LIMIT ?3 OFFSET ?4",
                                                  k_session_columns, k_session_where)));
    UM_TRY(bind_session_filter(q, f));
    UM_TRY(q.bind(3, clamp_limit(f.page.limit)));
    UM_TRY(q.bind(4, f.page.offset));
    std::vector<InstallSession> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) {
            break;
        }
        UM_TRY_ASSIGN(auto s, read_session(q));
        out.push_back(std::move(s));
    }
    return out;
}

Result<std::int64_t> SessionRepository::count(const SessionFilter& f) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT count(*) FROM install_sessions{}", k_session_where)));
    UM_TRY(bind_session_filter(q, f));
    UM_TRY_ASSIGN(const bool row, q.step());
    return row ? q.int64(0) : 0;
}

Status SessionRepository::remove(SessionId id) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare("DELETE FROM install_sessions WHERE id = ?1"));
    UM_TRY(q.bind(1, id));
    UM_TRY(q.exec());
    if (db_.changes() != 1) {
        return fail(Errc::not_found, std::format("session {} does not exist", id));
    }
    return {};
}

// ======================================================================================
// ArtifactRepository
// ======================================================================================

Status ArtifactRepository::insert_files(std::span<FileArtifact> items) {
    std::scoped_lock lock(db_.mutex());
    // All-or-nothing: a constraint failure must not leave half a batch behind.
    UM_TRY_ASSIGN(auto tx, db_.transaction());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "INSERT INTO file_artifacts (session_id, path, path_key, stream_name, op_type, is_directory, "
        "post_install_sha256, post_install_size, post_install_mtime, file_attributes, is_reparse_point, reparse_tag, "
        "reparse_target, hard_link_count, volume_serial, file_reference, renamed_from, quarantine_path, attribution, "
        "confidence, attributed_pid, is_excluded, exclusion_reason, first_seen, last_seen, renamed_origin_modified) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, "
        "?22, ?23, ?24, ?25, ?26) RETURNING id"));
    for (auto& a : items) {
        const auto& p = a.provenance;
        std::optional<std::int64_t> size;
        if (a.post_install_size) size = static_cast<std::int64_t>(*a.post_install_size);
        UM_TRY(q.bind_all(a.session_id, a.path, path::key(a.path), a.stream_name, name_of(a.op), a.is_directory,
                          a.post_install_sha256, size, a.post_install_mtime, a.file_attributes, a.is_reparse_point,
                          a.reparse_tag, a.reparse_target, a.hard_link_count, a.volume_serial, a.file_reference,
                          a.renamed_from, a.quarantine_path, name_of(p.attribution), name_of(p.confidence), p.pid,
                          p.excluded, nullable(p.exclusion_reason), p.first_seen, p.last_seen,
                          a.renamed_origin_modified));
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) {
            return fail(Errc::database, "insert file_artifacts returned no id");
        }
        a.id = q.int64(0);
        UM_TRY(q.step().transform([](bool) {}));
        UM_TRY(q.reset());
    }
    q = Statement{};
    UM_TRY(tx.commit());
    return {};
}

Status ArtifactRepository::insert_registry(std::span<RegistryArtifact> items) {
    std::scoped_lock lock(db_.mutex());
    // All-or-nothing: a constraint failure must not leave half a batch behind.
    UM_TRY_ASSIGN(auto tx, db_.transaction());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "INSERT INTO registry_artifacts (session_id, hive, subkey, subkey_key, artifact_kind, value_name, "
        "value_name_key, wow64_view, op_type, reg_type, before_reg_type, before_state_blob, after_state_blob, "
        "attribution, confidence, attributed_pid, is_excluded, exclusion_reason, first_seen, last_seen) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20) "
        "RETURNING id"));
    for (auto& a : items) {
        const auto& p = a.provenance;
        const bool is_value = a.kind == RegistryArtifactKind::value;
        std::optional<std::uint32_t> after_type, before_type;
        std::optional<std::vector<std::byte>> after_blob, before_blob;
        if (is_value && a.after) {
            after_type = a.after->type;
            after_blob = a.after->data;
        }
        if (is_value && a.before) {
            before_type = a.before->type;
            before_blob = a.before->data;
        }
        std::optional<std::wstring> value_name;
        std::wstring value_key;
        if (is_value) {
            value_name = a.value_name.value_or(std::wstring{});
            value_key = str::to_upper(*value_name);
        }
        UM_TRY(q.bind_all(a.session_id, a.hive, a.subkey, str::to_upper(a.subkey), enum_name(a.kind), value_name,
                          value_key, a.wow64_view, name_of(a.op), after_type, before_type, before_blob, after_blob,
                          name_of(p.attribution), name_of(p.confidence), p.pid, p.excluded,
                          nullable(p.exclusion_reason), p.first_seen, p.last_seen));
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) {
            return fail(Errc::database, "insert registry_artifacts returned no id");
        }
        a.id = q.int64(0);
        UM_TRY(q.step().transform([](bool) {}));
        UM_TRY(q.reset());
    }
    q = Statement{};
    UM_TRY(tx.commit());
    return {};
}

Status ArtifactRepository::insert_system(std::span<SystemArtifact> items) {
    std::scoped_lock lock(db_.mutex());
    // All-or-nothing: a constraint failure must not leave half a batch behind.
    UM_TRY_ASSIGN(auto tx, db_.transaction());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "INSERT INTO system_artifacts (session_id, artifact_type, identifier, identifier_key, op_type, "
        "before_state_json, after_state_json, attribution, confidence, attributed_pid, is_excluded, "
        "exclusion_reason, first_seen, last_seen) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) RETURNING id"));
    for (auto& a : items) {
        const auto& p = a.provenance;
        UM_TRY(q.bind_all(a.session_id, enum_name(a.type), a.identifier, str::to_upper(a.identifier), name_of(a.op),
                          a.before_json, a.after_json, name_of(p.attribution), name_of(p.confidence), p.pid,
                          p.excluded, nullable(p.exclusion_reason), p.first_seen, p.last_seen));
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) {
            return fail(Errc::database, "insert system_artifacts returned no id");
        }
        a.id = q.int64(0);
        UM_TRY(q.step().transform([](bool) {}));
        UM_TRY(q.reset());
    }
    q = Statement{};
    UM_TRY(tx.commit());
    return {};
}

Status ArtifactRepository::insert_processes(std::span<SessionProcess> items) {
    std::scoped_lock lock(db_.mutex());
    // All-or-nothing: a constraint failure must not leave half a batch behind.
    UM_TRY_ASSIGN(auto tx, db_.transaction());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "INSERT INTO session_processes (session_id, pid, parent_pid, image_path, command_line, started_at, "
        "ended_at, exit_code, is_root, is_broker) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) "
        "ON CONFLICT (session_id, pid, started_at) DO UPDATE SET ended_at = excluded.ended_at, "
        "exit_code = excluded.exit_code, is_root = max(is_root, excluded.is_root), "
        "is_broker = max(is_broker, excluded.is_broker) RETURNING id"));
    for (auto& p : items) {
        UM_TRY(q.bind_all(p.session_id, p.pid, p.parent_pid, p.image_path, p.command_line, p.started_at, p.ended_at,
                          p.exit_code, p.is_root, p.is_broker));
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) {
            return fail(Errc::database, "insert session_processes returned no id");
        }
        p.id = q.int64(0);
        UM_TRY(q.step().transform([](bool) {}));
        UM_TRY(q.reset());
    }
    q = Statement{};
    UM_TRY(tx.commit());
    return {};
}

Result<std::vector<FileArtifact>> ArtifactRepository::files(SessionId id, bool include_excluded, Page page) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM file_artifacts WHERE session_id = ?1 AND "
                                                  "(?2 = 1 OR is_excluded = 0) ORDER BY path_key, stream_name "
                                                  "LIMIT ?3 OFFSET ?4",
                                                  k_file_columns)));
    UM_TRY(q.bind_all(id, include_excluded, clamp_limit(page.limit), page.offset));
    std::vector<FileArtifact> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        UM_TRY_ASSIGN(auto a, read_file(q));
        out.push_back(std::move(a));
    }
    return out;
}

Result<std::optional<FileArtifact>> ArtifactRepository::file_by_id(std::int64_t artifact_id) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM file_artifacts WHERE id = ?1", k_file_columns)));
    UM_TRY(q.bind(1, artifact_id));
    UM_TRY_ASSIGN(const bool row, q.step());
    if (!row) {
        return std::optional<FileArtifact>{};
    }
    UM_TRY_ASSIGN(auto a, read_file(q));
    return std::optional<FileArtifact>(std::move(a));
}

Result<std::vector<RegistryArtifact>> ArtifactRepository::registry(SessionId id, bool include_excluded, Page page) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM registry_artifacts WHERE session_id = ?1 AND "
                                                  "(?2 = 1 OR is_excluded = 0) ORDER BY hive, subkey_key, "
                                                  "artifact_kind, value_name_key LIMIT ?3 OFFSET ?4",
                                                  k_registry_columns)));
    UM_TRY(q.bind_all(id, include_excluded, clamp_limit(page.limit), page.offset));
    std::vector<RegistryArtifact> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        UM_TRY_ASSIGN(auto a, read_registry(q));
        out.push_back(std::move(a));
    }
    return out;
}

Result<std::vector<SystemArtifact>> ArtifactRepository::system(SessionId id, bool include_excluded, Page page) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM system_artifacts WHERE session_id = ?1 AND "
                                                  "(?2 = 1 OR is_excluded = 0) ORDER BY artifact_type, "
                                                  "identifier_key LIMIT ?3 OFFSET ?4",
                                                  k_system_columns)));
    UM_TRY(q.bind_all(id, include_excluded, clamp_limit(page.limit), page.offset));
    std::vector<SystemArtifact> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        UM_TRY_ASSIGN(auto a, read_system(q));
        out.push_back(std::move(a));
    }
    return out;
}

Result<std::vector<SessionProcess>> ArtifactRepository::processes(SessionId id) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "SELECT id, session_id, pid, parent_pid, image_path, command_line, started_at, ended_at, exit_code, "
        "is_root, is_broker FROM session_processes WHERE session_id = ?1 ORDER BY started_at, id"));
    UM_TRY(q.bind(1, id));
    std::vector<SessionProcess> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        SessionProcess p;
        p.id = q.int64(0);
        p.session_id = q.int64(1);
        p.pid = static_cast<std::uint32_t>(q.int64(2));
        if (const auto v = q.opt_int64(3)) p.parent_pid = static_cast<std::uint32_t>(*v);
        p.image_path = q.wtext(4);
        p.command_line = q.wtext(5);
        p.started_at = q.int64(6);
        p.ended_at = q.opt_int64(7);
        if (const auto v = q.opt_int64(8)) p.exit_code = static_cast<std::uint32_t>(*v);
        p.is_root = q.int64(9) != 0;
        p.is_broker = q.int64(10) != 0;
        out.push_back(std::move(p));
    }
    return out;
}

Result<ArtifactCounts> ArtifactRepository::counts(SessionId id) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "SELECT "
        " (SELECT count(*) FROM file_artifacts WHERE session_id = ?1 AND is_directory = 0 AND is_excluded = 0),"
        " (SELECT count(*) FROM file_artifacts WHERE session_id = ?1 AND is_directory = 1 AND is_excluded = 0),"
        " (SELECT count(*) FROM registry_artifacts WHERE session_id = ?1 AND artifact_kind = 'key' AND is_excluded = 0),"
        " (SELECT count(*) FROM registry_artifacts WHERE session_id = ?1 AND artifact_kind = 'value' AND is_excluded = 0),"
        " (SELECT count(*) FROM system_artifacts WHERE session_id = ?1 AND is_excluded = 0),"
        " (SELECT count(*) FROM file_artifacts WHERE session_id = ?1 AND is_excluded = 1)"
        "   + (SELECT count(*) FROM registry_artifacts WHERE session_id = ?1 AND is_excluded = 1)"
        "   + (SELECT count(*) FROM system_artifacts WHERE session_id = ?1 AND is_excluded = 1),"
        " (SELECT count(*) FROM session_processes WHERE session_id = ?1)"));
    UM_TRY(q.bind(1, id));
    UM_TRY_ASSIGN(const bool row, q.step());
    ArtifactCounts c;
    if (row) {
        c.files = q.int64(0);
        c.directories = q.int64(1);
        c.registry_keys = q.int64(2);
        c.registry_values = q.int64(3);
        c.system = q.int64(4);
        c.excluded = q.int64(5);
        c.processes = q.int64(6);
    }
    return c;
}

namespace {
Result<std::int64_t> count_table(Database& db, std::string_view table, SessionId id, bool include_excluded) {
    std::scoped_lock lock(db.mutex());
    UM_TRY_ASSIGN(auto q, db.prepare(std::format(
                              "SELECT count(*) FROM {} WHERE session_id = ?1 AND (?2 = 1 OR is_excluded = 0)", table)));
    UM_TRY(q.bind_all(id, include_excluded));
    UM_TRY_ASSIGN(const bool row, q.step());
    return row ? q.int64(0) : 0;
}
}  // namespace

Result<std::int64_t> ArtifactRepository::count_files(SessionId id, bool include_excluded) {
    return count_table(db_, "file_artifacts", id, include_excluded);
}
Result<std::int64_t> ArtifactRepository::count_registry(SessionId id, bool include_excluded) {
    return count_table(db_, "registry_artifacts", id, include_excluded);
}
Result<std::int64_t> ArtifactRepository::count_system(SessionId id, bool include_excluded) {
    return count_table(db_, "system_artifacts", id, include_excluded);
}

Status ArtifactRepository::set_file_quarantine_path(std::int64_t artifact_id, std::wstring_view vault_path) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare("UPDATE file_artifacts SET quarantine_path = ?1 WHERE id = ?2"));
    UM_TRY(q.bind_all(vault_path, artifact_id));
    UM_TRY(q.exec());
    if (db_.changes() != 1) {
        return fail(Errc::not_found, std::format("file artifact {} does not exist", artifact_id));
    }
    return {};
}

// ======================================================================================
// AuditLog
// ======================================================================================

namespace {

// Canonical, unambiguous row encoding: for each field a presence byte, then (if present)
// an 8-byte little-endian length and the raw UTF-8/WTF-8 bytes. No lossy transcoding.
void put_field(std::string& out, const std::optional<std::string_view>& v) {
    if (!v) {
        out.push_back('\0');
        return;
    }
    out.push_back('\1');
    const std::uint64_t n = v->size();
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<char>((n >> (8 * i)) & 0xFF));
    }
    out.append(*v);
}

std::optional<std::string> num(const std::optional<std::int64_t>& v) {
    return v ? std::optional<std::string>(std::to_string(*v)) : std::nullopt;
}

}  // namespace

Result<std::string> AuditLog::compute_row_hash(const AuditEntry& e) const {
    std::string canonical = "unmark.audit.v1";
    const auto ts = std::to_string(e.ts);
    const auto session = num(e.session_id);
    const auto run = num(e.run_id);
    const auto stage = num(e.stage ? std::optional<std::int64_t>(*e.stage) : std::nullopt);
    put_field(canonical, e.prev_hash);
    put_field(canonical, ts);
    put_field(canonical, session ? std::optional<std::string_view>(*session) : std::nullopt);
    put_field(canonical, run ? std::optional<std::string_view>(*run) : std::nullopt);
    put_field(canonical, stage ? std::optional<std::string_view>(*stage) : std::nullopt);
    put_field(canonical, e.actor_sid);
    put_field(canonical, e.action);
    put_field(canonical, e.target);
    put_field(canonical, enum_name(e.outcome));
    put_field(canonical, e.detail_json ? std::optional<std::string_view>(*e.detail_json) : std::nullopt);
    const auto bytes = std::as_bytes(std::span<const char>(canonical.data(), canonical.size()));
    if (key_.empty()) {
        UM_TRY_ASSIGN(const auto digest, crypto::sha256(bytes));
        return crypto::to_hex(digest);
    }
    UM_TRY_ASSIGN(const auto mac, crypto::hmac_sha256(key_, bytes));
    return crypto::to_hex(mac);
}

Result<std::int64_t> AuditLog::append(AuditEntry e) {
    std::scoped_lock lock(db_.mutex());
    if (e.action.empty()) {
        return fail(Errc::invalid_argument, "audit entry requires an action");
    }
    if (e.detail_json) {
        const auto parsed = nlohmann::json::parse(*e.detail_json, nullptr, false);
        if (parsed.is_discarded()) {
            return fail(Errc::invalid_argument, "audit detail must be valid JSON");
        }
    }
    if (e.ts == 0) {
        e.ts = now_filetime();
    }
    UM_TRY_ASSIGN(auto tx, db_.transaction(TxMode::immediate));
    {
        UM_TRY_ASSIGN(auto last, db_.prepare("SELECT row_hash FROM audit_logs ORDER BY id DESC LIMIT 1"));
        UM_TRY_ASSIGN(const bool row, last.step());
        e.prev_hash = row ? last.text(0) : std::string(k_genesis_hash);
    }
    UM_TRY_ASSIGN(e.row_hash, compute_row_hash(e));
    UM_TRY_ASSIGN(auto q, db_.prepare(
        "INSERT INTO audit_logs (ts, session_id, run_id, stage, actor_sid, action, target, outcome, detail_json, "
        "prev_hash, row_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) RETURNING id"));
    UM_TRY(q.bind_all(e.ts, e.session_id, e.run_id, e.stage, e.actor_sid, e.action, e.target, enum_name(e.outcome),
                      e.detail_json, e.prev_hash, e.row_hash));
    UM_TRY_ASSIGN(const bool row, q.step());
    if (!row) {
        return fail(Errc::database, "insert audit_logs returned no id");
    }
    const auto id = q.int64(0);
    UM_TRY(q.step().transform([](bool) {}));
    q = Statement{};
    UM_TRY(tx.commit());
    return id;
}

namespace {
constexpr std::string_view k_audit_columns =
    "id, ts, session_id, run_id, stage, actor_sid, action, target, outcome, detail_json, prev_hash, row_hash";

Result<AuditEntry> read_audit(const Statement& q) {
    AuditEntry e;
    e.id = q.int64(0);
    e.ts = q.int64(1);
    e.session_id = q.opt_int64(2);
    e.run_id = q.opt_int64(3);
    if (const auto v = q.opt_int64(4)) e.stage = static_cast<int>(*v);
    e.actor_sid = q.text(5);
    e.action = q.text(6);
    e.target = q.text(7);
    UM_TRY_ASSIGN(e.outcome, parse_enum<AuditOutcome>(q.text(8), "audit_logs.outcome"));
    e.detail_json = q.opt_text(9);
    e.prev_hash = q.text(10);
    e.row_hash = q.text(11);
    return e;
}
}  // namespace

Result<std::vector<AuditEntry>> AuditLog::query(const AuditFilter& f) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM audit_logs WHERE (?1 IS NULL OR session_id = ?1) "
                                                  "AND (?2 IS NULL OR run_id = ?2) ORDER BY id DESC LIMIT ?3 OFFSET ?4",
                                                  k_audit_columns)));
    UM_TRY(q.bind_all(f.session_id, f.run_id, clamp_limit(f.page.limit), f.page.offset));
    std::vector<AuditEntry> out;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        UM_TRY_ASSIGN(auto e, read_audit(q));
        out.push_back(std::move(e));
    }
    return out;
}

Result<std::int64_t> AuditLog::count(const AuditFilter& f) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare("SELECT count(*) FROM audit_logs WHERE (?1 IS NULL OR session_id = ?1) AND "
                                      "(?2 IS NULL OR run_id = ?2)"));
    UM_TRY(q.bind_all(f.session_id, f.run_id));
    UM_TRY_ASSIGN(const bool row, q.step());
    return row ? q.int64(0) : 0;
}

Result<AuditHead> AuditLog::head() {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare("SELECT (SELECT count(*) FROM audit_logs), id, row_hash FROM audit_logs "
                                      "ORDER BY id DESC LIMIT 1"));
    UM_TRY_ASSIGN(const bool row, q.step());
    AuditHead h;
    if (row) {
        h.rows = q.int64(0);
        h.last_id = q.int64(1);
        h.last_hash = q.text(2);
    } else {
        h.last_hash = std::string(k_genesis_hash);
    }
    return h;
}

Result<ChainVerification> AuditLog::verify(const std::optional<AuditHead>& anchor) {
    std::scoped_lock lock(db_.mutex());
    UM_TRY_ASSIGN(auto q, db_.prepare(std::format("SELECT {} FROM audit_logs ORDER BY id", k_audit_columns)));
    ChainVerification v;
    std::string prev(k_genesis_hash);
    bool anchor_seen = !anchor || anchor->rows == 0;
    while (true) {
        UM_TRY_ASSIGN(const bool row, q.step());
        if (!row) break;
        UM_TRY_ASSIGN(auto e, read_audit(q));
        ++v.rows_checked;
        if (anchor && e.id == anchor->last_id) {
            if (e.row_hash != anchor->last_hash || v.rows_checked != anchor->rows) {
                v.valid = false;
                v.first_bad_id = e.id;
                v.reason = "audit head does not match the external anchor";
                return v;
            }
            anchor_seen = true;
        }
        if (e.prev_hash != prev) {
            v.valid = false;
            v.first_bad_id = e.id;
            v.reason = "previous-hash link broken (row removed or reordered)";
            return v;
        }
        UM_TRY_ASSIGN(const auto expected, compute_row_hash(e));
        if (expected != e.row_hash) {
            v.valid = false;
            v.first_bad_id = e.id;
            v.reason = "row content does not match its hash (row modified)";
            return v;
        }
        prev = e.row_hash;
    }
    if (!anchor_seen) {
        v.valid = false;
        v.reason = "audit log was truncated: the anchored head row is missing";
    }
    return v;
}

}  // namespace unmark::db
