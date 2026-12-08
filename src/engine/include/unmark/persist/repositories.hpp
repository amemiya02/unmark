#pragma once
// Typed data access for sessions, artifacts and the hash-chained audit log.
// Repositories are cheap views over a Database; callers own transactions when they need
// several writes to be atomic (Database::transaction()).

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/core/types.hpp"
#include "unmark/persist/sqlite.hpp"

namespace unmark::db {

struct Page {
    std::int64_t offset = 0;
    std::int64_t limit = 200;
};

struct SessionFilter {
    std::optional<SessionState> state;
    std::wstring search;   // matched against display/product name and publisher
    std::optional<std::wstring> user_sid;  // only sessions of this installing user
    Page page;
};

class SessionRepository {
public:
    explicit SessionRepository(Database& db) noexcept : db_(db) {}

    // Assigns id, uuid (if empty), created_at and updated_at.
    [[nodiscard]] Result<SessionId> insert(InstallSession& session);
    [[nodiscard]] Status update(InstallSession& session);
    [[nodiscard]] Status set_state(SessionId id, SessionState state, std::string_view error_message = {});
    [[nodiscard]] Result<std::optional<InstallSession>> find(SessionId id);
    [[nodiscard]] Result<InstallSession> get(SessionId id);
    [[nodiscard]] Result<std::vector<InstallSession>> list(const SessionFilter& filter);
    [[nodiscard]] Result<std::int64_t> count(const SessionFilter& filter);
    [[nodiscard]] Status remove(SessionId id);

private:
    Database& db_;
};

struct ArtifactCounts {
    std::int64_t files = 0;
    std::int64_t directories = 0;
    std::int64_t registry_keys = 0;
    std::int64_t registry_values = 0;
    std::int64_t system = 0;
    std::int64_t excluded = 0;
    std::int64_t processes = 0;
};

class ArtifactRepository {
public:
    explicit ArtifactRepository(Database& db) noexcept : db_(db) {}

    // Batch inserts; ids are written back into the spans. Run inside a transaction for speed.
    [[nodiscard]] Status insert_files(std::span<FileArtifact> items);
    [[nodiscard]] Status insert_registry(std::span<RegistryArtifact> items);
    [[nodiscard]] Status insert_system(std::span<SystemArtifact> items);
    [[nodiscard]] Status insert_processes(std::span<SessionProcess> items);

    [[nodiscard]] Result<std::vector<FileArtifact>> files(SessionId id, bool include_excluded, Page page = {0, -1});
    [[nodiscard]] Result<std::vector<RegistryArtifact>> registry(SessionId id, bool include_excluded,
                                                                 Page page = {0, -1});
    [[nodiscard]] Result<std::vector<SystemArtifact>> system(SessionId id, bool include_excluded, Page page = {0, -1});
    [[nodiscard]] Result<std::vector<SessionProcess>> processes(SessionId id);
    [[nodiscard]] Result<std::optional<FileArtifact>> file_by_id(std::int64_t artifact_id);
    [[nodiscard]] Result<ArtifactCounts> counts(SessionId id);
    [[nodiscard]] Result<std::int64_t> count_files(SessionId id, bool include_excluded);
    [[nodiscard]] Result<std::int64_t> count_registry(SessionId id, bool include_excluded);
    [[nodiscard]] Result<std::int64_t> count_system(SessionId id, bool include_excluded);

    [[nodiscard]] Status set_file_quarantine_path(std::int64_t artifact_id, std::wstring_view vault_path);

private:
    Database& db_;
};

enum class AuditOutcome : std::uint8_t { success = 1, failure, skipped, info, warning };

struct AuditEntry {
    std::int64_t id = 0;
    FileTime ts = 0;                       // assigned by append() when 0
    std::optional<SessionId> session_id;
    std::optional<RunId> run_id;
    std::optional<int> stage;              // 0..5 (0 = planning / non-pipeline)
    std::string actor_sid;
    std::string action;                    // dotted verb, e.g. "uninstall.file.delete"
    std::string target;                    // UTF-8 object identifier
    AuditOutcome outcome = AuditOutcome::info;
    std::optional<std::string> detail_json;
    std::string prev_hash;                 // assigned by append()
    std::string row_hash;                  // assigned by append()
};

struct AuditFilter {
    std::optional<SessionId> session_id;
    std::optional<RunId> run_id;
    Page page;
};

struct ChainVerification {
    bool valid = true;
    std::int64_t rows_checked = 0;
    std::optional<std::int64_t> first_bad_id;
    std::string reason;
};

// Latest row of the chain. Persisting the head outside the database (the service stores it
// in an administrator-only registry key) turns tail truncation into a detectable event.
struct AuditHead {
    std::int64_t rows = 0;
    std::int64_t last_id = 0;
    std::string last_hash;
};

// Append-only audit log.
//  * Schema triggers forbid UPDATE/DELETE (recursive_triggers also covers REPLACE).
//  * Every row hash covers a length-prefixed, byte-exact encoding of the row and the
//    previous row hash: edits, removals and reordering in the middle break the chain.
//  * With an HMAC key (DPAPI-protected by the service) the chain cannot be recomputed by
//    someone who can write the database file but cannot read the key.
//  * Truncation of the newest rows is only detectable against an external head anchor.
class AuditLog {
public:
    // Uses the connection's audit key (Database::set_audit_key), so every writer of one
    // database chains with the same key.
    explicit AuditLog(Database& db) : db_(db), key_(db.audit_key()) {}
    AuditLog(Database& db, std::vector<std::byte> hmac_key) noexcept : db_(db), key_(std::move(hmac_key)) {}

    [[nodiscard]] Result<std::int64_t> append(AuditEntry entry);
    [[nodiscard]] Result<std::vector<AuditEntry>> query(const AuditFilter& filter);
    [[nodiscard]] Result<std::int64_t> count(const AuditFilter& filter);
    [[nodiscard]] Result<AuditHead> head();
    // Verifies the whole chain; with `anchor`, also proves no row up to the anchor was cut.
    [[nodiscard]] Result<ChainVerification> verify(const std::optional<AuditHead>& anchor = std::nullopt);

    [[nodiscard]] Result<std::string> compute_row_hash(const AuditEntry& entry) const;
    static constexpr std::string_view k_genesis_hash =
        "0000000000000000000000000000000000000000000000000000000000000000";

private:
    Database& db_;
    std::vector<std::byte> key_;
};

// ---- quarantine ------------------------------------------------------------------------------

enum class QuarantineKind : std::uint8_t { file = 1, directory, registry_tree, registry_value, system_object };
enum class QuarantineState : std::uint8_t { stored = 1, restored, purged, corrupt };

struct QuarantineEntry {
    std::int64_t id = 0;
    std::string uuid;
    std::optional<SessionId> session_id;
    std::optional<RunId> run_id;
    QuarantineKind kind = QuarantineKind::file;
    std::wstring original_identifier;
    std::wstring vault_file;             // relative to the vault root
    std::string plaintext_sha256;
    std::uint64_t plaintext_size = 0;
    std::uint64_t ciphertext_size = 0;
    std::string metadata_json;
    QuarantineState state = QuarantineState::stored;
    FileTime created_at = 0;
    FileTime expires_at = 0;
    std::optional<FileTime> restored_at;
    std::optional<FileTime> purged_at;
};

struct QuarantineFilter {
    std::optional<SessionId> session_id;
    std::optional<RunId> run_id;
    std::optional<QuarantineState> state;
    Page page;
};

class QuarantineRepository {
public:
    explicit QuarantineRepository(Database& db) noexcept : db_(db) {}

    [[nodiscard]] Result<std::int64_t> insert(QuarantineEntry& entry);
    [[nodiscard]] Result<std::optional<QuarantineEntry>> find(std::int64_t id);
    [[nodiscard]] Result<std::vector<QuarantineEntry>> list(const QuarantineFilter& filter);
    [[nodiscard]] Result<std::int64_t> count(const QuarantineFilter& filter);
    [[nodiscard]] Result<std::int64_t> stored_bytes();
    [[nodiscard]] Result<std::vector<QuarantineEntry>> expired(FileTime now);
    [[nodiscard]] Status set_state(std::int64_t id, QuarantineState state, FileTime at);

private:
    Database& db_;
};

// ---- uninstall runs --------------------------------------------------------------------------

enum class RunState : std::uint8_t {
    planned = 1,
    running,
    awaiting_input,
    completed,
    completed_with_warnings,
    failed,
    cancelled,
    rolled_back,
};

struct UninstallRun {
    RunId id = 0;
    std::string uuid;
    SessionId session_id = 0;
    RunState state = RunState::planned;
    int current_stage = 0;
    std::string plan_json;
    std::string result_json;
    std::string requested_by_sid;
    bool reboot_required = false;
    FileTime created_at = 0;
    std::optional<FileTime> started_at;
    std::optional<FileTime> ended_at;
};

class RunRepository {
public:
    explicit RunRepository(Database& db) noexcept : db_(db) {}

    [[nodiscard]] Result<RunId> insert(UninstallRun& run);
    [[nodiscard]] Status update(const UninstallRun& run);
    [[nodiscard]] Result<UninstallRun> get(RunId id);
    [[nodiscard]] Result<std::vector<UninstallRun>> for_session(SessionId id);

private:
    Database& db_;
};

}  // namespace unmark::db

namespace unmark {
template <>
struct EnumNames<db::QuarantineKind> {
    static constexpr std::array entries{
        std::pair{db::QuarantineKind::file, std::string_view{"file"}},
        std::pair{db::QuarantineKind::directory, std::string_view{"directory"}},
        std::pair{db::QuarantineKind::registry_tree, std::string_view{"registry_tree"}},
        std::pair{db::QuarantineKind::registry_value, std::string_view{"registry_value"}},
        std::pair{db::QuarantineKind::system_object, std::string_view{"system_object"}},
    };
};
template <>
struct EnumNames<db::QuarantineState> {
    static constexpr std::array entries{
        std::pair{db::QuarantineState::stored, std::string_view{"stored"}},
        std::pair{db::QuarantineState::restored, std::string_view{"restored"}},
        std::pair{db::QuarantineState::purged, std::string_view{"purged"}},
        std::pair{db::QuarantineState::corrupt, std::string_view{"corrupt"}},
    };
};
template <>
struct EnumNames<db::RunState> {
    static constexpr std::array entries{
        std::pair{db::RunState::planned, std::string_view{"planned"}},
        std::pair{db::RunState::running, std::string_view{"running"}},
        std::pair{db::RunState::awaiting_input, std::string_view{"awaiting_input"}},
        std::pair{db::RunState::completed, std::string_view{"completed"}},
        std::pair{db::RunState::completed_with_warnings, std::string_view{"completed_with_warnings"}},
        std::pair{db::RunState::failed, std::string_view{"failed"}},
        std::pair{db::RunState::cancelled, std::string_view{"cancelled"}},
        std::pair{db::RunState::rolled_back, std::string_view{"rolled_back"}},
    };
};
template <>
struct EnumNames<db::AuditOutcome> {
    static constexpr std::array entries{
        std::pair{db::AuditOutcome::success, std::string_view{"success"}},
        std::pair{db::AuditOutcome::failure, std::string_view{"failure"}},
        std::pair{db::AuditOutcome::skipped, std::string_view{"skipped"}},
        std::pair{db::AuditOutcome::info, std::string_view{"info"}},
        std::pair{db::AuditOutcome::warning, std::string_view{"warning"}},
    };
};
}  // namespace unmark
