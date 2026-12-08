#include "unmark/persist/sqlite.hpp"

#include <sqlite3.h>

#include <format>

namespace unmark::db {

namespace {

Error sqlite_error(int rc, sqlite3* db, std::string_view what,
                   std::source_location loc = std::source_location::current()) {
    const char* msg = db != nullptr ? sqlite3_errmsg(db) : sqlite3_errstr(rc);
    Errc code = Errc::database;
    switch (rc & 0xFF) {
        case SQLITE_BUSY:
        case SQLITE_LOCKED: code = Errc::busy; break;
        case SQLITE_CONSTRAINT: code = Errc::conflict; break;
        case SQLITE_PERM:
        case SQLITE_AUTH:
        case SQLITE_READONLY: code = Errc::access_denied; break;
        case SQLITE_NOTFOUND:
        case SQLITE_CANTOPEN: code = Errc::not_found; break;
        case SQLITE_CORRUPT:
        case SQLITE_NOTADB: code = Errc::integrity_violation; break;
        default: break;
    }
    return Error::make(code, std::format("{}: sqlite error {} ({})", what, rc, msg != nullptr ? msg : "?"), loc);
}

}  // namespace

// ---- Statement --------------------------------------------------------------------------

Statement::Statement(Statement&& other) noexcept
    : stmt_(std::exchange(other.stmt_, nullptr)),
      db_(std::exchange(other.db_, nullptr)),
      lock_(std::move(other.lock_)) {}

Statement& Statement::operator=(Statement&& other) noexcept {
    if (this != &other) {
        if (stmt_ != nullptr) {
            sqlite3_finalize(stmt_);
        }
        stmt_ = std::exchange(other.stmt_, nullptr);
        db_ = std::exchange(other.db_, nullptr);
        if (lock_.owns_lock()) lock_.unlock();
        lock_ = std::move(other.lock_);
    }
    return *this;
}

Statement::~Statement() {
    if (stmt_ != nullptr) {
        sqlite3_finalize(stmt_);
    }
    // lock_ is released after finalization (member destruction).
}

Status Statement::check(int rc, std::string_view what) const {
    if (rc == SQLITE_OK) {
        return {};
    }
    return std::unexpected(sqlite_error(rc, db_, what));
}

Status Statement::bind_null(int index) { return check(sqlite3_bind_null(stmt_, index), "bind_null"); }

Status Statement::bind_int64(int index, std::int64_t value) {
    return check(sqlite3_bind_int64(stmt_, index, value), "bind_int64");
}

Status Statement::bind_double(int index, double value) {
    return check(sqlite3_bind_double(stmt_, index, value), "bind_double");
}

Status Statement::bind_text(int index, std::string_view utf8) {
    // SQLITE_TRANSIENT: SQLite copies the buffer; callers may pass temporaries.
    return check(sqlite3_bind_text64(stmt_, index, utf8.data(), utf8.size(), SQLITE_TRANSIENT, SQLITE_UTF8),
                 "bind_text");
}

Status Statement::bind_blob(int index, std::span<const std::byte> data) {
    if (data.empty()) {
        // A NULL data pointer would bind SQL NULL; an empty blob is a distinct value.
        return check(sqlite3_bind_zeroblob(stmt_, index, 0), "bind_blob");
    }
    return check(sqlite3_bind_blob64(stmt_, index, data.data(), data.size(), SQLITE_TRANSIENT), "bind_blob");
}

Result<bool> Statement::step() {
    const int rc = sqlite3_step(stmt_);
    if (rc == SQLITE_ROW) {
        return true;
    }
    if (rc == SQLITE_DONE) {
        return false;
    }
    return std::unexpected(sqlite_error(rc, db_, std::format("step '{}'", sqlite3_sql(stmt_))));
}

Status Statement::exec() {
    while (true) {
        UM_TRY_ASSIGN(const bool row, step());
        if (!row) {
            return {};
        }
    }
}

Status Statement::reset() {
    const int rc = sqlite3_reset(stmt_);
    sqlite3_clear_bindings(stmt_);
    return check(rc, "reset");
}

int Statement::column_count() const noexcept { return sqlite3_column_count(stmt_); }

bool Statement::is_null(int col) const noexcept { return sqlite3_column_type(stmt_, col) == SQLITE_NULL; }

std::int64_t Statement::int64(int col) const noexcept { return sqlite3_column_int64(stmt_, col); }

double Statement::real(int col) const noexcept { return sqlite3_column_double(stmt_, col); }

std::string Statement::text(int col) const {
    const auto* p = reinterpret_cast<const char*>(sqlite3_column_text(stmt_, col));
    const int n = sqlite3_column_bytes(stmt_, col);
    return p != nullptr ? std::string(p, static_cast<std::size_t>(n)) : std::string{};
}

std::vector<std::byte> Statement::blob(int col) const {
    const auto* p = static_cast<const std::byte*>(sqlite3_column_blob(stmt_, col));
    const int n = sqlite3_column_bytes(stmt_, col);
    if (p == nullptr || n <= 0) {
        return {};
    }
    return std::vector<std::byte>(p, p + n);
}

std::optional<std::int64_t> Statement::opt_int64(int col) const {
    if (is_null(col)) {
        return std::nullopt;
    }
    return int64(col);
}

std::optional<std::string> Statement::opt_text(int col) const {
    if (is_null(col)) {
        return std::nullopt;
    }
    return text(col);
}

std::optional<std::wstring> Statement::opt_wtext(int col) const {
    if (is_null(col)) {
        return std::nullopt;
    }
    return wtext(col);
}

std::optional<std::vector<std::byte>> Statement::opt_blob(int col) const {
    if (is_null(col)) {
        return std::nullopt;
    }
    return blob(col);
}

// ---- Transaction ------------------------------------------------------------------------

Transaction::Transaction(Transaction&& other) noexcept
    : db_(std::exchange(other.db_, nullptr)),
      savepoint_(std::move(other.savepoint_)),
      lock_(std::move(other.lock_)),
      active_(other.active_) {
    other.active_ = false;
}

Transaction::~Transaction() { rollback(); }

Status Transaction::commit() {
    if (!active_ || db_ == nullptr) {
        return fail(Errc::conflict, "transaction is not active");
    }
    const std::string sql = savepoint_.empty() ? std::string("COMMIT") : "RELEASE " + savepoint_;
    UM_TRY(db_->exec(sql));
    active_ = false;
    if (lock_.owns_lock()) {
        lock_.unlock();
    }
    return {};
}

void Transaction::rollback() noexcept {
    if (!active_ || db_ == nullptr) {
        if (lock_.owns_lock()) {
            lock_.unlock();
        }
        return;
    }
    active_ = false;
    // Errors are ignored: SQLite may already have rolled back (e.g. after SQLITE_FULL).
    if (savepoint_.empty()) {
        sqlite3_exec(db_->native(), "ROLLBACK", nullptr, nullptr, nullptr);
    } else {
        const std::string sql = "ROLLBACK TO " + savepoint_ + "; RELEASE " + savepoint_;
        sqlite3_exec(db_->native(), sql.c_str(), nullptr, nullptr, nullptr);
    }
    if (lock_.owns_lock()) {
        lock_.unlock();
    }
}

// ---- Database ---------------------------------------------------------------------------

Database::Database(sqlite3* db) noexcept : db_(db), mutex_(std::make_unique<std::recursive_mutex>()) {}

Database::Database(Database&& other) noexcept
    : db_(std::exchange(other.db_, nullptr)),
      mutex_(std::move(other.mutex_)),
      savepoint_counter_(other.savepoint_counter_),
      audit_key_(std::move(other.audit_key_)) {}

Database& Database::operator=(Database&& other) noexcept {
    if (this != &other) {
        if (db_ != nullptr) {
            sqlite3_close_v2(db_);
        }
        db_ = std::exchange(other.db_, nullptr);
        mutex_ = std::move(other.mutex_);
        savepoint_counter_ = other.savepoint_counter_;
        audit_key_ = std::move(other.audit_key_);
    }
    return *this;
}

Database::~Database() {
    if (db_ != nullptr) {
        sqlite3_close_v2(db_);
    }
}

Result<Database> Database::open(const std::filesystem::path& file, const OpenOptions& options) {
    int flags = SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_EXRESCODE | SQLITE_OPEN_NOFOLLOW;
    flags |= options.read_only ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE;
    if (!options.read_only && options.create_if_missing) {
        flags |= SQLITE_OPEN_CREATE;
    }
    sqlite3* raw = nullptr;
    const std::string utf8 = str::to_utf8(file.wstring());
    const int rc = sqlite3_open_v2(utf8.c_str(), &raw, flags, nullptr);
    Database db(raw);
    if (rc != SQLITE_OK) {
        return std::unexpected(sqlite_error(rc, raw, std::format("open '{}'", utf8)));
    }
    UM_TRY(db.configure(options, /*memory=*/false));
    return db;
}

Result<Database> Database::open_memory() {
    sqlite3* raw = nullptr;
    const int rc = sqlite3_open_v2(":memory:", &raw,
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX |
                                       SQLITE_OPEN_EXRESCODE,
                                   nullptr);
    Database db(raw);
    if (rc != SQLITE_OK) {
        return std::unexpected(sqlite_error(rc, raw, "open :memory:"));
    }
    UM_TRY(db.configure(OpenOptions{}, /*memory=*/true));
    return db;
}

Status Database::configure(const OpenOptions& options, bool memory) {
    sqlite3_extended_result_codes(db_, 1);
    sqlite3_busy_timeout(db_, options.busy_timeout_ms);

    // Hardening: no extension loading, no writable_schema tricks, no double-quoted string
    // literals (they silently turn typos into strings).
    int ignored = 0;
    sqlite3_db_config(db_, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, &ignored);
    sqlite3_db_config(db_, SQLITE_DBCONFIG_DEFENSIVE, 1, &ignored);
    sqlite3_db_config(db_, SQLITE_DBCONFIG_DQS_DML, 0, &ignored);
    sqlite3_db_config(db_, SQLITE_DBCONFIG_DQS_DDL, 0, &ignored);
    sqlite3_db_config(db_, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, &ignored);
    sqlite3_db_config(db_, SQLITE_DBCONFIG_ENABLE_FKEY, 1, &ignored);

    UM_TRY(exec("PRAGMA foreign_keys = ON"));
    // REPLACE conflict resolution must fire DELETE triggers too (append-only audit log).
    UM_TRY(exec("PRAGMA recursive_triggers = ON"));
    UM_TRY_ASSIGN(const auto fk, pragma_text("PRAGMA foreign_keys"));
    if (fk != "1") {
        return fail(Errc::database, "foreign key enforcement could not be enabled");
    }
    if (!memory && !options.read_only) {
        UM_TRY_ASSIGN(const auto mode, pragma_text("PRAGMA journal_mode = WAL"));
        if (str::to_lower_ascii(mode) != "wal") {
            return fail(Errc::database, std::format("WAL journal mode unavailable (got '{}')", mode));
        }
        UM_TRY(exec(options.synchronous_full ? "PRAGMA synchronous = FULL" : "PRAGMA synchronous = NORMAL"));
    }
    UM_TRY(exec("PRAGMA temp_store = MEMORY"));
    return {};
}

Status Database::exec(std::string_view sql) {
    std::scoped_lock lock(*mutex_);
    const std::string copy(sql);
    char* err = nullptr;
    const int rc = sqlite3_exec(db_, copy.c_str(), nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err != nullptr ? err : sqlite3_errstr(rc);
        sqlite3_free(err);
        auto e = sqlite_error(rc, db_, "exec");
        e.message = std::format("exec: sqlite error {} ({})", rc, msg);
        return std::unexpected(std::move(e));
    }
    return {};
}

Result<Statement> Database::prepare(std::string_view sql) {
    std::unique_lock lock(*mutex_);
    sqlite3_stmt* stmt = nullptr;
    const char* tail = nullptr;
    const int rc = sqlite3_prepare_v3(db_, sql.data(), static_cast<int>(sql.size()), 0, &stmt, &tail);
    if (rc != SQLITE_OK) {
        return std::unexpected(sqlite_error(rc, db_, std::format("prepare '{}'", sql)));
    }
    if (stmt == nullptr) {
        return fail(Errc::invalid_argument, "prepare: empty statement");
    }
    Statement s(stmt, db_, std::move(lock));
    if (tail != nullptr) {
        const std::string_view rest(tail, static_cast<std::size_t>(sql.data() + sql.size() - tail));
        if (!str::trim(rest).empty()) {
            return fail(Errc::invalid_argument, "prepare: multiple statements are not allowed");
        }
    }
    return s;
}

Result<Transaction> Database::transaction(TxMode mode) {
    std::unique_lock lock(*mutex_);  // held until commit/rollback (recursive: nesting is fine)
    if (sqlite3_get_autocommit(db_) != 0) {
        const char* begin = mode == TxMode::immediate   ? "BEGIN IMMEDIATE"
                            : mode == TxMode::exclusive ? "BEGIN EXCLUSIVE"
                                                        : "BEGIN DEFERRED";
        UM_TRY(exec(begin));
        return Transaction(this, {}, std::move(lock));
    }
    std::string name = std::format("um_sp_{}", ++savepoint_counter_);
    UM_TRY(exec("SAVEPOINT " + name));
    return Transaction(this, std::move(name), std::move(lock));
}

std::int64_t Database::last_insert_rowid() const noexcept { return sqlite3_last_insert_rowid(db_); }

std::int64_t Database::changes() const noexcept { return sqlite3_changes64(db_); }

bool Database::in_transaction() const noexcept { return sqlite3_get_autocommit(db_) == 0; }

std::string Database::last_error_message() const { return sqlite3_errmsg(db_); }

Result<std::string> Database::pragma_text(std::string_view pragma) {
    UM_TRY_ASSIGN(auto stmt, prepare(pragma));
    UM_TRY_ASSIGN(const bool row, stmt.step());
    if (!row) {
        return std::string{};
    }
    return stmt.text(0);
}

}  // namespace unmark::db
