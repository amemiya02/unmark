#pragma once
// Thin RAII wrapper over SQLite (WAL journal, foreign keys enforced, durable commits).

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/core/strings.hpp"

struct sqlite3;
struct sqlite3_stmt;

namespace unmark::db {

class Database;

class Statement {
public:
    Statement() = default;
    Statement(Statement&& other) noexcept;
    Statement& operator=(Statement&& other) noexcept;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    ~Statement();

    // Binding (1-based parameter indexes, as in SQLite).
    [[nodiscard]] Status bind_null(int index);
    [[nodiscard]] Status bind_int64(int index, std::int64_t value);
    [[nodiscard]] Status bind_double(int index, double value);
    [[nodiscard]] Status bind_text(int index, std::string_view utf8);
    [[nodiscard]] Status bind_blob(int index, std::span<const std::byte> data);

    template <class T>
    [[nodiscard]] Status bind(int index, const T& value);

    // Binds every argument in order starting at parameter 1.
    template <class... Args>
    [[nodiscard]] Status bind_all(const Args&... args) {
        int index = 0;
        Status status{};
        ((status = status ? bind(++index, args) : status), ...);
        return status;
    }

    // Returns true when a row is available, false when the statement is done.
    [[nodiscard]] Result<bool> step();
    // Steps to completion, ignoring rows.
    [[nodiscard]] Status exec();
    [[nodiscard]] Status reset();

    [[nodiscard]] int column_count() const noexcept;
    [[nodiscard]] bool is_null(int col) const noexcept;
    [[nodiscard]] std::int64_t int64(int col) const noexcept;
    [[nodiscard]] double real(int col) const noexcept;
    [[nodiscard]] std::string text(int col) const;
    [[nodiscard]] std::wstring wtext(int col) const { return str::to_wide(text(col)); }
    [[nodiscard]] std::vector<std::byte> blob(int col) const;
    [[nodiscard]] std::optional<std::int64_t> opt_int64(int col) const;
    [[nodiscard]] std::optional<std::string> opt_text(int col) const;
    [[nodiscard]] std::optional<std::wstring> opt_wtext(int col) const;
    [[nodiscard]] std::optional<std::vector<std::byte>> opt_blob(int col) const;

    [[nodiscard]] bool valid() const noexcept { return stmt_ != nullptr; }

private:
    friend class Database;
    Statement(sqlite3_stmt* stmt, sqlite3* db, std::unique_lock<std::recursive_mutex> lock) noexcept
        : stmt_(stmt), db_(db), lock_(std::move(lock)) {}
    [[nodiscard]] Status check(int rc, std::string_view what) const;

    sqlite3_stmt* stmt_ = nullptr;
    sqlite3* db_ = nullptr;
    // A live statement owns the connection's mutex (like a Transaction): another thread can
    // never run a statement inside this thread's open transaction, nor read changes() /
    // last_insert_rowid() of someone else's statement. Keep statements short-lived.
    std::unique_lock<std::recursive_mutex> lock_;
};

enum class TxMode { deferred, immediate, exclusive };

// BEGIN/COMMIT when the connection is in autocommit mode, SAVEPOINT/RELEASE when nested.
// Rolls back automatically unless commit() succeeded. A transaction owns the connection's
// (recursive) mutex for its whole lifetime, so another thread can never interleave its
// statements into this transaction or observe it half-done.
class Transaction {
public:
    Transaction(Transaction&& other) noexcept;
    Transaction& operator=(Transaction&&) = delete;
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    ~Transaction();

    [[nodiscard]] Status commit();
    void rollback() noexcept;

private:
    friend class Database;
    Transaction(Database* db, std::string savepoint, std::unique_lock<std::recursive_mutex> lock) noexcept
        : db_(db), savepoint_(std::move(savepoint)), lock_(std::move(lock)) {}
    Database* db_ = nullptr;
    std::string savepoint_;  // empty for a top-level transaction
    std::unique_lock<std::recursive_mutex> lock_;
    bool active_ = true;
};

struct OpenOptions {
    bool read_only = false;
    bool create_if_missing = true;
    int busy_timeout_ms = 10'000;
    // FULL makes every commit durable across power loss (WAL + FULL); NORMAL is faster.
    bool synchronous_full = true;
};

class Database {
public:
    [[nodiscard]] static Result<Database> open(const std::filesystem::path& file, const OpenOptions& options = {});
    [[nodiscard]] static Result<Database> open_memory();

    Database(Database&& other) noexcept;
    Database& operator=(Database&& other) noexcept;
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;
    ~Database();

    // Executes one or more SQL statements without parameters.
    [[nodiscard]] Status exec(std::string_view sql);
    [[nodiscard]] Result<Statement> prepare(std::string_view sql);
    [[nodiscard]] Result<Transaction> transaction(TxMode mode = TxMode::immediate);

    [[nodiscard]] std::int64_t last_insert_rowid() const noexcept;
    [[nodiscard]] std::int64_t changes() const noexcept;
    [[nodiscard]] bool in_transaction() const noexcept;
    [[nodiscard]] std::string last_error_message() const;
    [[nodiscard]] Result<std::string> pragma_text(std::string_view pragma);
    [[nodiscard]] sqlite3* native() const noexcept { return db_; }

    // Serializes multi-threaded access when one connection is shared (service process).
    [[nodiscard]] std::recursive_mutex& mutex() noexcept { return *mutex_; }

    // HMAC key used by every db::AuditLog created over this connection (empty: plain
    // SHA-256 chain). Set once, before the connection is shared between threads.
    void set_audit_key(std::vector<std::byte> key) { audit_key_ = std::move(key); }
    [[nodiscard]] const std::vector<std::byte>& audit_key() const noexcept { return audit_key_; }

private:
    explicit Database(sqlite3* db) noexcept;
    [[nodiscard]] Status configure(const OpenOptions& options, bool memory);

    sqlite3* db_ = nullptr;
    std::unique_ptr<std::recursive_mutex> mutex_;
    std::uint64_t savepoint_counter_ = 0;
    std::vector<std::byte> audit_key_;
    friend class Transaction;
};

// ---- generic binding -------------------------------------------------------------------

template <class T>
Status Statement::bind(int index, const T& value) {
    using U = std::remove_cvref_t<T>;
    if constexpr (std::is_same_v<U, std::nullptr_t> || std::is_same_v<U, std::nullopt_t>) {
        return bind_null(index);
    } else if constexpr (std::is_same_v<U, bool>) {
        return bind_int64(index, value ? 1 : 0);
    } else if constexpr (std::is_integral_v<U> || std::is_enum_v<U>) {
        return bind_int64(index, static_cast<std::int64_t>(value));
    } else if constexpr (std::is_floating_point_v<U>) {
        return bind_double(index, static_cast<double>(value));
    } else if constexpr (std::is_same_v<U, std::string> || std::is_same_v<U, std::string_view>) {
        return bind_text(index, value);
    } else if constexpr (std::is_same_v<U, const char*> || std::is_same_v<U, char*>) {
        return value ? bind_text(index, value) : bind_null(index);
    } else if constexpr (std::is_same_v<U, std::wstring> || std::is_same_v<U, std::wstring_view>) {
        return bind_text(index, str::to_utf8(value));
    } else if constexpr (std::is_same_v<U, std::vector<std::byte>>) {
        return bind_blob(index, std::span<const std::byte>(value));
    } else if constexpr (std::is_same_v<U, std::span<const std::byte>>) {
        return bind_blob(index, value);
    } else {
        // std::optional<X>
        if (!value.has_value()) {
            return bind_null(index);
        }
        return bind(index, *value);
    }
}

}  // namespace unmark::db
