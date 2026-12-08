#include "unmark/persist/migrations.hpp"

#include <algorithm>
#include <charconv>
#include <format>
#include <map>

#include "unmark/core/embedded.hpp"
#include "unmark/core/time.hpp"
#include "unmark/crypto/hash.hpp"

namespace unmark::db {

Result<std::vector<Migration>> embedded_migrations() {
    std::vector<Migration> out;
    for (const auto& f : resources::migrations::files()) {
        const std::string_view name = f.name;
        if (!name.ends_with(".sql")) {
            continue;
        }
        const auto underscore = name.find('_');
        int version = 0;
        if (underscore == std::string_view::npos ||
            std::from_chars(name.data(), name.data() + underscore, version).ptr != name.data() + underscore ||
            version <= 0) {
            return fail(Errc::internal, std::format("migration '{}' must be named NNN_description.sql", name));
        }
        // Checksum over LF-normalized text: a CRLF checkout must not invalidate databases.
        std::string normalized;
        normalized.reserve(f.size);
        for (const char ch : f.view()) {
            if (ch != '\r') {
                normalized.push_back(ch);
            }
        }
        UM_TRY_ASSIGN(auto checksum, crypto::sha256_hex(normalized));
        out.push_back(Migration{version, std::string(name.substr(0, name.size() - 4)), f.view(), std::move(checksum)});
    }
    std::sort(out.begin(), out.end(), [](const Migration& a, const Migration& b) { return a.version < b.version; });
    for (std::size_t i = 1; i < out.size(); ++i) {
        if (out[i].version == out[i - 1].version) {
            return fail(Errc::internal, std::format("duplicate migration version {}", out[i].version));
        }
    }
    return out;
}

Result<int> current_schema_version(Database& db) {
    UM_TRY_ASSIGN(auto exists,
                  db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'schema_migrations'"));
    UM_TRY_ASSIGN(const bool has_table, exists.step());
    if (!has_table) {
        return 0;
    }
    UM_TRY_ASSIGN(auto q, db.prepare("SELECT coalesce(max(version), 0) FROM schema_migrations"));
    UM_TRY_ASSIGN(const bool row, q.step());
    return row ? static_cast<int>(q.int64(0)) : 0;
}

Result<int> apply_migrations(Database& db, std::span<const Migration> migrations) {
    std::scoped_lock lock(db.mutex());
    UM_TRY(db.exec(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "  version    INTEGER PRIMARY KEY,"
        "  name       TEXT    NOT NULL,"
        "  checksum   TEXT    NOT NULL CHECK (length(checksum) = 64),"
        "  applied_at INTEGER NOT NULL"
        ") STRICT"));

    std::map<int, std::string> applied;
    {
        UM_TRY_ASSIGN(auto q, db.prepare("SELECT version, checksum FROM schema_migrations ORDER BY version"));
        while (true) {
            UM_TRY_ASSIGN(const bool row, q.step());
            if (!row) {
                break;
            }
            applied.emplace(static_cast<int>(q.int64(0)), q.text(1));
        }
    }

    for (const auto& [version, checksum] : applied) {
        const auto it = std::find_if(migrations.begin(), migrations.end(),
                                     [v = version](const Migration& m) { return m.version == v; });
        if (it == migrations.end()) {
            return fail(Errc::precondition_failed,
                        std::format("database schema version {} is newer than this build supports", version));
        }
        if (it->checksum != checksum) {
            return fail(Errc::integrity_violation,
                        std::format("applied migration {} ('{}') does not match the shipped migration", version,
                                    it->name));
        }
    }

    int current = applied.empty() ? 0 : applied.rbegin()->first;
    for (const auto& m : migrations) {
        if (m.version <= current) {
            continue;
        }
        UM_TRY_ASSIGN(auto tx, db.transaction(TxMode::exclusive));
        if (auto st = db.exec(m.sql); !st) {
            auto e = st.error();
            e.message = std::format("migration {} ('{}') failed: {}", m.version, m.name, e.message);
            return std::unexpected(std::move(e));
        }
        UM_TRY_ASSIGN(auto ins, db.prepare("INSERT INTO schema_migrations (version, name, checksum, applied_at) "
                                           "VALUES (?1, ?2, ?3, ?4)"));
        UM_TRY(ins.bind_all(m.version, m.name, m.checksum, now_filetime()));
        UM_TRY(ins.exec());
        UM_TRY(tx.commit());
        current = m.version;
    }

    // Integrity check after every upgrade/open: catches torn or tampered files early.
    UM_TRY_ASSIGN(auto check, db.pragma_text("PRAGMA quick_check"));
    if (check != "ok") {
        return fail(Errc::integrity_violation, std::format("database quick_check failed: {}", check));
    }
    UM_TRY_ASSIGN(auto fk, db.prepare("PRAGMA foreign_key_check"));
    UM_TRY_ASSIGN(const bool violation, fk.step());
    if (violation) {
        return fail(Errc::integrity_violation, std::format("foreign key violation in table '{}'", fk.text(0)));
    }
    return current;
}

Result<int> apply_embedded_migrations(Database& db) {
    UM_TRY_ASSIGN(const auto migrations, embedded_migrations());
    return apply_migrations(db, migrations);
}

}  // namespace unmark::db
