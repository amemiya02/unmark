#pragma once
// Forward-only, checksummed schema migrations embedded at build time from src/engine/sql.

#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/persist/sqlite.hpp"

namespace unmark::db {

struct Migration {
    int version = 0;          // parsed from the "NNN_" file name prefix
    std::string name;         // file name without extension, e.g. "001_initial"
    std::string_view sql;
    std::string checksum;     // SHA-256 hex of the SQL text
};

// Embedded migrations sorted by version. Fails if file names are malformed or duplicated.
[[nodiscard]] Result<std::vector<Migration>> embedded_migrations();

// Schema version recorded in schema_migrations (0 for an empty database).
[[nodiscard]] Result<int> current_schema_version(Database& db);

// Applies all pending migrations, each in its own transaction. Refuses to run when an
// already applied migration's checksum differs (tampering / edited migration) or when the
// database is newer than this binary (downgrade protection). Returns the resulting version.
[[nodiscard]] Result<int> apply_migrations(Database& db, std::span<const Migration> migrations);
[[nodiscard]] Result<int> apply_embedded_migrations(Database& db);

}  // namespace unmark::db
