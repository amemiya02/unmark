#pragma once
// Compile-time embedded resources (SQL migrations, default rule sets).
// Generated translation units are produced by cmake/embed_files.cmake.

#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

namespace unmark::embed {

struct EmbeddedFile {
    const char* name;  // file name without directory, e.g. "001_initial.sql"
    const char* data;  // NUL terminated for convenience; size excludes the terminator
    std::size_t size;

    [[nodiscard]] std::string_view view() const noexcept { return {data, size}; }
};

[[nodiscard]] inline std::optional<EmbeddedFile> find(std::span<const EmbeddedFile> files,
                                                      std::string_view name) noexcept {
    for (const auto& f : files) {
        if (name == f.name) {
            return f;
        }
    }
    return std::nullopt;
}

}  // namespace unmark::embed

namespace unmark::resources::migrations {
// All files under src/engine/sql, ordered by file name.
std::span<const ::unmark::embed::EmbeddedFile> files() noexcept;
}  // namespace unmark::resources::migrations

namespace unmark::resources::config {
// Default configuration files under src/engine/config.
std::span<const ::unmark::embed::EmbeddedFile> files() noexcept;
}  // namespace unmark::resources::config
