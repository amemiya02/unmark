#pragma once
// Quarantine Vault: every destructive uninstall action first archives its target here.
//
// Storage: <root>\<uuid>.uqv, one AES-256-GCM container per entry:
//   header (64 bytes): "UNMKQV01" | u32 header size | u32 chunk size | key id[16] |
//                      entry uuid[16] | nonce prefix[8] | u64 plaintext size
//   chunks: u32 ciphertext length | ciphertext | tag[16]
//   nonce(i) = nonce prefix || BE32(i); AAD(i) = header || BE32(i) || final flag
// The plaintext stream is u32 metadata length | metadata JSON | payload. Truncating,
// reordering or splicing chunks breaks authentication. The 256-bit master key lives in
// <root>\vault.key, protected with DPAPI (the service account's scope).

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/error.hpp"
#include "unmark/crypto/aead.hpp"
#include "unmark/persist/repositories.hpp"
#include "unmark/persist/sqlite.hpp"

namespace unmark::vault {

struct VaultConfig {
    std::filesystem::path root;
    int retention_days = 21;                            // 14..30
    std::uint64_t max_file_bytes = 64ull * 1024 * 1024; // larger files are not archived
    crypto::DpapiScope key_scope = crypto::DpapiScope::current_user;
    bool restrict_directory_acl = false;                // SYSTEM/Administrators only (service)
};

struct StoreOptions {
    db::QuarantineKind kind = db::QuarantineKind::file;
    std::wstring original_identifier;
    std::optional<SessionId> session_id;
    std::optional<RunId> run_id;
    nlohmann::json metadata = nlohmann::json::object();
};

struct LoadedEntry {
    nlohmann::json metadata;
    std::vector<std::byte> payload;
};

class Vault {
public:
    [[nodiscard]] static Result<std::unique_ptr<Vault>> open(db::Database& db, VaultConfig config);

    [[nodiscard]] Result<db::QuarantineEntry> store_bytes(std::span<const std::byte> payload, StoreOptions options);
    // Archives the default stream (or the named stream for "path:stream") of a regular file,
    // with attributes, timestamps and the security descriptor. A reparse point is archived as
    // its link data only (payload empty) and is never followed. Refuses (precondition_failed)
    // when a reparse point in a parent component redirected the open.
    [[nodiscard]] Result<db::QuarantineEntry> store_file(const std::wstring& path, StoreOptions options);
    // Same, through a handle the caller already opened (FILE_READ_DATA | FILE_READ_ATTRIBUTES |
    // READ_CONTROL) and keeps open, so that the object checked, archived and then deleted is
    // one and the same. `path` ("file" or "file:stream") is recorded for restore and must be
    // what the handle refers to (verified again). Content is read from offset 0.
    [[nodiscard]] Result<db::QuarantineEntry> store_handle(void* handle, const std::wstring& path,
                                                           StoreOptions options);

    [[nodiscard]] Result<LoadedEntry> load(const db::QuarantineEntry& entry) const;

    // Writes an archived file back (missing parent directories are created). Fails with
    // conflict when the target exists and overwrite is false. Every step after the parent
    // directory was opened (and verified to contain no junction or symbolic link anywhere
    // from the volume root) is done relative to that handle or to the new file's handle:
    // nothing is resolved by name twice, so a parent swapped mid-restore cannot redirect
    // the write, the security descriptor or the rename.
    // With overwrite, the file or stream being replaced (a file with its alternate streams)
    // is archived first through the handle held across the replacement; the new entries
    // carry {"replacedByRestoreOf": entry.id} and no run id.
    // Restoring a stream whose base file is missing creates an empty base; restoring that
    // base afterwards writes into that very file (still empty, same file id), keeping the
    // stream, instead of reporting a conflict.
    [[nodiscard]] Status restore_file(const db::QuarantineEntry& entry, bool overwrite);

    [[nodiscard]] Status purge(const db::QuarantineEntry& entry);
    // Purges every stored entry whose retention expired; returns {count, bytes}.
    [[nodiscard]] Result<std::pair<std::int64_t, std::int64_t>> purge_expired(FileTime now);

    [[nodiscard]] const VaultConfig& config() const noexcept { return config_; }
    [[nodiscard]] bool fits(std::uint64_t size) const noexcept { return size <= config_.max_file_bytes; }

private:
    Vault(db::Database& db, VaultConfig config, std::array<std::byte, 16> key_id, crypto::Aes256Gcm cipher)
        : db_(db), config_(std::move(config)), key_id_(key_id), cipher_(std::move(cipher)) {}

    class Writer;
    [[nodiscard]] Result<db::QuarantineEntry> commit(Writer& writer, StoreOptions options, std::uint64_t payload_size,
                                                     std::string payload_sha256);

    db::Database& db_;
    VaultConfig config_;
    std::array<std::byte, 16> key_id_{};
    crypto::Aes256Gcm cipher_;
    // Empty base files created by stream restores ("<path key>|<file id>").
    std::mutex created_bases_mutex_;
    std::set<std::string> created_bases_;
};

}  // namespace unmark::vault
