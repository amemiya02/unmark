#include "unmark/vault/vault.hpp"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <cstring>
#include <functional>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/fs/file_info.hpp"

namespace unmark::vault {

namespace {

using nlohmann::json;

constexpr char k_container_magic[8] = {'U', 'N', 'M', 'K', 'Q', 'V', '0', '1'};
constexpr char k_key_magic[8] = {'U', 'N', 'M', 'K', 'V', 'K', '0', '1'};
constexpr std::uint32_t k_header_size = 64;
constexpr std::uint32_t k_chunk_size = 1u << 20;
constexpr std::uint32_t k_max_chunk_size = 16u << 20;
constexpr std::string_view k_key_entropy = "Unmark.Vault.MasterKey.v1";

std::span<const std::byte> bytes_of(std::string_view s) {
    return std::as_bytes(std::span<const char>(s.data(), s.size()));
}

void put_u32(std::vector<std::byte>& out, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFF));
}
void put_u64(std::vector<std::byte>& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFF));
}
std::uint32_t get_u32(const std::byte* p) {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(p[i]) << (8 * i);
    return v;
}
std::uint64_t get_u64(const std::byte* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(p[i]) << (8 * i);
    return v;
}

std::array<std::byte, 16> uuid_bytes(const std::string& uuid) {
    std::string hex;
    for (const char c : uuid) {
        if (c != '-') hex.push_back(c);
    }
    std::array<std::byte, 16> out{};
    if (const auto decoded = str::hex_decode(hex); decoded && decoded->size() == 16) {
        std::memcpy(out.data(), decoded->data(), 16);
    }
    return out;
}

crypto::GcmNonce nonce_for(const std::array<std::byte, 8>& prefix, std::uint32_t index) {
    crypto::GcmNonce n{};
    std::memcpy(n.data(), prefix.data(), 8);
    n[8] = static_cast<std::byte>(index >> 24);
    n[9] = static_cast<std::byte>(index >> 16);
    n[10] = static_cast<std::byte>(index >> 8);
    n[11] = static_cast<std::byte>(index);
    return n;
}

std::vector<std::byte> aad_for(std::span<const std::byte> header, std::uint32_t index, bool final_chunk) {
    std::vector<std::byte> aad(header.begin(), header.end());
    aad.push_back(static_cast<std::byte>(index >> 24));
    aad.push_back(static_cast<std::byte>(index >> 16));
    aad.push_back(static_cast<std::byte>(index >> 8));
    aad.push_back(static_cast<std::byte>(index));
    aad.push_back(final_chunk ? std::byte{1} : std::byte{0});
    return aad;
}

Result<std::vector<std::byte>> read_whole_file(const std::wstring& p) {
    wil::unique_hfile h(::CreateFileW(path::to_extended(p).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!h) {
        return fail_win32("open " + str::to_utf8(p));
    }
    LARGE_INTEGER size{};
    if (!::GetFileSizeEx(h.get(), &size)) {
        return fail_win32("GetFileSizeEx");
    }
    if (size.QuadPart > (1ll << 31)) {
        return fail(Errc::precondition_failed, "vault container too large");
    }
    std::vector<std::byte> data(static_cast<std::size_t>(size.QuadPart));
    std::size_t off = 0;
    while (off < data.size()) {
        DWORD read = 0;
        const auto want = static_cast<DWORD>(std::min<std::size_t>(data.size() - off, 1u << 24));
        if (!::ReadFile(h.get(), data.data() + off, want, &read, nullptr) || read == 0) {
            return fail_win32("ReadFile " + str::to_utf8(p));
        }
        off += read;
    }
    return data;
}

Status write_new_file(const std::wstring& p, std::span<const std::byte> data) {
    wil::unique_hfile h(::CreateFileW(path::to_extended(p).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                      FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h) {
        return fail_win32("create " + str::to_utf8(p));
    }
    std::size_t off = 0;
    while (off < data.size()) {
        DWORD written = 0;
        const auto n = static_cast<DWORD>(std::min<std::size_t>(data.size() - off, 1u << 24));
        if (!::WriteFile(h.get(), data.data() + off, n, &written, nullptr)) {
            return fail_win32("WriteFile " + str::to_utf8(p));
        }
        off += written;
    }
    if (!::FlushFileBuffers(h.get())) {
        return fail_win32("FlushFileBuffers " + str::to_utf8(p));
    }
    return {};
}

// A key file not owned by SYSTEM/Administrators was planted (e.g. a machine-scope DPAPI blob
// whose key the planter knows): never trust it.
Status verify_trusted_owner(const std::wstring& file) {
    wil::unique_hfile h(::CreateFileW(path::to_extended(file).c_str(), READ_CONTROL, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!h) return fail_win32("open " + str::to_utf8(file));
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD rc = ::GetSecurityInfo(h.get(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr,
                                       nullptr, &sd);
    if (rc != ERROR_SUCCESS) return fail_win32(rc, "query owner of " + str::to_utf8(file));
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    if (::IsWellKnownSid(owner, WinLocalSystemSid) || ::IsWellKnownSid(owner, WinBuiltinAdministratorsSid)) {
        return {};
    }
    return fail(Errc::integrity_violation, "vault key file has an untrusted owner: " + str::to_utf8(file));
}

using KeyMaterial = std::pair<std::array<std::byte, 16>, std::vector<std::byte>>;

Result<KeyMaterial> split_key(std::vector<std::byte>& plain) {
    auto wipe = wil::scope_exit([&] { crypto::secure_zero(plain); });
    if (plain.size() != 48) {
        return fail(Errc::integrity_violation, "vault key has an unexpected size");
    }
    std::array<std::byte, 16> id{};
    std::memcpy(id.data(), plain.data(), 16);
    std::vector<std::byte> key(plain.begin() + 16, plain.end());
    return KeyMaterial{id, std::move(key)};
}

// Master key: "UNMKVK01" | u32 blob length | DPAPI(key id[16] | key[32]).
Result<KeyMaterial> load_or_create_key(const std::filesystem::path& root, crypto::DpapiScope scope,
                                       bool require_trusted_owner) {
    const auto key_path = (root / L"vault.key").wstring();
    const auto entropy = bytes_of(k_key_entropy);
    // Two rounds at most: when another instance creates the key between our existence check
    // and our commit, the second round loads theirs.
    for (int round = 0; round < 2; ++round) {
        if (::GetFileAttributesW(path::to_extended(key_path).c_str()) != INVALID_FILE_ATTRIBUTES) {
            if (require_trusted_owner) {
                UM_TRY(verify_trusted_owner(key_path));
            }
            UM_TRY_ASSIGN(const auto data, read_whole_file(key_path));
            if (data.size() < 12 || std::memcmp(data.data(), k_key_magic, 8) != 0) {
                return fail(Errc::integrity_violation, "vault key file is corrupt");
            }
            const auto len = get_u32(data.data() + 8);
            if (len + 12 != data.size()) {
                return fail(Errc::integrity_violation, "vault key file is truncated");
            }
            // Never regenerate on failure: existing entries would become unreadable.
            UM_TRY_ASSIGN(auto plain, crypto::dpapi_unprotect(std::span<const std::byte>(data).subspan(12), entropy));
            return split_key(plain);
        }
        if (const DWORD err = ::GetLastError(); err != ERROR_FILE_NOT_FOUND) {
            // Access denied, a broken parent, ...: creating a new key would orphan every entry.
            return fail_win32(err, "inspect vault key " + str::to_utf8(key_path));
        }
        std::vector<std::byte> plain(48);
        auto wipe = wil::scope_exit([&] { crypto::secure_zero(plain); });
        UM_TRY(crypto::random_bytes(plain));
        UM_TRY_ASSIGN(const auto blob, crypto::dpapi_protect(plain, entropy, scope));
        std::vector<std::byte> file;
        for (const char c : k_key_magic) file.push_back(static_cast<std::byte>(c));
        put_u32(file, static_cast<std::uint32_t>(blob.size()));
        file.insert(file.end(), blob.begin(), blob.end());
        const auto temp = key_path + L".new";
        ::DeleteFileW(path::to_extended(temp).c_str());
        UM_TRY(write_new_file(temp, file));
        // MOVEFILE without REPLACE: if another instance created a key concurrently, keep theirs.
        if (!::MoveFileExW(path::to_extended(temp).c_str(), path::to_extended(key_path).c_str(),
                           MOVEFILE_WRITE_THROUGH)) {
            const DWORD err = ::GetLastError();
            ::DeleteFileW(path::to_extended(temp).c_str());
            if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) {
                continue;  // load the concurrently created key
            }
            return fail_win32(err, "commit vault key " + str::to_utf8(key_path));
        }
        return split_key(plain);
    }
    return fail(Errc::conflict, "the vault key could neither be created nor loaded");
}

std::string sddl_of(HANDLE h) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (::GetSecurityInfo(h, SE_FILE_OBJECT,
                          OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr,
                          nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS) {
        return {};
    }
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    LPWSTR text = nullptr;
    if (!::ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &text, nullptr)) {
        return {};
    }
    std::string out = str::to_utf8(text);
    ::LocalFree(text);
    return out;
}

// Applies an archived descriptor to an open handle (WRITE_DAC; WRITE_OWNER for the owner).
// The handle is the object we just created, never a name that could be re-resolved.
void apply_security(HANDLE h, const std::string& sddl) {
    if (sddl.empty()) {
        return;
    }
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(str::to_wide(sddl).c_str(), SDDL_REVISION_1, &sd,
                                                                nullptr)) {
        return;
    }
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    ::GetSecurityDescriptorControl(sd, &control, &revision);
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    ::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
    PSID owner = nullptr;
    ::GetSecurityDescriptorOwner(sd, &owner, &defaulted);
    const SECURITY_INFORMATION info = DACL_SECURITY_INFORMATION |
                                      ((control & SE_DACL_PROTECTED) != 0 ? PROTECTED_DACL_SECURITY_INFORMATION
                                                                          : UNPROTECTED_DACL_SECURITY_INFORMATION);
    ::SetSecurityInfo(h, SE_FILE_OBJECT, info, nullptr, nullptr, present ? dacl : nullptr, nullptr);
    if (owner != nullptr) {
        // Requires WRITE_OWNER (and SeRestorePrivilege for arbitrary owners); best effort.
        ::SetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, owner, nullptr, nullptr, nullptr);
    }
}

Status write_all(HANDLE h, std::span<const std::byte> data, const std::string& what) {
    std::size_t off = 0;
    while (off < data.size()) {
        DWORD written = 0;
        const auto n = static_cast<DWORD>(std::min<std::size_t>(data.size() - off, 1u << 24));
        if (!::WriteFile(h, data.data() + off, n, &written, nullptr) || written == 0) {
            return fail_win32("write " + what);
        }
        off += written;
    }
    return {};
}

// Best effort: a failed cleanup leaves an inert temp file, never a wrong object.
void dispose_quietly(HANDLE h) {
    FILE_DISPOSITION_INFO_EX ex{};
    ex.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
               FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
    if (!::SetFileInformationByHandle(h, FileDispositionInfoEx, &ex, sizeof(ex))) {
        FILE_DISPOSITION_INFO legacy{TRUE};
        ::SetFileInformationByHandle(h, FileDispositionInfo, &legacy, sizeof(legacy));
    }
}

}  // namespace

// ---- streaming container writer ----------------------------------------------------------------

class Vault::Writer {
public:
    Writer(const crypto::Aes256Gcm& cipher, const std::array<std::byte, 16>& key_id, const std::string& entry_uuid,
           std::wstring final_path, std::uint64_t plaintext_size)
        : cipher_(cipher), final_path_(std::move(final_path)), temp_path_(final_path_ + L".tmp") {
        header_.reserve(k_header_size);
        for (const char c : k_container_magic) header_.push_back(static_cast<std::byte>(c));
        put_u32(header_, k_header_size);
        put_u32(header_, k_chunk_size);
        header_.insert(header_.end(), key_id.begin(), key_id.end());
        const auto u = uuid_bytes(entry_uuid);
        header_.insert(header_.end(), u.begin(), u.end());
        prefix_ok_ = static_cast<bool>(crypto::random_bytes(nonce_prefix_));
        header_.insert(header_.end(), nonce_prefix_.begin(), nonce_prefix_.end());
        put_u64(header_, plaintext_size);
    }

    Writer(const Writer&) = delete;
    Writer& operator=(const Writer&) = delete;

    ~Writer() {
        file_.reset();
        if (!committed_) {
            ::DeleteFileW(path::to_extended(temp_path_).c_str());
        }
    }

    Status open() {
        if (!prefix_ok_) {
            return fail(Errc::crypto, "random nonce prefix unavailable");
        }
        file_.reset(::CreateFileW(path::to_extended(temp_path_).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                  FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!file_) {
            return fail_win32("create vault container " + str::to_utf8(temp_path_));
        }
        return raw_write(header_);
    }

    Status write(std::span<const std::byte> data) {
        while (!data.empty()) {
            if (pending_.size() == k_chunk_size) {
                UM_TRY(seal(false));  // more data follows: the pending chunk is not final
            }
            const auto n = std::min<std::size_t>(data.size(), k_chunk_size - pending_.size());
            pending_.insert(pending_.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(n));
            data = data.subspan(n);
        }
        return {};
    }

    Status finish() {
        UM_TRY(seal(true));
        if (!::FlushFileBuffers(file_.get())) {
            return fail_win32("flush vault container");
        }
        file_.reset();
        if (!::MoveFileExW(path::to_extended(temp_path_).c_str(), path::to_extended(final_path_).c_str(),
                           MOVEFILE_WRITE_THROUGH)) {
            return fail_win32("commit vault container");
        }
        committed_ = true;
        return {};
    }

    // Reverts a committed container (used when the database insert fails).
    void discard() {
        if (committed_) {
            ::DeleteFileW(path::to_extended(final_path_).c_str());
        }
    }

    [[nodiscard]] std::uint64_t bytes_written() const noexcept { return written_; }
    [[nodiscard]] const std::wstring& final_path() const noexcept { return final_path_; }

private:
    Status raw_write(std::span<const std::byte> data) {
        DWORD n = 0;
        if (!::WriteFile(file_.get(), data.data(), static_cast<DWORD>(data.size()), &n, nullptr) || n != data.size()) {
            return fail_win32("write vault container");
        }
        written_ += n;
        return {};
    }

    Status seal(bool final_chunk) {
        std::vector<std::byte> ct(pending_.size());
        crypto::GcmTag tag{};
        const auto aad = aad_for(header_, index_, final_chunk);
        UM_TRY(cipher_.encrypt(nonce_for(nonce_prefix_, index_), aad, pending_, ct, tag));
        std::vector<std::byte> frame;
        put_u32(frame, static_cast<std::uint32_t>(ct.size()));
        UM_TRY(raw_write(frame));
        UM_TRY(raw_write(ct));
        UM_TRY(raw_write(tag));
        crypto::secure_zero(pending_);
        pending_.clear();
        ++index_;
        return {};
    }

    const crypto::Aes256Gcm& cipher_;
    std::wstring final_path_;
    std::wstring temp_path_;
    std::vector<std::byte> header_;
    std::array<std::byte, 8> nonce_prefix_{};
    bool prefix_ok_ = false;
    std::vector<std::byte> pending_;
    std::uint32_t index_ = 0;
    std::uint64_t written_ = 0;
    wil::unique_hfile file_;
    bool committed_ = false;
};

// ---- Vault ----------------------------------------------------------------------------------

Result<std::unique_ptr<Vault>> Vault::open(db::Database& db, VaultConfig config) {
    if (config.retention_days < 14 || config.retention_days > 30) {
        return fail(Errc::invalid_argument, "vault retention must be between 14 and 30 days");
    }
    UM_TRY(fs::ensure_directory(config.root.wstring(),
                                config.restrict_directory_acl ? fs::k_sddl_system_admins_only : nullptr));
    UM_TRY_ASSIGN(auto key_material, load_or_create_key(config.root, config.key_scope, config.restrict_directory_acl));
    auto [key_id, key] = std::move(key_material);
    auto cipher = crypto::Aes256Gcm::create(key);
    crypto::secure_zero(key);
    if (!cipher) {
        return std::unexpected(cipher.error());
    }
    return std::unique_ptr<Vault>(new Vault(db, std::move(config), key_id, std::move(*cipher)));
}

Result<db::QuarantineEntry> Vault::commit(Writer& writer, StoreOptions options, std::uint64_t payload_size,
                                          std::string payload_sha256) {
    db::QuarantineEntry e;
    const auto name = std::wstring(path::filename(writer.final_path()));
    e.uuid = str::to_utf8(name.substr(0, name.size() - 4));  // container is "<uuid>.uqv"
    e.session_id = options.session_id;
    e.run_id = options.run_id;
    e.kind = options.kind;
    e.original_identifier = options.original_identifier;
    e.vault_file = name;
    e.plaintext_sha256 = std::move(payload_sha256);
    e.plaintext_size = payload_size;
    e.ciphertext_size = writer.bytes_written();
    e.metadata_json = options.metadata.dump(-1, ' ', false, json::error_handler_t::replace);
    e.state = db::QuarantineState::stored;
    e.created_at = now_filetime();
    e.expires_at = e.created_at + static_cast<FileTime>(config_.retention_days) * k_filetime_ticks_per_day;
    db::QuarantineRepository repo(db_);
    if (auto r = repo.insert(e); !r) {
        writer.discard();
        return std::unexpected(r.error());
    }
    return e;
}

Result<db::QuarantineEntry> Vault::store_bytes(std::span<const std::byte> payload, StoreOptions options) {
    if (options.original_identifier.empty()) {
        return fail(Errc::invalid_argument, "quarantine entries need an original identifier");
    }
    const std::string uuid = new_uuid();
    const auto meta = options.metadata.dump(-1, ' ', false, json::error_handler_t::replace);
    std::vector<std::byte> prefix;
    put_u32(prefix, static_cast<std::uint32_t>(meta.size()));
    Writer w(cipher_, key_id_, uuid, (config_.root / (str::to_wide(uuid) + L".uqv")).wstring(),
             prefix.size() + meta.size() + payload.size());
    UM_TRY(w.open());
    UM_TRY(w.write(prefix));
    UM_TRY(w.write(bytes_of(meta)));
    UM_TRY(w.write(payload));
    UM_TRY(w.finish());
    UM_TRY_ASSIGN(const auto digest, crypto::sha256(payload));
    return commit(w, std::move(options), payload.size(), crypto::to_hex(digest));
}

Result<db::QuarantineEntry> Vault::store_file(const std::wstring& raw_path, StoreOptions options) {
    // Share read/delete but not write: no concurrent writer can change what we archive.
    wil::unique_hfile h(::CreateFileW(path::to_extended(raw_path).c_str(), GENERIC_READ | READ_CONTROL,
                                      FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS |
                                          FILE_FLAG_SEQUENTIAL_SCAN,
                                      nullptr));
    if (!h) {
        return fail_win32("open for quarantine " + str::to_utf8(raw_path));
    }
    return store_handle(h.get(), raw_path, std::move(options));
}

Result<db::QuarantineEntry> Vault::store_handle(void* handle, const std::wstring& raw_path, StoreOptions options) {
    const auto h = static_cast<HANDLE>(handle);
    const auto split = path::split_stream(raw_path);
    const std::wstring file_path(split.file);
    // The archived identity must be the object behind the handle: a redirected parent would
    // otherwise archive (and later restore) a different file under this name.
    if (!fs::handle_refers_to(h, raw_path)) {
        return fail(Errc::precondition_failed, "path is redirected through a reparse point: " + str::to_utf8(raw_path));
    }
    BY_HANDLE_FILE_INFORMATION info{};
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandle(h, &info) ||
        !::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag))) {
        return fail_win32("query " + str::to_utf8(raw_path));
    }
    json meta = options.metadata;
    meta["path"] = str::to_utf8(file_path);
    if (split.stream) meta["stream"] = str::to_utf8(std::wstring(*split.stream));
    meta["attributes"] = info.dwFileAttributes;
    meta["creationTime"] = filetime_from_parts(info.ftCreationTime.dwLowDateTime, info.ftCreationTime.dwHighDateTime);
    meta["lastWriteTime"] = filetime_from_parts(info.ftLastWriteTime.dwLowDateTime, info.ftLastWriteTime.dwHighDateTime);
    meta["lastAccessTime"] =
        filetime_from_parts(info.ftLastAccessTime.dwLowDateTime, info.ftLastAccessTime.dwHighDateTime);
    meta["sddl"] = sddl_of(h);

    const bool is_reparse = (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    const bool is_dir = (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    std::uint64_t size = 0;
    if (is_reparse) {
        UM_TRY_ASSIGN(const auto rp, fs::read_reparse_data(h));
        meta["reparse"] = {{"tag", rp.tag},
                           {"substituteName", str::to_utf8(rp.substitute_name)},
                           {"printName", str::to_utf8(rp.print_name)},
                           {"relative", rp.relative},
                           {"directory", is_dir}};
        options.kind = db::QuarantineKind::file;
    } else if (is_dir) {
        options.kind = db::QuarantineKind::directory;
    } else {
        size = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
        if (!fits(size)) {
            return fail(Errc::precondition_failed, "file exceeds the quarantine size limit: " + str::to_utf8(raw_path));
        }
    }
    meta["size"] = size;
    if (options.original_identifier.empty()) {
        options.original_identifier = raw_path;
    }
    options.metadata = meta;

    const std::string uuid = new_uuid();
    const auto meta_text = meta.dump(-1, ' ', false, json::error_handler_t::replace);
    std::vector<std::byte> prefix;
    put_u32(prefix, static_cast<std::uint32_t>(meta_text.size()));
    Writer w(cipher_, key_id_, uuid, (config_.root / (str::to_wide(uuid) + L".uqv")).wstring(),
             prefix.size() + meta_text.size() + size);
    UM_TRY(w.open());
    UM_TRY(w.write(prefix));
    UM_TRY(w.write(bytes_of(meta_text)));
    UM_TRY_ASSIGN(auto hasher, crypto::Sha256::create());
    std::uint64_t copied = 0;
    if (size > 0) {
        LARGE_INTEGER zero{};
        if (!::SetFilePointerEx(h, zero, nullptr, FILE_BEGIN)) {
            return fail_win32("rewind for quarantine " + str::to_utf8(raw_path));
        }
        std::vector<std::byte> buffer(1u << 20);
        for (;;) {
            DWORD read = 0;
            if (!::ReadFile(h, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
                return fail_win32("read for quarantine " + str::to_utf8(raw_path));
            }
            if (read == 0) break;
            const auto chunk = std::span<const std::byte>(buffer.data(), read);
            UM_TRY(hasher.update(chunk));
            UM_TRY(w.write(chunk));
            copied += read;
        }
        if (copied != size) {
            return fail(Errc::conflict, "file size changed while archiving " + str::to_utf8(raw_path));
        }
    }
    UM_TRY(w.finish());
    UM_TRY_ASSIGN(const auto digest, hasher.finish());
    return commit(w, std::move(options), size, crypto::to_hex(digest));
}

Result<LoadedEntry> Vault::load(const db::QuarantineEntry& entry) const {
    if (entry.state != db::QuarantineState::stored && entry.state != db::QuarantineState::restored) {
        return fail(Errc::precondition_failed, "quarantine entry is not available");
    }
    if (entry.vault_file.find_first_of(L"\\/:") != std::wstring::npos) {
        return fail(Errc::integrity_violation, "invalid vault file name");
    }
    UM_TRY_ASSIGN(const auto data, read_whole_file((config_.root / entry.vault_file).wstring()));
    if (data.size() < k_header_size || std::memcmp(data.data(), k_container_magic, 8) != 0) {
        return fail(Errc::integrity_violation, "not a vault container");
    }
    const auto header = std::span<const std::byte>(data.data(), k_header_size);
    if (get_u32(data.data() + 8) != k_header_size) {
        return fail(Errc::integrity_violation, "unsupported container header");
    }
    const std::uint32_t chunk_size = get_u32(data.data() + 12);
    if (chunk_size == 0 || chunk_size > k_max_chunk_size) {
        return fail(Errc::integrity_violation, "invalid container chunk size");
    }
    if (std::memcmp(data.data() + 16, key_id_.data(), 16) != 0) {
        return fail(Errc::integrity_violation, "container was sealed with a different vault key");
    }
    const auto expected_uuid = uuid_bytes(entry.uuid);
    if (std::memcmp(data.data() + 32, expected_uuid.data(), 16) != 0) {
        return fail(Errc::integrity_violation, "container does not belong to this entry");
    }
    std::array<std::byte, 8> prefix{};
    std::memcpy(prefix.data(), data.data() + 48, 8);
    const std::uint64_t plaintext_size = get_u64(data.data() + 56);

    // The header is authenticated only once the chunks decrypt: never size a buffer from it
    // beyond what the (already read, bounded) container could actually hold.
    if (plaintext_size > data.size() - k_header_size) {
        return fail(Errc::integrity_violation, "container is smaller than its declared content");
    }
    std::vector<std::byte> plain;
    std::vector<std::byte> pt;
    auto wipe = wil::scope_exit([&] {
        crypto::secure_zero(plain);
        crypto::secure_zero(pt);
    });
    plain.reserve(static_cast<std::size_t>(plaintext_size));
    std::size_t off = k_header_size;
    std::uint32_t index = 0;
    while (off < data.size()) {
        if (data.size() - off < 4 + crypto::k_gcm_tag_bytes) {
            return fail(Errc::integrity_violation, "truncated container chunk");
        }
        const std::uint32_t len = get_u32(data.data() + off);
        if (len > chunk_size || data.size() - off - 4 < len + crypto::k_gcm_tag_bytes) {
            return fail(Errc::integrity_violation, "malformed container chunk");
        }
        const auto ct = std::span<const std::byte>(data.data() + off + 4, len);
        crypto::GcmTag tag{};
        std::memcpy(tag.data(), data.data() + off + 4 + len, tag.size());
        off += 4 + len + crypto::k_gcm_tag_bytes;
        const bool final_chunk = off == data.size();
        if (plain.size() + len > plaintext_size) {
            return fail(Errc::integrity_violation, "container holds more than its declared content");
        }
        pt.assign(len, std::byte{0});
        UM_TRY(cipher_.decrypt(nonce_for(prefix, index), aad_for(header, index, final_chunk), ct, tag, pt));
        plain.insert(plain.end(), pt.begin(), pt.end());
        crypto::secure_zero(pt);
        ++index;
    }
    if (index == 0 || plain.size() != plaintext_size || plain.size() < 4) {
        return fail(Errc::integrity_violation, "container is incomplete");
    }
    const std::uint32_t meta_len = get_u32(plain.data());
    if (meta_len > plain.size() - 4) {
        return fail(Errc::integrity_violation, "container metadata is malformed");
    }
    LoadedEntry out;
    out.metadata = json::parse(std::string_view(reinterpret_cast<const char*>(plain.data() + 4), meta_len), nullptr,
                               false);
    if (out.metadata.is_discarded()) {
        return fail(Errc::integrity_violation, "container metadata is not JSON");
    }
    out.payload.assign(plain.begin() + 4 + meta_len, plain.end());
    UM_TRY_ASSIGN(const auto digest, crypto::sha256(out.payload));
    if (crypto::to_hex(digest) != entry.plaintext_sha256) {
        crypto::secure_zero(out.payload);
        return fail(Errc::integrity_violation, "archived payload does not match its recorded hash");
    }
    return out;
}

namespace {

constexpr DWORD k_share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

std::unexpected<Error> as_conflict(const Error& e, const std::wstring& target) {
    if (e.code == Errc::already_exists) {
        return fail(Errc::conflict, "restore target exists: " + str::to_utf8(target));
    }
    return std::unexpected(e);
}

// Recreates a junction or symbolic link from its archived SUBSTITUTE name (the name the
// file system resolves; the print name is display text only) inside the verified `dir`.
Status restore_link(HANDLE dir, const std::wstring& leaf, const json& rp, const std::wstring& target) {
    const auto tag = rp.value("tag", 0u);
    const auto substitute = str::to_wide(rp.value("substituteName", std::string{}));
    const auto print = str::to_wide(rp.value("printName", std::string{}));
    const bool relative = rp.value("relative", false);
    const bool directory = rp.value("directory", tag == IO_REPARSE_TAG_MOUNT_POINT);
    if (tag != IO_REPARSE_TAG_MOUNT_POINT && tag != IO_REPARSE_TAG_SYMLINK) {
        return fail(Errc::unsupported, "cannot recreate this reparse point type");
    }
    if (substitute.empty() || (tag == IO_REPARSE_TAG_MOUNT_POINT && !directory)) {
        return fail(Errc::integrity_violation, "archived link data is incomplete: " + str::to_utf8(target));
    }
    auto link = fs::open_relative(dir, leaf, GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES, 0, fs::Disposition::create,
                                  directory ? fs::ObjectKind::directory : fs::ObjectKind::file);
    if (!link) return as_conflict(link.error(), target);
    auto cleanup = wil::scope_exit([&] { dispose_quietly(link->handle.get()); });
    UM_TRY(fs::write_reparse_data(link->handle.get(), tag, substitute, print, relative));
    cleanup.release();
    return {};
}

using ArchiveFn = std::function<Status(HANDLE handle, const std::wstring& path)>;

// `created_base_id` receives the file id of a base file this call had to create.
Status restore_stream(HANDLE dir, const std::wstring& leaf, const std::wstring& stream, HANDLE existing_base,
                      std::span<const std::byte> payload, bool overwrite, const std::wstring& target,
                      const ArchiveFn& archive_replaced, std::string& created_base_id) {
    // A stream belongs to its base file: use the base found inside the verified directory
    // (or create it there), then open the stream relative to the base handle.
    wil::unique_hfile created_base;
    HANDLE base = existing_base;
    if (base == nullptr) {
        auto b = fs::open_relative(dir, leaf, FILE_READ_ATTRIBUTES, k_share_all, fs::Disposition::create,
                                   fs::ObjectKind::file);
        if (!b) return as_conflict(b.error(), target);
        created_base = std::move(b->handle);
        base = created_base.get();
    }
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(base, FileAttributeTagInfo, &tag, sizeof(tag))) {
        return fail_win32("query " + str::to_utf8(target));
    }
    if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return fail(Errc::precondition_failed, "refusing to write a stream onto a link: " + str::to_utf8(target));
    }
    auto open_stream = [&](DWORD access, fs::Disposition disposition) {
        auto h = fs::open_relative(base, L":" + stream, access, 0, disposition, fs::ObjectKind::file);
        if (!h && h.error().code != Errc::already_exists && h.error().code != Errc::not_found) {
            // Fallback for file systems without base-relative stream opens: still one
            // component inside the verified directory.
            h = fs::open_relative(dir, leaf + L":" + stream, access, 0, disposition, fs::ObjectKind::file);
        }
        return h;
    };
    if (created_base) created_base_id = fs::file_id_of(base);
    wil::unique_hfile out;
    if (overwrite && !created_base) {
        // A stream being replaced is archived first, through the handle that then rewrites it.
        auto current = open_stream(GENERIC_READ | GENERIC_WRITE, fs::Disposition::open);
        if (current) {
            UM_TRY(archive_replaced(current->handle.get(), target));
            FILE_END_OF_FILE_INFO eof{};
            LARGE_INTEGER zero{};
            if (!::SetFileInformationByHandle(current->handle.get(), FileEndOfFileInfo, &eof, sizeof(eof)) ||
                !::SetFilePointerEx(current->handle.get(), zero, nullptr, FILE_BEGIN)) {
                return fail_win32("truncate " + str::to_utf8(target));
            }
            out = std::move(current->handle);
        } else if (current.error().code != Errc::not_found) {
            return std::unexpected(current.error());
        }
    }
    if (!out) {
        auto h = open_stream(GENERIC_WRITE, fs::Disposition::create);
        if (!h) return as_conflict(h.error(), target);
        out = std::move(h->handle);
    }
    UM_TRY(write_all(out.get(), payload, str::to_utf8(target)));
    if (!::FlushFileBuffers(out.get())) {
        return fail_win32("flush " + str::to_utf8(target));
    }
    return {};
}

// Archived times and attributes, by handle (best effort).
void apply_basic_info(HANDLE h, const json& m) {
    FILE_BASIC_INFO basic{};
    basic.CreationTime.QuadPart = m.value("creationTime", FileTime{0});
    basic.LastAccessTime.QuadPart = m.value("lastAccessTime", FileTime{0});
    basic.LastWriteTime.QuadPart = m.value("lastWriteTime", FileTime{0});
    basic.FileAttributes = m.value("attributes", 0u) &
                           (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM |
                            FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    ::SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic));
}

// Writes the archived content into the empty base file a stream restore created (its
// streams stay), through a handle that is checked to still be that file and still empty.
Status fill_created_base(HANDLE dir, const std::wstring& leaf, const std::string& expected_id, const json& m,
                         std::span<const std::byte> payload, const std::wstring& target) {
    auto f = fs::open_relative(dir, leaf, MAXIMUM_ALLOWED | GENERIC_WRITE | READ_CONTROL | WRITE_DAC | FILE_WRITE_ATTRIBUTES,
                               0, fs::Disposition::open, fs::ObjectKind::file);
    if (!f) return as_conflict(f.error(), target);
    const HANDLE h = f->handle.get();
    FILE_STANDARD_INFO standard{};
    if (fs::file_id_of(h) != expected_id ||
        !::GetFileInformationByHandleEx(h, FileStandardInfo, &standard, sizeof(standard)) ||
        standard.EndOfFile.QuadPart != 0) {
        return fail(Errc::conflict, "restore target exists: " + str::to_utf8(target));
    }
    apply_security(h, m.value("sddl", std::string{}));
    UM_TRY(write_all(h, payload, str::to_utf8(target)));
    if (!::FlushFileBuffers(h)) {
        return fail_win32("flush " + str::to_utf8(target));
    }
    apply_basic_info(h, m);
    return {};
}

// `replaced`, when set, holds the object being replaced (archived by the caller) open
// without write sharing across the rename; it is released for one retry when the file
// system cannot replace an open file.
Status restore_regular(HANDLE dir, const std::wstring& leaf, const json& m, std::span<const std::byte> payload,
                       bool overwrite, const std::wstring& target, wil::unique_hfile& replaced) {
    const std::wstring temp_leaf = L"~unmark-restore-" + str::to_wide(new_uuid()) + L".tmp";
    // MAXIMUM_ALLOWED adds WRITE_OWNER when the inherited DACL grants it (owner restore is
    // best effort) without failing when it does not.
    auto tmp = fs::open_relative(dir, temp_leaf,
                                 MAXIMUM_ALLOWED | GENERIC_WRITE | DELETE | READ_CONTROL | WRITE_DAC |
                                     FILE_WRITE_ATTRIBUTES,
                                 0, fs::Disposition::create, fs::ObjectKind::file);
    if (!tmp) return std::unexpected(tmp.error());
    const HANDLE h = tmp->handle.get();
    auto cleanup = wil::scope_exit([&] { dispose_quietly(h); });
    // Secure first, then write: the content is never readable under the inherited DACL.
    apply_security(h, m.value("sddl", std::string{}));
    UM_TRY(write_all(h, payload, str::to_utf8(target)));
    if (!::FlushFileBuffers(h)) {
        return fail_win32("flush " + str::to_utf8(target));
    }
    auto renamed = fs::rename_relative(h, dir, leaf, overwrite);
    if (!renamed && replaced) {
        replaced.reset();  // no POSIX rename semantics: an open file cannot be replaced
        renamed = fs::rename_relative(h, dir, leaf, overwrite);
    }
    if (!renamed) {
        return as_conflict(renamed.error(), target);
    }
    cleanup.release();
    apply_basic_info(h, m);
    return {};
}

}  // namespace

Status Vault::restore_file(const db::QuarantineEntry& entry, bool overwrite) {
    UM_TRY_ASSIGN(auto loaded, load(entry));
    auto wipe = wil::scope_exit([&] { crypto::secure_zero(loaded.payload); });
    const auto& m = loaded.metadata;
    if (!m.contains("path") || !m["path"].is_string()) {
        return fail(Errc::integrity_violation, "archived file has no path");
    }
    const std::wstring file_path = path::normalize(str::to_wide(m["path"].get<std::string>()));
    const std::wstring stream =
        m.contains("stream") && m["stream"].is_string() ? str::to_wide(m["stream"].get<std::string>()) : L"";
    const std::wstring target = stream.empty() ? file_path : file_path + L":" + stream;
    const std::wstring parent(path::parent(file_path));
    const std::wstring leaf(path::filename(file_path));
    if (!path::is_absolute(file_path) || path::is_drive_root(file_path) || parent.empty() || leaf.empty()) {
        return fail(Errc::invalid_argument, "archived path cannot be restored: " + str::to_utf8(target));
    }
    // Every later step is relative to this handle (or to handles opened through it).
    UM_TRY_ASSIGN(auto dir, fs::open_directory_chain(parent, /*create_missing=*/true));
    auto existing = fs::open_relative(dir.get(), leaf, FILE_READ_ATTRIBUTES, k_share_all, fs::Disposition::open);
    if (!existing && existing.error().code != Errc::not_found) {
        return std::unexpected(existing.error());
    }
    DWORD existing_attrs = 0;
    if (existing) {
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!::GetFileInformationByHandleEx(existing->handle.get(), FileAttributeTagInfo, &tag, sizeof(tag))) {
            return fail_win32("query " + str::to_utf8(file_path));
        }
        existing_attrs = tag.FileAttributes;
    }
    // Quarantine-first applies to a restore too: whatever an overwrite replaces is archived
    // first, through the handle that is held while it is replaced.
    auto archive_replaced = [&](HANDLE h, const std::wstring& what) -> Status {
        StoreOptions o;
        o.kind = db::QuarantineKind::file;
        o.original_identifier = what;
        o.session_id = entry.session_id;
        o.metadata = {{"replacedByRestoreOf", entry.id}};
        return store_handle(h, what, std::move(o)).transform([](auto&&) {});
    };
    const std::string base_key = str::to_utf8(path::key(file_path)) + "|";

    if (m.contains("reparse")) {
        if (existing) {
            if (!overwrite) return fail(Errc::conflict, "restore target exists: " + str::to_utf8(target));
            return fail(Errc::conflict, "refusing to replace an existing object with a reparse point");
        }
        UM_TRY(restore_link(dir.get(), leaf, m["reparse"], target));
    } else if (entry.kind == db::QuarantineKind::directory) {
        auto d = fs::open_relative(dir.get(), leaf, MAXIMUM_ALLOWED | FILE_READ_ATTRIBUTES,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, fs::Disposition::open_if,
                                   fs::ObjectKind::directory);
        if (!d) return std::unexpected(d.error());
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!::GetFileInformationByHandleEx(d->handle.get(), FileAttributeTagInfo, &tag, sizeof(tag)) ||
            (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return fail(Errc::conflict, "a link occupies the directory's place: " + str::to_utf8(target));
        }
        if (d->created || overwrite) {
            apply_security(d->handle.get(), m.value("sddl", std::string{}));
        }
    } else if (!stream.empty()) {
        std::string created_id;
        UM_TRY(restore_stream(dir.get(), leaf, stream, existing ? existing->handle.get() : nullptr, loaded.payload,
                              overwrite, target, archive_replaced, created_id));
        if (!created_id.empty()) {
            std::scoped_lock lock(created_bases_mutex_);
            created_bases_.insert(base_key + created_id);
        }
    } else {
        // The empty base file a stream restore created stands in for this file: fill it.
        std::string own_base;
        if (existing && (existing_attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0) {
            const auto id = fs::file_id_of(existing->handle.get());
            std::scoped_lock lock(created_bases_mutex_);
            if (!id.empty() && created_bases_.contains(base_key + id)) own_base = id;
        }
        if (existing && own_base.empty() && !overwrite) {
            return fail(Errc::conflict, "restore target exists: " + str::to_utf8(target));
        }
        if (existing && (existing_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
            (existing_attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            return fail(Errc::conflict, "a directory occupies the file's place: " + str::to_utf8(target));
        }
        existing = std::unexpected(Error{});  // release our handle before replacing the entry
        if (!own_base.empty()) {
            UM_TRY(fill_created_base(dir.get(), leaf, own_base, m, loaded.payload, target));
            std::scoped_lock lock(created_bases_mutex_);
            created_bases_.erase(base_key + own_base);
        } else {
            wil::unique_hfile replaced;
            if (overwrite) {
                // Whatever occupies the place now: the object and its alternate streams.
                auto current = fs::open_relative(dir.get(), leaf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                                 fs::Disposition::open);
                if (current) {
                    const HANDLE h = current->handle.get();
                    UM_TRY(archive_replaced(h, file_path));
                    FILE_ATTRIBUTE_TAG_INFO t{};
                    if (!::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &t, sizeof(t))) {
                        return fail_win32("query " + str::to_utf8(file_path));
                    }
                    if ((t.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                        UM_TRY_ASSIGN(const auto names, fs::list_streams_handle(h));
                        for (const auto& name : names) {
                            UM_TRY_ASSIGN(auto s, fs::open_relative(h, L":" + name, GENERIC_READ,
                                                                    FILE_SHARE_READ | FILE_SHARE_DELETE,
                                                                    fs::Disposition::open, fs::ObjectKind::file));
                            UM_TRY(archive_replaced(s.handle.get(), file_path + L":" + name));
                        }
                    }
                    replaced = std::move(current->handle);
                } else if (current.error().code != Errc::not_found) {
                    return std::unexpected(current.error());
                }
            }
            UM_TRY(restore_regular(dir.get(), leaf, m, loaded.payload, overwrite, target, replaced));
        }
    }
    db::QuarantineRepository repo(db_);
    return repo.set_state(entry.id, db::QuarantineState::restored, now_filetime());
}

Status Vault::purge(const db::QuarantineEntry& entry) {
    if (entry.vault_file.find_first_of(L"\\/:") != std::wstring::npos) {
        return fail(Errc::integrity_violation, "invalid vault file name");
    }
    const auto file = (config_.root / entry.vault_file).wstring();
    if (!::DeleteFileW(path::to_extended(file).c_str())) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
            return fail_win32(err, "delete vault container " + str::to_utf8(file));
        }
    }
    db::QuarantineRepository repo(db_);
    return repo.set_state(entry.id, db::QuarantineState::purged, now_filetime());
}

Result<std::pair<std::int64_t, std::int64_t>> Vault::purge_expired(FileTime now) {
    db::QuarantineRepository repo(db_);
    UM_TRY_ASSIGN(const auto expired, repo.expired(now));
    std::int64_t count = 0, bytes = 0;
    for (const auto& e : expired) {
        UM_TRY(purge(e));
        ++count;
        bytes += static_cast<std::int64_t>(e.ciphertext_size);
    }
    return std::pair{count, bytes};
}

}  // namespace unmark::vault
