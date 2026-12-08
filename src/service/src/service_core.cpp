#include "service_core.hpp"

#include <windows.h>

#include <aclapi.h>
#include <sddl.h>

#include <wil/resource.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <format>

#include "unmark/core/enum_names.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/core/time.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/diag/crash_handler.hpp"
#include "unmark/diag/logging.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/fs/trust.hpp"
#include "unmark/persist/migrations.hpp"
#include "unmark/uninstall/restart_manager.hpp"

namespace unmark::service {

using ipc::Json;
using ipc::ParamReader;

namespace {

std::shared_ptr<spdlog::logger> log() {
    static auto l = diag::logger("service");
    return l;
}

std::string u8(std::wstring_view w) { return str::to_utf8(w); }
std::wstring w(std::string_view s) { return str::to_wide(s); }

constexpr std::uint64_t k_max_installer_hash_bytes = 4ull * 1024 * 1024 * 1024;
constexpr std::string_view k_audit_key_magic = "UNMKAK01";

Status require_positive(std::int64_t v, std::string_view key) {
    if (v <= 0) {
        return fail(Errc::invalid_argument, std::format("params.{}: must be a positive id", key));
    }
    return {};
}

// ---- JSON views not covered by ipc/protocol --------------------------------------------

std::string_view app_type_name(uninstall::AppType t) {
    switch (t) {
        case uninstall::AppType::main_window: return "main_window";
        case uninstall::AppType::other_window: return "other_window";
        case uninstall::AppType::service: return "service";
        case uninstall::AppType::explorer: return "explorer";
        case uninstall::AppType::console: return "console";
        case uninstall::AppType::critical: return "critical";
        default: return "unknown";
    }
}

Json locking_process_json(const uninstall::LockingProcess& p) {
    return {{"pid", p.pid},
            {"name", u8(p.name)},
            {"appType", app_type_name(p.type)},
            {"serviceName", p.service_name.empty() ? Json(nullptr) : Json(u8(p.service_name))},
            {"restartable", p.restartable}};
}

Json prompt_json(const uninstall::LockPrompt& p) {
    Json processes = Json::array();
    for (const auto& proc : p.processes) processes.push_back(locking_process_json(proc));
    Json paths = Json::array();
    for (const auto& path : p.paths) paths.push_back(u8(path));
    Json options = Json::array({"close_apps"});
    if (p.explorer) options.push_back("restart_explorer");
    options.push_back("skip");
    options.push_back("schedule_reboot");
    options.push_back("cancel");
    return {{"promptId", p.prompt_id}, {"kind", "locked_files"}, {"processes", processes}, {"paths", paths},
            {"options", options}};
}

Json quarantine_json(const db::QuarantineEntry& e) {
    return {{"entryId", e.id},
            {"uuid", e.uuid},
            {"sessionId", e.session_id ? Json(*e.session_id) : Json(nullptr)},
            {"runId", e.run_id ? Json(*e.run_id) : Json(nullptr)},
            {"kind", enum_name(e.kind)},
            {"originalIdentifier", u8(e.original_identifier)},
            {"sizeBytes", e.plaintext_size},
            {"createdAt", to_iso8601(e.created_at)},
            {"expiresAt", to_iso8601(e.expires_at)},
            {"state", enum_name(e.state)}};
}

Json item_result_json(const uninstall::ItemResult& r) {
    return {{"itemId", r.item_id},
            {"outcome", r.outcome},
            {"message", r.message},
            {"quarantineEntryId", r.quarantine_entry_id ? Json(*r.quarantine_entry_id) : Json(nullptr)}};
}

std::optional<uninstall::PromptDecision> parse_decision(std::string_view s) {
    using uninstall::PromptDecision;
    if (s == "close_apps") return PromptDecision::close_apps;
    if (s == "restart_explorer") return PromptDecision::restart_explorer;
    if (s == "skip") return PromptDecision::skip;
    if (s == "schedule_reboot") return PromptDecision::schedule_reboot;
    if (s == "cancel") return PromptDecision::cancel;
    return std::nullopt;
}

bool is_volume_root(std::wstring_view v) {
    return v.size() == 3 && ((v[0] >= L'A' && v[0] <= L'Z') || (v[0] >= L'a' && v[0] <= L'z')) && v[1] == L':' &&
           v[2] == L'\\';
}

bool is_local_absolute(std::wstring_view p) {
    // "X:\..." only: no UNC, no device namespace, no relative or drive-relative forms.
    return p.size() >= 3 && is_volume_root(p.substr(0, 3)) && p.find(L"\\\\?\\") == std::wstring_view::npos &&
           p.find(L'\0') == std::wstring_view::npos;
}

// Hashes an already opened file handle (never re-opens by name).
Result<std::optional<std::string>> hash_handle(HANDLE h, std::uint64_t max_bytes) {
    LARGE_INTEGER size{};
    if (!::GetFileSizeEx(h, &size)) {
        return fail_win32("GetFileSizeEx");
    }
    if (static_cast<std::uint64_t>(size.QuadPart) > max_bytes) {
        return std::optional<std::string>{};
    }
    UM_TRY_ASSIGN(auto sha, crypto::Sha256::create());
    std::vector<std::byte> buf(1 << 20);
    while (true) {
        DWORD n = 0;
        if (!::ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &n, nullptr)) {
            return fail_win32("ReadFile(installer)");
        }
        if (n == 0) break;
        UM_TRY(sha.update(std::span<const std::byte>(buf.data(), n)));
    }
    UM_TRY_ASSIGN(const auto digest, sha.finish());
    return std::optional<std::string>(str::hex_encode(std::span<const std::uint8_t>(digest)));
}

// "HKLM\\..." / "HKCU\\..." -> (root, subkey)
std::optional<std::pair<HKEY, std::wstring>> split_registry_path(std::wstring_view p) {
    const auto slash = p.find(L'\\');
    const auto root = p.substr(0, slash);
    const std::wstring sub = slash == std::wstring_view::npos ? L"" : std::wstring(p.substr(slash + 1));
    if (str::iequals(root, L"HKLM") || str::iequals(root, L"HKEY_LOCAL_MACHINE")) return std::pair{HKEY_LOCAL_MACHINE, sub};
    if (str::iequals(root, L"HKCU") || str::iequals(root, L"HKEY_CURRENT_USER")) return std::pair{HKEY_CURRENT_USER, sub};
    return std::nullopt;
}

Result<std::vector<std::byte>> load_or_create_audit_key(const std::filesystem::path& file, crypto::DpapiScope scope,
                                                        bool allow_create) {
    static constexpr std::string_view entropy_text = "unmark-audit-hmac-key-v1";
    const auto entropy = std::as_bytes(std::span<const char>(entropy_text.data(), entropy_text.size()));
    wil::unique_hfile h(::CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (h) {
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(h.get(), &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            info.nFileSizeHigh != 0 || info.nFileSizeLow > 4096 || info.nFileSizeLow <= k_audit_key_magic.size()) {
            return fail(Errc::integrity_violation, "audit key file is not a regular key file");
        }
        std::vector<std::byte> data(info.nFileSizeLow);
        DWORD n = 0;
        if (!::ReadFile(h.get(), data.data(), static_cast<DWORD>(data.size()), &n, nullptr) || n != data.size()) {
            return fail_win32("read audit key");
        }
        if (std::memcmp(data.data(), k_audit_key_magic.data(), k_audit_key_magic.size()) != 0) {
            return fail(Errc::integrity_violation, "audit key file is corrupt");
        }
        UM_TRY_ASSIGN(auto key, crypto::dpapi_unprotect(std::span<const std::byte>(data).subspan(k_audit_key_magic.size()),
                                                         entropy));
        if (key.size() != 32) {
            crypto::secure_zero(key);
            return fail(Errc::integrity_violation, "audit key has an unexpected size");
        }
        return key;
    }
    if (::GetLastError() != ERROR_FILE_NOT_FOUND) {
        return fail_win32("open audit key");
    }
    if (!allow_create) {
        return fail(Errc::integrity_violation, "the audit key file is missing although the audit log has rows");
    }
    std::vector<std::byte> key(32);
    UM_TRY(crypto::random_bytes(key));
    auto blob = crypto::dpapi_protect(key, entropy, scope);
    if (!blob) {
        crypto::secure_zero(key);
        return std::unexpected(blob.error());
    }
    std::vector<std::byte> out(k_audit_key_magic.size());
    std::memcpy(out.data(), k_audit_key_magic.data(), k_audit_key_magic.size());
    out.insert(out.end(), blob->begin(), blob->end());
    wil::unique_hfile nf(::CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    DWORD written = 0;
    if (!nf || !::WriteFile(nf.get(), out.data(), static_cast<DWORD>(out.size()), &written, nullptr) ||
        written != out.size() || !::FlushFileBuffers(nf.get())) {
        crypto::secure_zero(key);
        return fail_win32("write audit key");
    }
    return key;
}

// False as soon as anything in the tree is a reparse point, has an untrusted owner or is
// writable by a non-admin.
Result<bool> tree_is_trusted(const std::wstring& dir, int depth, std::size_t& budget,
                             const std::vector<std::wstring>& extra) {
    WIN32_FIND_DATAW fd{};
    wil::unique_hfind find(::FindFirstFileExW(path::to_extended(dir + L"\\*").c_str(), FindExInfoBasic, &fd,
                                              FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!find) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES) return true;
        return fail_win32(err, "enumerate " + u8(dir));
    }
    do {
        const std::wstring_view name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (budget-- == 0) return false;
        const std::wstring child = dir + L"\\" + std::wstring(name);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        UM_TRY_ASSIGN(const bool trusted, fs::object_is_admin_controlled(child, extra));
        if (!trusted) return false;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (depth >= 8) return false;
            UM_TRY_ASSIGN(const bool sub, tree_is_trusted(child, depth + 1, budget, extra));
            if (!sub) return false;
        }
    } while (::FindNextFileW(find.get(), &fd));
    return true;
}

// "O:SYD:P(...)" -> "D:P(...)": the same descriptor without an owner, for callers that may
// not assign that owner (an elevated administrator cannot make SYSTEM the owner).
std::wstring sddl_without_owner(const std::wstring& sddl) {
    if (!sddl.starts_with(L"O:")) return sddl;
    for (const wchar_t* part : {L"G:", L"D:", L"S:"}) {
        if (const auto pos = sddl.find(part, 2); pos != std::wstring::npos) return sddl.substr(pos);
    }
    return {};
}

}  // namespace

Status secure_state_directory(const std::filesystem::path& state_dir) {
    return secure_state_directory(state_dir, StateDirectoryPolicy{});
}

Status secure_state_directory(const std::filesystem::path& state_dir, const StateDirectoryPolicy& policy) {
    const auto top = path::normalize(state_dir.wstring());
    const std::wstring& sddl = policy.sddl;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        return fail_win32("ConvertStringSecurityDescriptorToSecurityDescriptor");
    }
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });

    // A non-admin can race any step here (create the name first, keep handles open), so the
    // only states accepted are "this process created the directory itself" or "the existing
    // tree is provably admin-only". Everything else is moved aside and the loop retries; a
    // loop that ends without one of the two outcomes fails closed.
    bool verified = false;
    for (int attempt = 0; attempt < 4 && !verified; ++attempt) {
        const DWORD attrs = ::GetFileAttributesW(path::to_extended(top).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
            BOOL created = ::CreateDirectoryW(path::to_extended(top).c_str(), &sa);
            if (!created && ::GetLastError() == ERROR_INVALID_OWNER) {
                // Elevated administrator without SeRestorePrivilege: the owner defaults to
                // Administrators, the protected DACL is still applied at creation.
                PSECURITY_DESCRIPTOR no_owner = nullptr;
                if (::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_without_owner(sddl).c_str(),
                                                                           SDDL_REVISION_1, &no_owner, nullptr)) {
                    SECURITY_ATTRIBUTES sa2{sizeof(sa2), no_owner, FALSE};
                    created = ::CreateDirectoryW(path::to_extended(top).c_str(), &sa2);
                    ::LocalFree(no_owner);
                }
            }
            if (created) {
                // Born with its final DACL: nobody else can hold a handle to it.
                return fs::ensure_directory(top, sddl.c_str());
            }
            if (::GetLastError() != ERROR_ALREADY_EXISTS) return fail_win32("create " + u8(top));
            continue;  // someone created the name in between: inspect what is there now
        }
        bool trusted = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && fs::object_is_admin_controlled(top, policy.extra_trusted_sids).value_or(false);
        if (trusted) {
            // The top is admin-only and owned by an admin: nobody else can add or rename
            // anything below it now, so what the walk sees is what stays.
            UM_TRY(fs::ensure_directory(top, sddl.c_str()));
            std::size_t budget = 1'000'000;
            trusted = tree_is_trusted(top, 0, budget, policy.extra_trusted_sids).value_or(false);
        }
        if (trusted) {
            verified = true;
            break;
        }
        const auto aside = top + L".untrusted-" + w(new_uuid());
        if (!::MoveFileExW(path::to_extended(top).c_str(), path::to_extended(aside).c_str(), 0)) {
            return fail_win32("the state directory " + u8(top) +
                              " contains objects a non-administrator could have planted, and it cannot be moved aside");
        }
        log()->critical("state directory {} was not provably admin-only; moved to {} and recreated", u8(top), u8(aside));
    }
    if (!verified) {
        return fail(Errc::integrity_violation,
                    "the state directory could not be created or verified safely (it keeps being tampered with)");
    }
    // Every child inherits the protected DACL only (no stray explicit ACEs survive).
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    ::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
    std::wstring mutable_top = top;
    const DWORD rc = ::TreeSetNamedSecurityInfoW(mutable_top.data(), SE_FILE_OBJECT,
                                                 DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                                 nullptr, dacl, nullptr, TREE_SEC_INFO_RESET, nullptr,
                                                 ProgressInvokeNever, nullptr);
    if (rc != ERROR_SUCCESS) return fail_win32(rc, "reset state directory security");
    return {};
}

// ======================================================================================
// state
// ======================================================================================

struct ServiceCore::ActiveTracking {
    // Written once by tracking.begin under state_mutex_; other threads only look at an
    // ActiveTracking whose id is non-zero.
    std::unique_ptr<reconcile::TrackingSession> session;
    std::atomic<SessionId> id{0};
    InstallSession summary;  // snapshot taken at begin (end() rewrites the live session)
    std::wstring owner_sid;
    std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
    std::mutex op;                 // serializes attach / end / cancel
    std::atomic<bool> closing{false};
};

struct ServiceCore::ActiveRun {
    RunId id = 0;
    SessionId session_id = 0;
    std::wstring owner_sid;
    std::atomic<bool> cancel{false};
    std::atomic<bool> finished{false};
    std::mutex m;
    std::condition_variable cv;
    std::optional<uninstall::LockPrompt> prompt;
    std::optional<uninstall::PromptDecision> decision;
    uninstall::ProgressUpdate last;
    std::thread thread;
};

class ServiceCore::ExclusiveScope {
public:
    explicit ExclusiveScope(ServiceCore& core) : core_(core) {}
    ~ExclusiveScope() {
        std::scoped_lock lock(core_.state_mutex_);
        core_.exclusive_busy_ = false;
    }
    ExclusiveScope(const ExclusiveScope&) = delete;
    ExclusiveScope& operator=(const ExclusiveScope&) = delete;

private:
    ServiceCore& core_;
};

ServiceCore::ServiceCore(CoreConfig config, db::Database db) : config_(std::move(config)), db_(std::move(db)) {}

ServiceCore::~ServiceCore() { shutdown(); }

Result<std::unique_ptr<ServiceCore>> ServiceCore::open(CoreConfig config) {
    if (config.state_dir.empty()) {
        return fail(Errc::invalid_argument, "state directory is required");
    }
    const auto* sddl = config.restrict_acl ? fs::k_sddl_system_admins_only : nullptr;
    const auto db_dir = config.state_dir / L"db";
    if (config.restrict_acl) {
        UM_TRY(secure_state_directory(config.state_dir));
    } else {
        UM_TRY(fs::ensure_directory(config.state_dir.wstring(), nullptr));
    }
    UM_TRY(fs::ensure_directory(db_dir.wstring(), sddl));

    UM_TRY_ASSIGN(auto db, db::Database::open(db_dir / L"unmark.db"));
    UM_TRY(db::apply_embedded_migrations(db).transform([](int) {}));
    std::unique_ptr<ServiceCore> core(new ServiceCore(std::move(config), std::move(db)));
    UM_TRY(core->initialize());
    return core;
}

Status ServiceCore::initialize() {
    // Audit HMAC key: without it the chain could be recomputed by whoever can write the db.
    // A missing key is only created for an empty log; regenerating it silently would make an
    // existing (possibly forged) chain verify under the new key.
    const auto audit_rows = db::AuditLog(db_, {}).count(db::AuditFilter{}).value_or(0);
    auto key = load_or_create_audit_key(config_.state_dir / L"db" / L"audit.key", config_.key_scope, audit_rows == 0);
    if (key) {
        db_.set_audit_key(std::move(*key));
    } else {
        mutations_blocked_ = "the audit log key cannot be loaded (" + key.error().message +
                             "); state-changing operations are disabled until it is repaired";
        log()->critical("{}", mutations_blocked_);
    }

    auto filter = track::NoiseFilter::with_defaults(track::system_macros());
    if (!filter) return std::unexpected(filter.error());
    noise_ = std::make_shared<track::NoiseFilter>(std::move(*filter));

    vault::VaultConfig vc;
    vc.root = config_.state_dir / L"vault";
    vc.retention_days = config_.retention_days;
    vc.key_scope = config_.key_scope;
    vc.restrict_directory_acl = config_.restrict_acl;
    UM_TRY_ASSIGN(vault_, vault::Vault::open(db_, vc));

    etw_available_ = security::is_local_system() || security::is_process_elevated();
    usn_available_ = etw_available_;

    // Audit chain integrity against the external anchor. A detected violation is sticky
    // (persisted next to the anchor): restarting the service must not launder it, and the
    // anchor is never advanced over a chain that failed verification.
    if (mutations_blocked_.empty()) {
        const auto anchor = load_audit_anchor();
        std::string problem;
        if (anchor.tampered) {
            problem = "an earlier verification failed";
        } else if (!config_.audit_anchor_key.empty() && !anchor.head && audit_rows > 0) {
            problem = "the audit anchor is missing although the log has rows";
        } else {
            db::AuditLog audit_log(db_);
            if (auto v = audit_log.verify(anchor.head)) {
                if (!v->valid) problem = std::format("{} (first bad row {})", v->reason, v->first_bad_id.value_or(0));
            } else {
                problem = "verification error: " + v.error().message;
            }
        }
        last_anchor_ = anchor.head;
        if (!problem.empty()) mark_audit_tampered(problem);
    }
    recover_interrupted_work();
    persist_audit_anchor();
    return {};
}

void ServiceCore::recover_interrupted_work() {
    // The service was stopped (or crashed) in the middle of something: nothing may stay
    // "in progress" forever. Tracking cannot resume; an uninstall may have changed the
    // machine already, so its session is partially uninstalled and the vault keeps the
    // archives for a 1-click restore.
    db::SessionRepository sessions(db_);
    db::RunRepository runs(db_);
    const auto now = now_filetime();
    // Every run that was executing, whatever its session's state says.
    std::vector<std::pair<RunId, SessionId>> orphaned;
    if (auto q = db_.prepare("SELECT id, session_id FROM uninstall_runs WHERE state IN ('running', 'awaiting_input')")) {
        while (q->step().value_or(false)) orphaned.emplace_back(q->int64(0), q->int64(1));
    }
    for (const auto& [run_id, session_id] : orphaned) {
        if (auto r = runs.get(run_id)) {
            r->state = db::RunState::failed;
            if (!r->started_at) r->started_at = now;
            r->ended_at = now;
            if (r->result_json.empty()) {
                r->result_json = ipc::dump_json(Json{{"error", "the service stopped while the run was executing"},
                                                     {"results", Json::array()}});
            }
            (void)runs.update(*r);
        }
        (void)sessions.set_state(session_id, SessionState::partially_uninstalled,
                                 "the service stopped while the uninstall was running");
    }
    // Plans nobody executed within a week are stale: the machine has changed since.
    if (auto q = db_.prepare("UPDATE uninstall_runs SET state = 'cancelled', started_at = ?1, ended_at = ?1 "
                             "WHERE state = 'planned' AND created_at < ?2")) {
        if (q->bind_all(now, now - 7 * k_filetime_ticks_per_day)) (void)q->exec();
    }
    for (const auto state : {SessionState::tracking, SessionState::reconciling, SessionState::uninstalling}) {
        db::SessionFilter f;
        f.state = state;
        f.page = {0, -1};
        auto list = sessions.list(f);
        if (!list) continue;
        for (const auto& s : *list) {
            if (state == SessionState::uninstalling) {
                (void)sessions.set_state(s.id, SessionState::partially_uninstalled,
                                         "the service stopped while the uninstall was running");
            } else {
                (void)sessions.set_state(s.id, SessionState::failed, "the service stopped while tracking");
            }
            db::AuditEntry e;
            e.session_id = s.id;
            e.stage = 0;
            e.actor_sid = "S-1-5-18";
            e.action = "service.recovered_interrupted";
            e.target = u8(s.display_name);
            e.outcome = db::AuditOutcome::warning;
            e.detail_json = ipc::dump_json(Json{{"previousState", enum_name(state)}});
            (void)db::AuditLog(db_).append(std::move(e));
        }
    }
}

void ServiceCore::authorize(ClientContext& client) const {
    const auto& id = client.client.identity;
    const bool admin = id.local_system || id.admin_capable;
    client.sees_all_users = admin;
    client.may_call_privileged = id.local_system || (config_.privileged_policy == PrivilegePolicy::administrators
                                                         ? id.admin_capable
                                                         : (id.admin_capable && id.elevated));
}

Status ServiceCore::check_mutations_allowed() const {
    if (!mutations_blocked_.empty()) {
        return fail(Errc::integrity_violation, mutations_blocked_);
    }
    if (stopping_.load()) {
        return fail(Errc::busy, "the service is stopping");
    }
    return {};
}

Result<std::unique_ptr<ServiceCore::ExclusiveScope>> ServiceCore::begin_exclusive(std::string_view what) {
    UM_TRY(check_mutations_allowed());
    std::scoped_lock lock(state_mutex_);
    if (stopping_.load()) return fail(Errc::busy, "the service is stopping");
    if (tracking_) return fail(Errc::busy, std::format("cannot {} while an install is being tracked", what));
    if (active_run_locked()) return fail(Errc::busy, std::format("cannot {} while an uninstall is running", what));
    if (exclusive_busy_) return fail(Errc::busy, "another operation is in progress");
    exclusive_busy_ = true;
    return std::make_unique<ExclusiveScope>(*this);
}

std::shared_ptr<ServiceCore::ActiveRun> ServiceCore::active_run_locked() const {
    return run_ && !run_->finished.load() ? run_ : nullptr;
}

void ServiceCore::audit(const ClientContext& c, std::optional<SessionId> session, std::optional<RunId> run,
                        std::string action, const std::wstring& target, db::AuditOutcome outcome, const Json& detail) {
    db::AuditEntry e;
    e.session_id = session;
    e.run_id = run;
    e.stage = 0;
    e.actor_sid = u8(c.client.identity.user_sid);
    e.action = std::move(action);
    e.target = u8(target);
    e.outcome = outcome;
    Json d = detail.is_object() ? detail : Json::object();
    d["clientPid"] = c.client.identity.pid;
    d["clientImage"] = u8(c.client.identity.image_path);
    e.detail_json = ipc::dump_json(d);
    if (auto r = db::AuditLog(db_).append(std::move(e)); !r) {
        log()->error("audit append failed: {}", r.error().message);
    }
}

void ServiceCore::publish(std::string_view topic, const std::wstring& owner_sid, std::string_view method, Json params) {
    auto* sink = sink_.load();
    if (sink == nullptr) return;
    sink->publish(topic, owner_sid, ipc::serialize(ipc::make_notification(std::string(method), std::move(params))));
}

Result<InstallSession> ServiceCore::readable_session(SessionId id, const ClientContext& c) {
    UM_TRY(require_positive(id, "sessionId"));
    db::SessionRepository sessions(db_);
    UM_TRY_ASSIGN(auto s, sessions.find(id));
    if (!s || (!c.sees_all_users && !str::iequals(s->user_sid, c.client.identity.user_sid))) {
        return fail(Errc::not_found, std::format("session {} does not exist", id));
    }
    return std::move(*s);
}

Result<db::UninstallRun> ServiceCore::readable_run(RunId id, const ClientContext& c) {
    UM_TRY(require_positive(id, "runId"));
    db::RunRepository runs(db_);
    auto run = runs.get(id);
    if (!run) {
        return fail(Errc::not_found, std::format("uninstall run {} does not exist", id));
    }
    if (!readable_session(run->session_id, c)) {
        return fail(Errc::not_found, std::format("uninstall run {} does not exist", id));  // no session oracle
    }
    return std::move(*run);
}

// ======================================================================================
// dispatch
// ======================================================================================

ServiceCore::Handler ServiceCore::find_handler(std::string_view m) const {
    namespace mm = ipc::method;
    static const std::pair<std::string_view, Handler> table[] = {
        {mm::system_ping, &ServiceCore::m_ping},
        {mm::system_status, &ServiceCore::m_status},
        {mm::events_subscribe, &ServiceCore::m_subscribe},
        {mm::tracking_begin, &ServiceCore::m_tracking_begin},
        {mm::tracking_attach_process, &ServiceCore::m_tracking_attach},
        {mm::tracking_end, &ServiceCore::m_tracking_end},
        {mm::tracking_cancel, &ServiceCore::m_tracking_cancel},
        {mm::sessions_list, &ServiceCore::m_sessions_list},
        {mm::sessions_get, &ServiceCore::m_sessions_get},
        {mm::sessions_artifacts, &ServiceCore::m_sessions_artifacts},
        {mm::sessions_delete, &ServiceCore::m_sessions_delete},
        {mm::uninstall_plan, &ServiceCore::m_uninstall_plan},
        {mm::uninstall_execute, &ServiceCore::m_uninstall_execute},
        {mm::uninstall_status, &ServiceCore::m_uninstall_status},
        {mm::uninstall_respond, &ServiceCore::m_uninstall_respond},
        {mm::uninstall_cancel, &ServiceCore::m_uninstall_cancel},
        {mm::leftovers_scan, &ServiceCore::m_leftovers_scan},
        {mm::leftovers_remove, &ServiceCore::m_leftovers_remove},
        {mm::quarantine_list, &ServiceCore::m_quarantine_list},
        {mm::quarantine_restore, &ServiceCore::m_quarantine_restore},
        {mm::quarantine_purge, &ServiceCore::m_quarantine_purge},
        {mm::audit_query, &ServiceCore::m_audit_query},
        {mm::locks_query, &ServiceCore::m_locks_query},
    };
    for (const auto& [name, h] : table) {
        if (name == m) return h;
    }
    return nullptr;
}

ipc::Response ServiceCore::handle(const ipc::Request& request, ClientContext& client) {
    const auto handler = find_handler(request.method);
    if (handler == nullptr) {
        return ipc::make_error(request.id, ipc::rpc_error::method_not_found, "method not found: " + request.method);
    }
    if (ipc::is_privileged_method(request.method) && !client.may_call_privileged) {
        log()->warn("unauthorized call of {} by pid {} ({})", request.method, client.client.identity.pid,
                    u8(client.client.identity.user_sid));
        return ipc::make_error(request.id, ipc::rpc_error::unauthorized,
                               config_.privileged_policy == PrivilegePolicy::elevated
                                   ? "this operation requires an elevated administrator"
                                   : "this operation requires an administrator account",
                               Json{{"errc", "access_denied"}});
    }
    const auto t0 = std::chrono::steady_clock::now();
    Result<Json> result = fail(Errc::internal, "unhandled");
    try {
        const ParamReader params(request.params);
        result = (this->*handler)(params, client);
    } catch (const std::exception& ex) {
        log()->error("{}: unexpected exception: {}", request.method, ex.what());
        result = fail(Errc::internal, "internal error");
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    if (result) {
        log()->debug("{} by pid {} ok in {} ms", request.method, client.client.identity.pid, ms);
        return ipc::make_result(request.id, std::move(*result));
    }
    log()->info("{} by pid {} failed in {} ms: {}", request.method, client.client.identity.pid, ms,
                result.error().describe());
    auto e = result.error();
    if (e.code == Errc::internal || e.code == Errc::database) {
        e.message = "internal service error (see the service log)";  // no internals to clients
    }
    return ipc::make_error(request.id, e);
}

std::optional<std::string> ServiceCore::handle_payload(std::string_view payload, ClientContext& client) {
    auto incoming = ipc::parse_message(payload, 16);  // small batches: no amplification
    if (!incoming) {
        return ipc::serialize(ipc::make_error(std::monostate{}, ipc::rpc_error::parse_error, incoming.error().message));
    }
    std::vector<ipc::Response> replies = std::move(incoming->errors);
    for (const auto& req : incoming->requests) {
        auto resp = handle(req, client);
        if (!req.is_notification) replies.push_back(std::move(resp));
    }
    if (replies.empty()) return std::nullopt;
    // A reply that cannot be framed becomes an error for the same id, so the caller fails
    // fast instead of waiting for its timeout.
    constexpr std::size_t k_budget = ipc::k_default_max_frame - 1024;
    auto too_large = [](const ipc::Response& r) {
        return ipc::make_error(r.id, ipc::rpc_error::server_error,
                               "the response exceeds the maximum message size; request a smaller page",
                               Json{{"errc", "unsupported"}});
    };
    std::size_t total = 0;
    std::vector<std::string> encoded;
    encoded.reserve(replies.size());
    for (auto& r : replies) {
        auto s = ipc::serialize(r);
        if (s.size() > k_budget) {
            r = too_large(r);
            s = ipc::serialize(r);
        }
        total += s.size() + 1;
        encoded.push_back(std::move(s));
    }
    if (!incoming->is_batch) return std::move(encoded.front());
    if (total > k_budget) {
        for (auto& r : replies) r = too_large(r);
    }
    return ipc::serialize_batch(replies);
}

// ======================================================================================
// system.*, events.*
// ======================================================================================

Result<Json> ServiceCore::m_ping(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"clientVersion"}));
    UM_TRY(p.optional_string("clientVersion", 64).transform([](auto&&) {}));
    return Json{{"protocolVersion", ipc::k_protocol_version},
                {"serviceVersion", config_.service_version},
                {"serverTime", to_iso8601(now_filetime())},
                {"clientAuthorized", true},
                {"clientIsAdmin", c.may_call_privileged}};
}

Result<Json> ServiceCore::m_status(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({}));
    Json active_sessions = Json::array();
    Json active_runs = Json::array();
    {
        std::scoped_lock lock(state_mutex_);
        if (tracking_ && tracking_->id.load() != 0 &&
            (c.sees_all_users || str::iequals(tracking_->owner_sid, c.client.identity.user_sid))) {
            active_sessions.push_back(ipc::session_summary_json(tracking_->summary));
        }
        if (auto r = active_run_locked(); r && (c.sees_all_users || str::iequals(r->owner_sid, c.client.identity.user_sid))) {
            active_runs.push_back(r->id);
        }
    }
    const auto uptime = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - started_);
    Json database{{"schemaVersion", db::current_schema_version(db_).value_or(0)},
                  {"auditChainValid", audit_chain_valid_.load()}};
    Json vault{{"entries", nullptr}, {"bytes", nullptr}};
    if (c.sees_all_users) {
        db::QuarantineRepository q(db_);
        db::QuarantineFilter f;
        f.state = db::QuarantineState::stored;
        vault["entries"] = q.count(f).value_or(0);
        vault["bytes"] = q.stored_bytes().value_or(0);
    }
    Json out{{"uptimeSeconds", uptime.count()},
             {"activeSessions", active_sessions},
             {"activeRuns", active_runs},
             {"database", database},
             {"vault", vault},
             {"etwAvailable", etw_available_}};
    if (!mutations_blocked_.empty()) out["degraded"] = mutations_blocked_;
    return out;
}

Result<Json> ServiceCore::m_subscribe(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"topics"}));
    UM_TRY_ASSIGN(auto topics, p.string_array("topics", false, 8));
    if (topics.empty()) topics = {"tracking", "uninstall"};
    for (const auto& t : topics) {
        if (t != "tracking" && t != "uninstall") {
            return fail(Errc::invalid_argument, "params.topics: unknown topic '" + t + "'");
        }
    }
    std::scoped_lock lock(c.topics_mutex);
    c.topics.insert(topics.begin(), topics.end());
    return Json{{"subscribed", std::vector<std::string>(c.topics.begin(), c.topics.end())}};
}

// ======================================================================================
// tracking.*
// ======================================================================================

Result<Json> ServiceCore::m_tracking_begin(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"displayName", "installerPath", "expectedProductName", "expectedPublisher",
                         "installLocationHint", "captureEtw", "volumes"}));
    UM_TRY_ASSIGN(const auto display_name, p.required_string("displayName", 512));
    if (str::trim(display_name).empty()) {
        return fail(Errc::invalid_argument, "params.displayName: must not be empty");
    }
    UM_TRY_ASSIGN(const auto installer, p.optional_string("installerPath", 32767));
    UM_TRY_ASSIGN(const auto product, p.optional_string("expectedProductName", 512));
    UM_TRY_ASSIGN(const auto publisher, p.optional_string("expectedPublisher", 512));
    UM_TRY_ASSIGN(const auto location, p.optional_string("installLocationHint", 32767));
    UM_TRY_ASSIGN(const bool capture_etw, p.bool_or("captureEtw", true));
    UM_TRY_ASSIGN(const auto volumes, p.string_array("volumes", false, 64));
    UM_TRY(check_mutations_allowed());

    reconcile::TrackingOptions o;
    o.display_name = w(display_name);
    o.expected_product_name = product ? w(*product) : L"";
    o.expected_publisher = publisher ? w(*publisher) : L"";
    o.install_location_hint = location ? w(*location) : L"";
    if (!o.install_location_hint.empty() && !is_local_absolute(o.install_location_hint)) {
        return fail(Errc::invalid_argument, "params.installLocationHint: must be a local absolute path");
    }
    o.user_sid = c.client.identity.user_sid;
    o.capture_etw = config_.tracking.capture_etw.value_or(capture_etw && etw_available_) && etw_available_;
    o.use_usn = config_.tracking.use_usn.value_or(usn_available_) && usn_available_;
    for (const auto& v : volumes) {
        auto root = w(v);
        if (!is_volume_root(root)) {
            return fail(Errc::invalid_argument, "params.volumes: expected volume roots such as \"C:\\\\\"");
        }
        o.volume_roots.push_back(std::move(root));
    }
    o.scan_roots = config_.tracking.scan_roots;
    o.registry_roots = config_.tracking.registry_roots;
    if (config_.tracking.system) {
        o.system = *config_.tracking.system;
    }
    o.system.user_sid = o.user_sid;
    if (config_.tracking.default_settle) o.settle = *config_.tracking.default_settle;

    if (installer) {
        o.installer_path = path::normalize(w(*installer));
        if (!is_local_absolute(o.installer_path)) {
            return fail(Errc::invalid_argument, "params.installerPath: must be a local absolute path");
        }
        // Read the installer through one handle, and only if the client could read it too:
        // the service never discloses (hashes) a file on behalf of someone without access.
        wil::unique_hfile h(::CreateFileW(path::to_extended(o.installer_path).c_str(), GENERIC_READ | READ_CONTROL,
                                          FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                          FILE_FLAG_SEQUENTIAL_SCAN | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                                          nullptr));
        if (!h) {
            return fail_win32("open installer " + *installer);
        }
        if (::GetFileType(h.get()) != FILE_TYPE_DISK) {
            return fail(Errc::invalid_argument, "params.installerPath: not a file");
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(h.get(), &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return fail(Errc::invalid_argument, "params.installerPath: not a regular file");
        }
        UM_TRY_ASSIGN(const bool readable, token_can_read(c.client.token.get(), h.get()));
        if (!readable) {
            return fail(Errc::access_denied, "the caller cannot read the installer file");
        }
        UM_TRY_ASSIGN(auto sha, hash_handle(h.get(), k_max_installer_hash_bytes));
        o.installer_sha256 = sha.value_or(std::string{});
    }

    auto active = std::make_shared<ActiveTracking>();
    active->owner_sid = c.client.identity.user_sid;
    {
        std::scoped_lock lock(state_mutex_);
        if (stopping_.load()) return fail(Errc::busy, "the service is stopping");
        if (tracking_) return fail(Errc::busy, "another install is already being tracked");
        if (active_run_locked()) return fail(Errc::busy, "cannot track an install while an uninstall is running");
        if (exclusive_busy_) return fail(Errc::busy, "another operation is in progress");
        tracking_ = active;  // reserve: begin() takes a while (baselines)
    }
    std::weak_ptr<ActiveTracking> weak = active;
    const auto owner = active->owner_sid;
    auto progress = [this, weak, owner](const reconcile::TrackingProgress& tp) {
        auto a = weak.lock();
        if (!a || a->id.load() == 0) return;  // baseline progress before the id is known is not reported
        Json params{{"sessionId", a->id.load()}, {"phase", tp.phase}, {"message", tp.message},
                    {"percent", tp.percent ? Json(*tp.percent) : Json(nullptr)}};
        publish("tracking", owner, ipc::notification::tracking_progress, std::move(params));
    };
    auto begun = reconcile::TrackingSession::begin(db_, std::move(o), noise_, progress);
    if (!begun) {
        std::scoped_lock lock(state_mutex_);
        tracking_.reset();
        audit(c, std::nullopt, std::nullopt, "tracking.begin", w(display_name), db::AuditOutcome::failure,
              {{"error", begun.error().message}});
        return std::unexpected(begun.error());
    }
    bool orphaned = false;
    {
        std::scoped_lock lock(state_mutex_);
        active->session = std::move(*begun);
        active->summary = active->session->session();
        active->id.store(active->session->id());
        orphaned = stopping_.load() || tracking_ != active;  // shutdown() took the reservation
    }
    if (orphaned) {
        (void)active->session->cancel();
        return fail(Errc::busy, "the service is stopping");
    }
    const auto& s = active->session->session();
    const auto live = active->session->live();
    audit(c, s.id, std::nullopt, "tracking.begin", s.display_name, db::AuditOutcome::success,
          {{"etw", live.etw}, {"installer", u8(s.installer_path)}});
    publish("tracking", owner, ipc::notification::tracking_progress,
            Json{{"sessionId", s.id}, {"phase", "tracing"}, {"message", "baseline captured; tracking"},
                 {"percent", nullptr}, {"processCount", 0}, {"eventsLost", 0}});
    return Json{{"sessionId", s.id},
                {"uuid", s.uuid},
                {"startedAt", to_iso8601(s.started_at)},
                {"baseline", {{"etw", live.etw}, {"usn", usn_available_ && config_.tracking.use_usn.value_or(true)}}}};
}

Result<Json> ServiceCore::m_tracking_attach(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId", "pid"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY(require_positive(id, "sessionId"));
    UM_TRY_ASSIGN(const auto pid, p.int_or("pid", 0, 1, 0xFFFFFFFFll));
    std::shared_ptr<ActiveTracking> active;
    {
        std::scoped_lock lock(state_mutex_);
        if (tracking_ && tracking_->id.load() == id) active = tracking_;
    }
    if (!active) return fail(Errc::not_found, std::format("session {} is not being tracked", id));
    // Holding a handle pins the process object: its id cannot be reused while we look at it.
    wil::unique_handle process(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE,
                                             static_cast<DWORD>(pid)));
    if (!process) return fail_win32(std::format("OpenProcess({})", pid));
    if (::WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT) {
        return fail(Errc::precondition_failed, "the process has already exited");
    }
    wil::unique_handle token;
    if (::OpenProcessToken(process.get(), TOKEN_QUERY, &token)) {
        UM_TRY_ASSIGN(const auto owner, security::token_user_sid(token.get()));
        if (!str::iequals(owner, c.client.identity.user_sid) && !c.sees_all_users) {
            return fail(Errc::access_denied, "the process belongs to another user");
        }
    } else if (!c.sees_all_users) {
        return fail(Errc::access_denied, "cannot verify the owner of the process");
    }
    std::scoped_lock op(active->op);
    if (active->closing.load()) return fail(Errc::conflict, "the tracking session is ending");
    UM_TRY_ASSIGN(const auto image, active->session->attach_process(static_cast<std::uint32_t>(pid)));
    audit(c, id, std::nullopt, "tracking.attach_process", image, db::AuditOutcome::info, {{"pid", pid}});
    return Json{{"attached", true}, {"imagePath", u8(image)}};
}

Result<Json> ServiceCore::m_tracking_end(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId", "settleMilliseconds"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY(require_positive(id, "sessionId"));
    const auto default_settle = config_.tracking.default_settle.value_or(std::chrono::milliseconds(2000)).count();
    UM_TRY_ASSIGN(const auto settle, p.int_or("settleMilliseconds", default_settle, 0, 60000));
    std::shared_ptr<ActiveTracking> active;
    {
        std::scoped_lock lock(state_mutex_);
        if (tracking_ && tracking_->id.load() == id) active = tracking_;
    }
    if (!active) return fail(Errc::not_found, std::format("session {} is not being tracked", id));
    if (active->closing.exchange(true)) return fail(Errc::busy, "the tracking session is already ending");
    Result<InstallSession> ended = fail(Errc::internal, "not run");
    {
        std::scoped_lock op(active->op);
        active->session->set_settle(std::chrono::milliseconds(settle));
        ended = active->session->end();
    }
    {
        std::scoped_lock lock(state_mutex_);
        if (tracking_ == active) tracking_.reset();
    }
    if (!ended) {
        audit(c, id, std::nullopt, "tracking.end", L"", db::AuditOutcome::failure, {{"error", ended.error().message}});
        return std::unexpected(ended.error());
    }
    persist_audit_anchor();
    db::ArtifactRepository artifacts(db_);
    UM_TRY_ASSIGN(const auto counts, artifacts.counts(id));
    UM_TRY_ASSIGN(const auto processes, artifacts.processes(id));
    return ipc::session_detail_json(*ended, &counts, processes);
}

Result<Json> ServiceCore::m_tracking_cancel(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY(require_positive(id, "sessionId"));
    std::shared_ptr<ActiveTracking> active;
    {
        std::scoped_lock lock(state_mutex_);
        if (tracking_ && tracking_->id.load() == id) active = tracking_;
    }
    if (!active) return fail(Errc::not_found, std::format("session {} is not being tracked", id));
    if (active->closing.exchange(true)) return fail(Errc::busy, "the tracking session is already ending");
    Status st;
    {
        std::scoped_lock op(active->op);
        st = active->session->cancel();
    }
    {
        std::scoped_lock lock(state_mutex_);
        if (tracking_ == active) tracking_.reset();
    }
    audit(c, id, std::nullopt, "tracking.cancel", active->session->session().display_name,
          st ? db::AuditOutcome::success : db::AuditOutcome::failure);
    UM_TRY(st);
    return Json::object();
}

// ======================================================================================
// sessions.*
// ======================================================================================

Result<Json> ServiceCore::m_sessions_list(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"state", "search", "offset", "limit"}));
    db::SessionFilter f;
    UM_TRY_ASSIGN(const auto state, p.optional_string("state", 64));
    if (state) {
        f.state = enum_parse<SessionState>(*state);
        if (!f.state) return fail(Errc::invalid_argument, "params.state: unknown session state");
    }
    UM_TRY_ASSIGN(const auto search, p.optional_string("search", 256));
    if (search) f.search = w(*search);
    UM_TRY_ASSIGN(f.page.offset, p.int_or("offset", 0, 0, std::numeric_limits<std::int32_t>::max()));
    UM_TRY_ASSIGN(f.page.limit, p.int_or("limit", 200, 1, ipc::k_max_page_size));
    if (!c.sees_all_users) f.user_sid = c.client.identity.user_sid;
    db::SessionRepository sessions(db_);
    db::ArtifactRepository artifacts(db_);
    UM_TRY_ASSIGN(const auto list, sessions.list(f));
    UM_TRY_ASSIGN(const auto total, sessions.count(f));
    Json items = Json::array();
    for (const auto& s : list) {
        auto counts = artifacts.counts(s.id);
        items.push_back(ipc::session_summary_json(s, counts ? &*counts : nullptr));
    }
    return Json{{"items", items}, {"total", total}};
}

Result<Json> ServiceCore::m_sessions_get(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY_ASSIGN(const auto s, readable_session(id, c));
    db::ArtifactRepository artifacts(db_);
    UM_TRY_ASSIGN(const auto counts, artifacts.counts(id));
    UM_TRY_ASSIGN(const auto processes, artifacts.processes(id));
    return ipc::session_detail_json(s, &counts, processes);
}

Result<Json> ServiceCore::m_sessions_artifacts(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId", "category", "includeExcluded", "offset", "limit"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY_ASSIGN(const auto category, p.required_string("category", 32));
    UM_TRY_ASSIGN(const bool excluded, p.bool_or("includeExcluded", false));
    db::Page page;
    UM_TRY_ASSIGN(page.offset, p.int_or("offset", 0, 0, std::numeric_limits<std::int32_t>::max()));
    UM_TRY_ASSIGN(page.limit, p.int_or("limit", 200, 1, ipc::k_max_page_size));
    UM_TRY(readable_session(id, c).transform([](auto&&) {}));
    db::ArtifactRepository repo(db_);
    Json items = Json::array();
    std::int64_t total = 0;
    if (category == "file") {
        UM_TRY_ASSIGN(const auto list, repo.files(id, excluded, page));
        UM_TRY_ASSIGN(total, repo.count_files(id, excluded));
        for (const auto& a : list) items.push_back(ipc::to_json(a));
    } else if (category == "registry") {
        UM_TRY_ASSIGN(const auto list, repo.registry(id, excluded, page));
        UM_TRY_ASSIGN(total, repo.count_registry(id, excluded));
        for (const auto& a : list) items.push_back(ipc::to_json(a));
    } else if (category == "system") {
        UM_TRY_ASSIGN(const auto list, repo.system(id, excluded, page));
        UM_TRY_ASSIGN(total, repo.count_system(id, excluded));
        for (const auto& a : list) items.push_back(ipc::to_json(a));
    } else if (category == "process") {
        UM_TRY_ASSIGN(const auto list, repo.processes(id));
        total = static_cast<std::int64_t>(list.size());
        const auto begin = std::min<std::size_t>(static_cast<std::size_t>(page.offset), list.size());
        const auto end = std::min<std::size_t>(begin + static_cast<std::size_t>(page.limit), list.size());
        for (auto i = begin; i < end; ++i) items.push_back(ipc::to_json(list[i]));
    } else {
        return fail(Errc::invalid_argument, "params.category: expected file, registry, system or process");
    }
    return Json{{"items", items}, {"total", total}};
}

Result<Json> ServiceCore::m_sessions_delete(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY_ASSIGN(const auto s, readable_session(id, c));
    UM_TRY_ASSIGN(const auto scope, begin_exclusive("delete a session"));
    if (s.state == SessionState::tracking || s.state == SessionState::reconciling ||
        s.state == SessionState::uninstalling) {
        return fail(Errc::conflict, "the session is in use");
    }
    db::SessionRepository sessions(db_);
    const auto st = sessions.remove(id);
    audit(c, id, std::nullopt, "sessions.delete", s.display_name, st ? db::AuditOutcome::success : db::AuditOutcome::failure);
    UM_TRY(st);
    {
        std::scoped_lock lock(state_mutex_);
        leftover_cache_.erase(id);
    }
    return Json::object();
}

// ======================================================================================
// uninstall.*
// ======================================================================================

Result<Json> ServiceCore::m_uninstall_plan(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId", "options"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY_ASSIGN(const auto options, p.optional_object("options"));
    uninstall::PlanOptions po;
    RunExtras extras;
    extras.retention_days = config_.retention_days;
    if (options) {
        const ParamReader o(*options);
        UM_TRY(o.allow_only({"runOfficialUninstaller", "preferQuietUninstall", "quarantineMaxFileBytes",
                             "includeLeftoverScan", "retentionDays"}));
        UM_TRY_ASSIGN(po.run_official_uninstaller, o.bool_or("runOfficialUninstaller", true));
        UM_TRY_ASSIGN(po.prefer_quiet, o.bool_or("preferQuietUninstall", true));
        UM_TRY_ASSIGN(const auto max_bytes, o.int_or("quarantineMaxFileBytes",
                                                     static_cast<std::int64_t>(po.quarantine_max_file_bytes), 0,
                                                     4ll * 1024 * 1024 * 1024));
        po.quarantine_max_file_bytes = static_cast<std::uint64_t>(max_bytes);
        UM_TRY_ASSIGN(extras.scan_leftovers, o.bool_or("includeLeftoverScan", true));
        UM_TRY_ASSIGN(const auto retention, o.int_or("retentionDays", config_.retention_days, 14, 30));
        extras.retention_days = static_cast<int>(retention);
    }
    UM_TRY(check_mutations_allowed());
    UM_TRY_ASSIGN(const auto s, readable_session(id, c));
    if (s.state != SessionState::completed && s.state != SessionState::partially_uninstalled) {
        return fail(Errc::precondition_failed,
                    std::format("a session in state '{}' cannot be uninstalled", enum_name(s.state)));
    }
    uninstall::UninstallPipeline pipeline(db_, *vault_, noise_, u8(c.client.identity.user_sid));
    UM_TRY_ASSIGN(const auto run, pipeline.create_plan(id, po));
    {
        std::scoped_lock lock(state_mutex_);
        run_extras_[run.id] = extras;
    }
    Json plan = Json::parse(run.plan_json, nullptr, false);
    if (plan.is_discarded() || !plan.is_object()) {
        return fail(Errc::internal, "stored plan is malformed");
    }
    plan["runId"] = run.id;
    plan["sessionId"] = id;
    audit(c, id, run.id, "uninstall.plan", s.display_name, db::AuditOutcome::info,
          {{"items", plan["items"].size()}});
    return plan;
}

Result<Json> ServiceCore::m_uninstall_execute(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"runId", "confirmedItemIds", "declinedItemIds", "options"}));
    UM_TRY_ASSIGN(const auto run_id, p.required_int("runId"));
    UM_TRY_ASSIGN(const auto confirmed, p.int_array("confirmedItemIds", false));
    UM_TRY_ASSIGN(const auto declined, p.int_array("declinedItemIds", false));
    UM_TRY_ASSIGN(const auto options, p.optional_object("options"));
    uninstall::ExecuteOptions eo = leftover_options();
    for (const auto& list : {confirmed, declined}) {
        for (const auto v : list) {
            if (v <= 0 || v > std::numeric_limits<int>::max()) {
                return fail(Errc::invalid_argument, "params: item ids must be positive integers");
            }
        }
    }
    for (const auto v : confirmed) eo.confirmed.insert(static_cast<int>(v));
    for (const auto v : declined) eo.declined.insert(static_cast<int>(v));
    if (options) {
        const ParamReader o(*options);
        UM_TRY(o.allow_only({"lockingApps", "allowRebootCleanup", "skipOfficialUninstaller", "uninstallerTimeoutSeconds"}));
        UM_TRY_ASSIGN(const auto locking, o.optional_string("lockingApps", 16));
        if (locking) {
            if (*locking == "prompt") eo.locking_apps = uninstall::LockPolicy::prompt;
            else if (*locking == "close") eo.locking_apps = uninstall::LockPolicy::close;
            else if (*locking == "never") eo.locking_apps = uninstall::LockPolicy::never;
            else return fail(Errc::invalid_argument, "params.options.lockingApps: expected prompt, close or never");
        }
        UM_TRY_ASSIGN(eo.allow_reboot_cleanup, o.bool_or("allowRebootCleanup", true));
        UM_TRY_ASSIGN(eo.skip_official_uninstaller, o.bool_or("skipOfficialUninstaller", false));
        UM_TRY_ASSIGN(const auto timeout, o.int_or("uninstallerTimeoutSeconds", 1800, 10, 7200));
        eo.uninstaller_timeout = std::chrono::seconds(timeout);
    }
    UM_TRY_ASSIGN(const auto run, readable_run(run_id, c));
    if (run.state != db::RunState::planned) {
        return fail(Errc::conflict, std::format("run {} is '{}', not 'planned'", run_id, enum_name(run.state)));
    }
    UM_TRY(check_mutations_allowed());
    auto active = std::make_shared<ActiveRun>();
    active->id = run_id;
    active->session_id = run.session_id;
    active->owner_sid = c.client.identity.user_sid;
    {
        std::scoped_lock lock(state_mutex_);
        if (stopping_.load()) return fail(Errc::busy, "the service is stopping");
        if (tracking_) return fail(Errc::busy, "cannot uninstall while an install is being tracked");
        if (active_run_locked()) return fail(Errc::busy, "another uninstall is running");
        if (exclusive_busy_) return fail(Errc::busy, "another operation is in progress");
        if (const auto it = run_extras_.find(run_id); it != run_extras_.end()) {
            eo.scan_leftovers = it->second.scan_leftovers;
        }
        if (run_) finished_runs_.push_back(std::move(run_));
        run_ = active;
        leftover_cache_.erase(run.session_id);
        // Started under the lock: shutdown() sees the reservation and its thread together.
        // (The thread itself takes state_mutex_ first, so it waits until this returns.)
        audit(c, run.session_id, run_id, "uninstall.execute", L"", db::AuditOutcome::info,
              {{"confirmed", confirmed}, {"declined", declined}});
        active->thread = std::thread([this, active, eo] { run_thread(active, eo); });
    }
    return Json{{"runId", run_id}, {"state", "running"}};
}

uninstall::ExecuteOptions ServiceCore::leftover_options() const {
    uninstall::ExecuteOptions eo;
    eo.leftover_file_roots = config_.leftover_file_roots;
    eo.leftover_registry_roots = config_.leftover_registry_roots;
    return eo;
}

void ServiceCore::run_thread(std::shared_ptr<ActiveRun> run, uninstall::ExecuteOptions options) {
    diag::prepare_thread_for_crash_reporting();
    int retention = config_.retention_days;
    {
        std::scoped_lock lock(state_mutex_);
        if (const auto it = run_extras_.find(run->id); it != run_extras_.end()) retention = it->second.retention_days;
    }
    // A vault view with this run's retention (same root and key).
    std::unique_ptr<vault::Vault> run_vault;
    if (retention != config_.retention_days) {
        auto vc = vault_->config();
        vc.retention_days = retention;
        if (auto v = vault::Vault::open(db_, vc)) run_vault = std::move(*v);
    }
    vault::Vault& vault = run_vault ? *run_vault : *vault_;

    uninstall::PipelineCallbacks callbacks;
    callbacks.progress = [this, run](const uninstall::ProgressUpdate& u) {
        {
            std::scoped_lock lock(run->m);
            run->last = u;
        }
        publish("uninstall", run->owner_sid, ipc::notification::uninstall_progress,
                Json{{"runId", run->id},
                     {"stage", std::clamp(u.stage, 1, 5)},
                     {"itemId", u.item_id ? Json(*u.item_id) : Json(nullptr)},
                     {"message", u.message},
                     {"done", u.done},
                     {"total", u.total}});
    };
    callbacks.on_locks = [this, run](const uninstall::LockPrompt& prompt) {
        auto p = prompt;
        p.prompt_id = next_prompt_id_.fetch_add(1);
        Json params = prompt_json(p);
        params["runId"] = run->id;
        std::unique_lock lock(run->m);
        run->prompt = p;
        run->decision.reset();
        lock.unlock();
        publish("uninstall", run->owner_sid, ipc::notification::prompt, std::move(params));
        lock.lock();
        const bool answered = run->cv.wait_for(lock, config_.prompt_timeout,
                                               [&] { return run->decision.has_value() || run->cancel.load(); });
        auto decision = run->cancel.load() ? uninstall::PromptDecision::cancel
                        : answered         ? *run->decision
                                           : uninstall::PromptDecision::skip;  // unattended: never force-close
        run->prompt.reset();
        return decision;
    };
    uninstall::UninstallPipeline pipeline(db_, vault, noise_, u8(run->owner_sid));
    Result<db::UninstallRun> result = fail(Errc::internal, "not run");
    try {
        result = pipeline.execute(run->id, options, callbacks, run->cancel);
    } catch (const std::exception& ex) {
        result = fail(Errc::internal, std::string("unexpected exception: ") + ex.what());
    }
    std::string state = "failed";
    bool reboot = false;
    if (result) {
        state = std::string(enum_name(result->state));
        reboot = result->reboot_required;
    } else {
        log()->error("uninstall run {} failed: {}", run->id, result.error().describe());
        db::RunRepository runs(db_);
        if (auto r = runs.get(run->id); r && (r->state == db::RunState::running || r->state == db::RunState::planned ||
                                               r->state == db::RunState::awaiting_input)) {
            r->state = db::RunState::failed;
            r->ended_at = now_filetime();
            r->result_json = ipc::dump_json(Json{{"error", result.error().message}, {"results", Json::array()}});
            (void)runs.update(*r);
        }
    }
    run->finished.store(true);
    persist_audit_anchor();
    publish("uninstall", run->owner_sid, ipc::notification::run_completed,
            Json{{"runId", run->id}, {"state", state}, {"rebootRequired", reboot}});
}

Result<Json> ServiceCore::m_uninstall_status(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"runId"}));
    UM_TRY_ASSIGN(const auto run_id, p.required_int("runId"));
    UM_TRY_ASSIGN(const auto run, readable_run(run_id, c));
    std::shared_ptr<ActiveRun> live;
    {
        std::scoped_lock lock(state_mutex_);
        if (run_ && run_->id == run_id && !run_->finished.load()) live = run_;
    }
    Json out{{"runId", run.id},
             {"sessionId", run.session_id},
             {"state", enum_name(run.state)},
             {"currentStage", run.current_stage},
             {"rebootRequired", run.reboot_required},
             {"results", Json::array()},
             {"pendingPrompt", nullptr}};
    if (live) {
        std::scoped_lock lock(live->m);
        out["state"] = live->prompt ? "awaiting_input" : "running";
        out["currentStage"] = std::clamp(live->last.stage, 0, 5);
        out["progress"] = {{"done", live->last.done}, {"total", live->last.total}};
        if (live->prompt) out["pendingPrompt"] = prompt_json(*live->prompt);
        return out;
    }
    const Json result = run.result_json.empty() ? Json::object() : Json::parse(run.result_json, nullptr, false);
    if (result.is_object()) {
        if (result.contains("results") && result["results"].is_array()) out["results"] = result["results"];
        if (result.contains("leftovers")) out["leftovers"] = result["leftovers"];
        if (result.contains("leftoversError")) out["leftoversError"] = result["leftoversError"];
        if (result.contains("error")) out["error"] = result["error"];
    }
    const auto n = out["results"].size();
    out["progress"] = {{"done", n}, {"total", n}};
    return out;
}

Result<Json> ServiceCore::m_uninstall_respond(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"runId", "promptId", "decision"}));
    UM_TRY_ASSIGN(const auto run_id, p.required_int("runId"));
    UM_TRY_ASSIGN(const auto prompt_id, p.required_int("promptId"));
    UM_TRY_ASSIGN(const auto decision_text, p.required_string("decision", 32));
    const auto decision = parse_decision(decision_text);
    if (!decision) return fail(Errc::invalid_argument, "params.decision: unknown decision");
    std::shared_ptr<ActiveRun> live;
    {
        std::scoped_lock lock(state_mutex_);
        if (run_ && run_->id == run_id && !run_->finished.load()) live = run_;
    }
    if (!live) return fail(Errc::not_found, std::format("run {} is not running", run_id));
    {
        std::scoped_lock lock(live->m);
        if (!live->prompt || live->prompt->prompt_id != prompt_id) {
            return fail(Errc::conflict, "no pending prompt with this id");
        }
        if (*decision == uninstall::PromptDecision::restart_explorer && !live->prompt->explorer) {
            return fail(Errc::invalid_argument, "restart_explorer is not offered for this prompt");
        }
        live->decision = *decision;
    }
    live->cv.notify_all();
    audit(c, live->session_id, run_id, "uninstall.respond", L"", db::AuditOutcome::info,
          {{"promptId", prompt_id}, {"decision", decision_text}});
    return Json::object();
}

Result<Json> ServiceCore::m_uninstall_cancel(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"runId"}));
    UM_TRY_ASSIGN(const auto run_id, p.required_int("runId"));
    UM_TRY_ASSIGN(auto run, readable_run(run_id, c));
    std::shared_ptr<ActiveRun> live;
    {
        std::scoped_lock lock(state_mutex_);
        if (run_ && run_->id == run_id && !run_->finished.load()) live = run_;
    }
    if (live) {
        live->cancel.store(true);
        live->cv.notify_all();
    } else if (run.state == db::RunState::planned) {
        // Conditional: loses cleanly against a concurrent uninstall.execute of the same run.
        UM_TRY_ASSIGN(auto q, db_.prepare("UPDATE uninstall_runs SET state = 'cancelled', started_at = ?1, ended_at = ?1 "
                                          "WHERE id = ?2 AND state = 'planned'"));
        UM_TRY(q.bind_all(now_filetime(), run_id));
        UM_TRY(q.exec());
        if (db_.changes() != 1) return fail(Errc::conflict, std::format("run {} is no longer 'planned'", run_id));
    } else {
        return fail(Errc::conflict, std::format("run {} is '{}'", run_id, enum_name(run.state)));
    }
    audit(c, run.session_id, run_id, "uninstall.cancel", L"", db::AuditOutcome::info);
    return Json::object();
}

// ======================================================================================
// leftovers.*
// ======================================================================================

Result<Json> ServiceCore::m_leftovers_scan(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY(readable_session(id, c).transform([](auto&&) {}));
    UM_TRY_ASSIGN(const auto scope, begin_exclusive("scan for leftovers"));
    uninstall::UninstallPipeline pipeline(db_, *vault_, noise_, u8(c.client.identity.user_sid));
    UM_TRY_ASSIGN(auto findings, pipeline.scan_leftovers(id, leftover_options()));
    Json out = Json::array();
    for (const auto& f : findings) out.push_back(uninstall::to_json(f));
    {
        std::scoped_lock lock(state_mutex_);
        leftover_cache_[id] = std::move(findings);
    }
    return Json{{"findings", out}};
}

Result<Json> ServiceCore::m_leftovers_remove(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId", "findingIds"}));
    UM_TRY_ASSIGN(const auto id, p.required_int("sessionId"));
    UM_TRY_ASSIGN(const auto ids, p.int_array("findingIds", true, 10000));
    if (ids.empty()) return fail(Errc::invalid_argument, "params.findingIds: at least one id is required");
    UM_TRY(readable_session(id, c).transform([](auto&&) {}));
    UM_TRY_ASSIGN(const auto scope, begin_exclusive("remove leftovers"));

    // Findings are only ever the service's own scan results (cached, or stored in the
    // latest run's result): clients select them by id and never supply paths.
    std::vector<uninstall::LeftoverFinding> known;
    {
        std::scoped_lock lock(state_mutex_);
        if (const auto it = leftover_cache_.find(id); it != leftover_cache_.end()) known = it->second;
    }
    std::optional<RunId> latest_run;
    db::RunRepository runs(db_);
    if (auto rs = runs.for_session(id); rs && !rs->empty()) {
        std::sort(rs->begin(), rs->end(), [](const auto& a, const auto& b) { return a.id > b.id; });
        // The newest run that produced findings (a later, never-executed plan has none).
        for (const auto& run : *rs) {
            if (run.result_json.empty()) continue;
            const auto result = Json::parse(run.result_json, nullptr, false);
            if (!result.is_object() || !result.contains("leftovers") || !result["leftovers"].is_array()) continue;
            latest_run = run.id;
            if (known.empty()) {
                for (const auto& j : result["leftovers"]) {
                    if (auto f = uninstall::leftover_from_json(j)) known.push_back(std::move(*f));
                }
            }
            break;
        }
    }
    std::vector<uninstall::LeftoverFinding> selected;
    std::vector<std::int64_t> unknown;
    for (const auto fid : ids) {
        const auto it = std::find_if(known.begin(), known.end(), [&](const auto& f) { return f.id == fid; });
        if (it == known.end()) unknown.push_back(fid);
        else selected.push_back(*it);
    }
    if (!unknown.empty()) {
        return fail(Errc::invalid_argument,
                    std::format("params.findingIds: {} id(s) are not findings of the latest scan; scan again",
                                unknown.size()));
    }
    uninstall::UninstallPipeline pipeline(db_, *vault_, noise_, u8(c.client.identity.user_sid));
    // Roots come from the service configuration only, never from the client.
    UM_TRY_ASSIGN(const auto results, pipeline.remove_leftovers(id, selected, latest_run, leftover_options()));
    Json out = Json::array();
    for (const auto& r : results) out.push_back(item_result_json(r));
    {
        std::scoped_lock lock(state_mutex_);
        if (auto it = leftover_cache_.find(id); it != leftover_cache_.end()) {
            std::erase_if(it->second, [&](const auto& f) {
                return std::find(ids.begin(), ids.end(), f.id) != ids.end();
            });
        }
    }
    persist_audit_anchor();
    return Json{{"results", out}};
}

// ======================================================================================
// quarantine.*
// ======================================================================================

Result<Json> ServiceCore::m_quarantine_list(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId", "runId", "state", "offset", "limit"}));
    db::QuarantineFilter f;
    UM_TRY_ASSIGN(f.session_id, p.optional_int("sessionId"));
    UM_TRY_ASSIGN(f.run_id, p.optional_int("runId"));
    UM_TRY_ASSIGN(const auto state, p.optional_string("state", 32));
    if (state) {
        f.state = enum_parse<db::QuarantineState>(*state);
        if (!f.state) return fail(Errc::invalid_argument, "params.state: unknown quarantine state");
    }
    UM_TRY_ASSIGN(f.page.offset, p.int_or("offset", 0, 0, std::numeric_limits<std::int32_t>::max()));
    UM_TRY_ASSIGN(f.page.limit, p.int_or("limit", 200, 1, ipc::k_max_page_size));
    if (!c.sees_all_users) {
        if (!f.session_id && !f.run_id) {
            return fail(Errc::access_denied, "listing the whole quarantine requires an administrator; filter by session");
        }
        if (f.session_id) UM_TRY(readable_session(*f.session_id, c).transform([](auto&&) {}));
        if (f.run_id) UM_TRY(readable_run(*f.run_id, c).transform([](auto&&) {}));
    }
    db::QuarantineRepository repo(db_);
    UM_TRY_ASSIGN(const auto list, repo.list(f));
    UM_TRY_ASSIGN(const auto total, repo.count(f));
    Json items = Json::array();
    std::int64_t page_bytes = 0;
    for (const auto& e : list) {
        items.push_back(quarantine_json(e));
        page_bytes += static_cast<std::int64_t>(e.plaintext_size);
    }
    Json out{{"items", items}, {"total", total}};
    out["totalBytes"] = c.sees_all_users ? repo.stored_bytes().value_or(0) : page_bytes;
    return out;
}

Result<Json> ServiceCore::m_quarantine_restore(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"runId", "entryIds", "overwriteExisting"}));
    UM_TRY_ASSIGN(const auto run_id, p.optional_int("runId"));
    UM_TRY_ASSIGN(const auto entry_ids, p.int_array("entryIds", false, 100000));
    UM_TRY_ASSIGN(const bool overwrite, p.bool_or("overwriteExisting", false));
    if (run_id.has_value() == !entry_ids.empty()) {
        return fail(Errc::invalid_argument, "params: exactly one of runId or entryIds is required");
    }
    UM_TRY_ASSIGN(const auto scope, begin_exclusive("restore from the quarantine"));
    uninstall::UninstallPipeline pipeline(db_, *vault_, noise_, u8(c.client.identity.user_sid));
    std::vector<uninstall::RestoreResult> results;
    if (run_id) {
        UM_TRY(readable_run(*run_id, c).transform([](auto&&) {}));
        UM_TRY_ASSIGN(results, pipeline.restore_run(*run_id, overwrite));
    } else {
        db::QuarantineRepository repo(db_);
        std::vector<db::QuarantineEntry> entries;
        for (const auto id : entry_ids) {
            UM_TRY_ASSIGN(auto e, repo.find(id));
            if (!e) {
                results.push_back({id, "failure", "no such quarantine entry"});
                continue;
            }
            entries.push_back(std::move(*e));
        }
        UM_TRY_ASSIGN(auto restored, pipeline.restore_entries(std::move(entries), overwrite));
        results.insert(results.end(), restored.begin(), restored.end());
    }
    Json out = Json::array();
    for (const auto& r : results) {
        out.push_back({{"entryId", r.entry_id}, {"outcome", r.outcome}, {"message", r.message}});
    }
    audit(c, std::nullopt, run_id, "quarantine.restore", L"", db::AuditOutcome::info,
          {{"entries", results.size()}, {"overwrite", overwrite}});
    persist_audit_anchor();
    return Json{{"results", out}};
}

Result<Json> ServiceCore::m_quarantine_purge(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"expiredOnly", "entryIds"}));
    UM_TRY_ASSIGN(const bool expired_only, p.bool_or("expiredOnly", true));
    UM_TRY_ASSIGN(const auto entry_ids, p.int_array("entryIds", false, 100000));
    UM_TRY_ASSIGN(const auto scope, begin_exclusive("purge the quarantine"));
    const auto now = now_filetime();
    std::int64_t purged = 0, bytes = 0;
    db::QuarantineRepository repo(db_);
    auto purge_one = [&](const db::QuarantineEntry& e) -> Status {
        if (e.state != db::QuarantineState::stored && e.state != db::QuarantineState::corrupt) return {};
        if (expired_only && e.expires_at > now) return {};
        UM_TRY(vault_->purge(e));
        ++purged;
        bytes += static_cast<std::int64_t>(e.ciphertext_size);
        return {};
    };
    if (!entry_ids.empty()) {
        for (const auto id : entry_ids) {
            UM_TRY_ASSIGN(const auto e, repo.find(id));
            if (!e) return fail(Errc::not_found, std::format("quarantine entry {} does not exist", id));
            UM_TRY(purge_one(*e));
        }
    } else if (expired_only) {
        UM_TRY_ASSIGN(const auto r, vault_->purge_expired(now));
        purged = r.first;
        bytes = r.second;
    } else {
        db::QuarantineFilter f;
        f.state = db::QuarantineState::stored;
        f.page = {0, -1};
        UM_TRY_ASSIGN(const auto all, repo.list(f));
        for (const auto& e : all) UM_TRY(purge_one(e));
    }
    audit(c, std::nullopt, std::nullopt, "quarantine.purge", L"", db::AuditOutcome::success,
          {{"purged", purged}, {"bytesFreed", bytes}, {"expiredOnly", expired_only}});
    persist_audit_anchor();
    return Json{{"purged", purged}, {"bytesFreed", bytes}};
}

void ServiceCore::purge_expired_quarantine() {
    if (!mutations_blocked_.empty()) return;
    {
        std::scoped_lock lock(state_mutex_);
        if (active_run_locked() || exclusive_busy_) return;  // retry on the next tick
        exclusive_busy_ = true;
    }
    ExclusiveScope scope(*this);
    if (auto r = vault_->purge_expired(now_filetime())) {
        if (r->first > 0) {
            log()->info("retention: purged {} expired quarantine entries ({} bytes)", r->first, r->second);
            db::AuditEntry e;
            e.stage = 0;
            e.actor_sid = "S-1-5-18";
            e.action = "quarantine.retention_purge";
            e.outcome = db::AuditOutcome::success;
            e.detail_json = ipc::dump_json(Json{{"purged", r->first}, {"bytesFreed", r->second}});
            (void)db::AuditLog(db_).append(std::move(e));
        }
    } else {
        log()->warn("retention purge failed: {}", r.error().message);
    }
}

// ======================================================================================
// audit.*, locks.*
// ======================================================================================

Result<Json> ServiceCore::m_audit_query(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"sessionId", "runId", "verifyChain", "offset", "limit"}));
    db::AuditFilter f;
    UM_TRY_ASSIGN(f.session_id, p.optional_int("sessionId"));
    UM_TRY_ASSIGN(f.run_id, p.optional_int("runId"));
    UM_TRY_ASSIGN(const bool verify, p.bool_or("verifyChain", false));
    UM_TRY_ASSIGN(f.page.offset, p.int_or("offset", 0, 0, std::numeric_limits<std::int32_t>::max()));
    UM_TRY_ASSIGN(f.page.limit, p.int_or("limit", 200, 1, ipc::k_max_page_size));
    if (!c.sees_all_users) {
        if (!f.session_id && !f.run_id) {
            return fail(Errc::access_denied, "reading the whole audit log requires an administrator; filter by session");
        }
        if (f.session_id) UM_TRY(readable_session(*f.session_id, c).transform([](auto&&) {}));
        if (f.run_id) UM_TRY(readable_run(*f.run_id, c).transform([](auto&&) {}));
    }
    db::AuditLog log_(db_);
    UM_TRY_ASSIGN(const auto entries, log_.query(f));
    UM_TRY_ASSIGN(const auto total, log_.count(f));
    Json items = Json::array();
    for (const auto& e : entries) items.push_back(ipc::to_json(e));
    Json out{{"items", items}, {"total", total}, {"chainValid", nullptr}};
    if (verify) {
        std::optional<db::AuditHead> anchor;
        {
            std::scoped_lock lock(anchor_mutex_);
            anchor = last_anchor_;
        }
        UM_TRY_ASSIGN(const auto v, log_.verify(anchor));
        out["chainValid"] = v.valid;
        if (!v.valid) {
            out["chainError"] = v.reason;
            mark_audit_tampered(v.reason);
        }
    }
    return out;
}

Result<Json> ServiceCore::m_locks_query(const ParamReader& p, ClientContext& c) {
    UM_TRY(p.allow_only({"paths"}));
    UM_TRY_ASSIGN(const auto raw, p.string_array("paths", true, 256));
    if (raw.empty()) return fail(Errc::invalid_argument, "params.paths: at least one path is required");
    std::vector<std::wstring> paths;
    for (const auto& r : raw) {
        auto path = path::normalize(w(r));
        if (!is_local_absolute(path)) return fail(Errc::invalid_argument, "params.paths: local absolute paths only");
        // Open without following a final link (SQOS: no impersonation token is ever handed to
        // whatever answers the open); Restart Manager then gets the path of exactly this
        // object, so a junction swap cannot point it elsewhere.
        wil::unique_hfile h(::CreateFileW(path::to_extended(path).c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT |
                                              SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                                          nullptr));
        if (!h) continue;  // nothing there, nothing locked
        if (!c.sees_all_users) {
            // Only objects the caller could open itself. Missing, unreadable and (below)
            // linked paths of other users all answer the same way: nothing is learned.
            if (!token_can_read(c.client.token.get(), h.get()).value_or(false)) continue;
        }
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag)) ||
            (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return fail(Errc::invalid_argument, "params.paths: links are not queried: " + r);
        }
        std::wstring final_path(32768, L'\0');
        const DWORD n = ::GetFinalPathNameByHandleW(h.get(), final_path.data(), static_cast<DWORD>(final_path.size()),
                                                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n == 0 || n >= final_path.size()) return fail_win32("GetFinalPathNameByHandleW");
        final_path.resize(n);
        paths.push_back(path::normalize(final_path));
    }
    if (paths.empty()) return Json{{"processes", Json::array()}, {"rebootRequired", false}};
    UM_TRY_ASSIGN(const auto report, uninstall::query_locks(paths));
    Json processes = Json::array();
    for (const auto& proc : report.processes) processes.push_back(locking_process_json(proc));
    return Json{{"processes", processes}, {"rebootRequired", report.reboot_required}};
}

// ======================================================================================
// maintenance
// ======================================================================================

void ServiceCore::tick() {
    const auto now = std::chrono::steady_clock::now();
    std::shared_ptr<ActiveTracking> active;
    std::vector<std::shared_ptr<ActiveRun>> done;
    {
        std::scoped_lock lock(state_mutex_);
        active = tracking_;
        if (run_ && run_->finished.load()) {
            done.push_back(std::move(run_));
            run_.reset();
        }
        done.insert(done.end(), std::make_move_iterator(finished_runs_.begin()),
                    std::make_move_iterator(finished_runs_.end()));
        finished_runs_.clear();
    }
    for (auto& r : done) {
        if (r->thread.joinable()) r->thread.join();
    }
    if (!done.empty()) {
        std::scoped_lock lock(state_mutex_);
        for (const auto& r : done) run_extras_.erase(r->id);
    }
    if (active && active->id.load() != 0 && !active->closing.load()) {
        if (now - active->started > config_.max_tracking_duration) {
            if (!active->closing.exchange(true)) {
                log()->warn("tracking session {} exceeded the maximum duration; cancelling", active->id.load());
                {
                    std::scoped_lock op(active->op);
                    (void)active->session->cancel();
                }
                std::scoped_lock lock(state_mutex_);
                if (tracking_ == active) tracking_.reset();
            }
        } else if (now - last_progress_ >= std::chrono::seconds(2)) {
            last_progress_ = now;
            const auto live = active->session->live();
            publish("tracking", active->owner_sid, ipc::notification::tracking_progress,
                    Json{{"sessionId", active->id.load()},
                         {"phase", "tracing"},
                         {"message", live.tracked_alive ? "installer running" : "waiting for tracking.end"},
                         {"percent", nullptr},
                         {"processCount", live.tracked_processes},
                         {"trackedAlive", live.tracked_alive},
                         {"etw", live.etw},
                         {"eventsLost", live.events_lost}});
        }
    }
    if (last_purge_ == std::chrono::steady_clock::time_point{} || now - last_purge_ >= std::chrono::hours(6)) {
        last_purge_ = now;
        purge_expired_quarantine();
    }
    persist_audit_anchor();
}

void ServiceCore::shutdown() {
    stopping_.store(true);  // new state-changing requests are refused from now on
    std::shared_ptr<ActiveTracking> active;
    std::shared_ptr<ActiveRun> run;
    std::vector<std::shared_ptr<ActiveRun>> finished;
    bool tracking_started = false;
    {
        std::scoped_lock lock(state_mutex_);
        active = std::move(tracking_);
        tracking_started = active && active->id.load() != 0;  // else tracking.begin cancels it itself
        run = std::move(run_);
        finished = std::move(finished_runs_);
    }
    if (run) {
        run->cancel.store(true);
        run->cv.notify_all();
        if (run->thread.joinable()) run->thread.join();
    }
    for (auto& r : finished) {
        if (r->thread.joinable()) r->thread.join();
    }
    if (tracking_started && !active->closing.exchange(true)) {
        std::scoped_lock op(active->op);
        (void)active->session->cancel();
    }
    persist_audit_anchor();
}

// Anchor layout: one REG_BINARY "AuditAnchor" = u64 rows | u64 last id | 64 hash chars
// (written atomically), plus a sticky REG_DWORD "AuditTampered".
ServiceCore::AnchorState ServiceCore::load_audit_anchor() const {
    AnchorState state;
    if (config_.audit_anchor_key.empty()) return state;
    const auto split = split_registry_path(config_.audit_anchor_key);
    if (!split) return state;
    wil::unique_hkey key;
    if (::RegOpenKeyExW(split->first, split->second.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        return state;
    }
    DWORD tampered = 0;
    DWORD size = sizeof(tampered);
    if (::RegGetValueW(key.get(), nullptr, L"AuditTampered", RRF_RT_REG_DWORD, nullptr, &tampered, &size) == ERROR_SUCCESS) {
        state.tampered = tampered != 0;
    }
    std::array<std::uint8_t, 16 + 64> blob{};
    size = static_cast<DWORD>(blob.size());
    DWORD type = 0;
    const LSTATUS rc = ::RegQueryValueExW(key.get(), L"AuditAnchor", nullptr, &type, blob.data(), &size);
    if (rc == ERROR_SUCCESS && type == REG_BINARY && size == blob.size()) {
        db::AuditHead h;
        std::memcpy(&h.rows, blob.data(), 8);
        std::memcpy(&h.last_id, blob.data() + 8, 8);
        h.last_hash.assign(reinterpret_cast<const char*>(blob.data() + 16), 64);
        state.head = std::move(h);
    } else if (rc != ERROR_FILE_NOT_FOUND) {
        state.tampered = true;  // present but malformed
    }
    return state;
}

void ServiceCore::mark_audit_tampered(const std::string& reason) {
    std::scoped_lock lock(anchor_mutex_);  // recursive: persist_audit_anchor may call this
    audit_chain_valid_.store(false);
    log()->critical("audit log integrity violation: {}", reason);
    if (config_.audit_anchor_key.empty()) return;
    const auto split = split_registry_path(config_.audit_anchor_key);
    if (!split) return;
    wil::unique_hkey key;
    if (::RegCreateKeyExW(split->first, split->second.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr,
                          &key, nullptr) == ERROR_SUCCESS) {
        const DWORD one = 1;
        ::RegSetValueExW(key.get(), L"AuditTampered", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one));
        ::RegFlushKey(key.get());
    }
}

void ServiceCore::persist_audit_anchor() {
    if (config_.audit_anchor_key.empty() || !mutations_blocked_.empty()) return;
    std::scoped_lock lock(anchor_mutex_);
    if (!audit_chain_valid_.load()) return;  // checked under the lock: a concurrent detection wins
    db::AuditLog audit_log(db_);
    auto head = audit_log.head();
    if (!head || head->last_hash.size() != 64) return;
    if (last_anchor_) {
        if (last_anchor_->last_id == head->last_id && last_anchor_->rows == head->rows) return;
        if (head->rows < last_anchor_->rows || head->last_id < last_anchor_->last_id) {
            mark_audit_tampered("the audit log shrank below its anchor");  // never move the anchor back
            return;
        }
    }
    const auto split = split_registry_path(config_.audit_anchor_key);
    if (!split) return;
    wil::unique_hkey key;
    if (::RegCreateKeyExW(split->first, split->second.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr,
                          &key, nullptr) != ERROR_SUCCESS) {
        log()->warn("cannot persist the audit anchor");
        return;
    }
    std::array<std::uint8_t, 16 + 64> blob{};
    std::memcpy(blob.data(), &head->rows, 8);
    std::memcpy(blob.data() + 8, &head->last_id, 8);
    std::memcpy(blob.data() + 16, head->last_hash.data(), 64);
    if (::RegSetValueExW(key.get(), L"AuditAnchor", 0, REG_BINARY, blob.data(), static_cast<DWORD>(blob.size())) ==
        ERROR_SUCCESS) {
        ::RegFlushKey(key.get());
        last_anchor_ = *head;
    }
}

}  // namespace unmark::service
