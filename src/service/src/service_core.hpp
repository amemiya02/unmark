#pragma once
// The service's request dispatcher and state: database, vault, the (single) active tracking
// session, the (single) active uninstall run, lock prompts bridged to uninstall.respond,
// cached leftover findings and the audit-head anchor.
//
// Authorization model
//   * privileged methods (ipc::is_privileged_method) need ClientContext::may_call_privileged
//     (administrators, or elevated administrators, depending on policy);
//   * read methods return only the caller's own sessions unless ClientContext::sees_all_users;
//     data of other users is reported as not_found (no existence oracle);
//   * notifications are delivered to subscribers that may read the session they concern.
// Machine-mutating operations are mutually exclusive (busy): tracking an install while
// uninstalling something else would capture the uninstall as part of the install.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "pipe_server.hpp"
#include "unmark/crypto/aead.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/ipc/jsonrpc.hpp"
#include "unmark/ipc/protocol.hpp"
#include "unmark/persist/repositories.hpp"
#include "unmark/persist/sqlite.hpp"
#include "unmark/reconcile/tracking_session.hpp"
#include "unmark/snapshot/registry_snapshot.hpp"
#include "unmark/snapshot/system_collectors.hpp"
#include "unmark/track/noise_filter.hpp"
#include "unmark/uninstall/pipeline.hpp"
#include "unmark/vault/vault.hpp"

namespace unmark::service {

enum class PrivilegePolicy : std::uint8_t {
    administrators,  // members of BUILTIN\Administrators (UAC-filtered tokens included)
    elevated,        // only elevated administrator tokens
};

// Deployment/test overrides of the tracking defaults.
struct TrackingOverrides {
    std::optional<bool> use_usn;
    std::optional<bool> capture_etw;
    std::vector<std::wstring> scan_roots;
    std::vector<snapshot::RegistryRoot> registry_roots;
    std::optional<snapshot::CollectorOptions> system;
    std::optional<std::chrono::milliseconds> default_settle;
};

struct CoreConfig {
    std::filesystem::path state_dir;        // db\, vault\ live below
    bool restrict_acl = true;               // SYSTEM/Administrators-only directories
    crypto::DpapiScope key_scope = crypto::DpapiScope::current_user;
    int retention_days = 21;
    PrivilegePolicy privileged_policy = PrivilegePolicy::administrators;
    TrackingOverrides tracking;
    std::vector<std::wstring> leftover_file_roots;      // empty: per-user defaults
    std::vector<std::wstring> leftover_registry_roots;  // empty: per-user defaults
    // Registry key holding the audit-head anchor ("HKLM\\SOFTWARE\\Unmark\\State");
    // empty disables anchoring (truncation of the newest audit rows is then undetectable).
    std::wstring audit_anchor_key;
    std::string service_version = "0.1.0";
    std::chrono::minutes prompt_timeout{30};
    std::chrono::hours max_tracking_duration{24};
};

// Secures %ProgramData%\Unmark before anything in it is opened. A tree that a non-admin
// could have prepared (any object not owned by SYSTEM / Administrators / TrustedInstaller, or
// any reparse point) is moved aside and recreated: a pre-planted database, WAL file or key
// would otherwise be trusted by a SYSTEM process. A trusted tree gets its top directory
// locked down first and every child reset to inherit the protected DACL.
[[nodiscard]] Status secure_state_directory(const std::filesystem::path& state_dir);

// The same check with another trust policy (tests run it as a standard user: the descriptor
// then grants that user full control and its SID counts as trusted).
struct StateDirectoryPolicy {
    std::wstring sddl = fs::k_sddl_system_admins_only;
    std::vector<std::wstring> extra_trusted_sids;
};
[[nodiscard]] Status secure_state_directory(const std::filesystem::path& state_dir, const StateDirectoryPolicy& policy);

class EventSink {
public:
    virtual ~EventSink() = default;
    // `owner_sid`: installing user of the session the event concerns.
    virtual void publish(std::string_view topic, const std::wstring& owner_sid, std::string payload) = 0;
};

class ServiceCore {
public:
    [[nodiscard]] static Result<std::unique_ptr<ServiceCore>> open(CoreConfig config);
    ~ServiceCore();
    ServiceCore(const ServiceCore&) = delete;
    ServiceCore& operator=(const ServiceCore&) = delete;

    void set_event_sink(EventSink* sink) noexcept { sink_.store(sink); }

    // Decides the per-connection rights of an identified client.
    void authorize(ClientContext& client) const;

    // Parses one frame payload (batches included) and returns the serialized reply, if any.
    [[nodiscard]] std::optional<std::string> handle_payload(std::string_view payload, ClientContext& client);
    [[nodiscard]] ipc::Response handle(const ipc::Request& request, ClientContext& client);

    // Periodic work (seconds granularity): live tracking progress, finished runs, stale
    // tracking sessions, vault retention, audit anchoring.
    void tick();
    void purge_expired_quarantine();
    // Cancels running work and persists the final audit anchor.
    void shutdown();

    [[nodiscard]] bool audit_chain_valid() const noexcept { return audit_chain_valid_.load(); }
    [[nodiscard]] db::Database& database() noexcept { return db_; }

private:
    struct ActiveTracking;
    struct ActiveRun;
    struct RunExtras {
        bool scan_leftovers = true;
        int retention_days = 21;
    };

    ServiceCore(CoreConfig config, db::Database db);
    [[nodiscard]] Status initialize();
    void recover_interrupted_work();

    using Handler = Result<ipc::Json> (ServiceCore::*)(const ipc::ParamReader&, ClientContext&);
    [[nodiscard]] Handler find_handler(std::string_view method) const;

    // ---- methods ----
    Result<ipc::Json> m_ping(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_status(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_subscribe(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_tracking_begin(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_tracking_attach(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_tracking_end(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_tracking_cancel(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_sessions_list(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_sessions_get(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_sessions_artifacts(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_sessions_delete(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_uninstall_plan(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_uninstall_execute(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_uninstall_status(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_uninstall_respond(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_uninstall_cancel(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_leftovers_scan(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_leftovers_remove(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_quarantine_list(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_quarantine_restore(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_quarantine_purge(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_audit_query(const ipc::ParamReader& p, ClientContext& c);
    Result<ipc::Json> m_locks_query(const ipc::ParamReader& p, ClientContext& c);

    // ---- helpers ----
    [[nodiscard]] Result<InstallSession> readable_session(SessionId id, const ClientContext& c);
    [[nodiscard]] Result<db::UninstallRun> readable_run(RunId id, const ClientContext& c);
    [[nodiscard]] Status check_mutations_allowed() const;
    void audit(const ClientContext& c, std::optional<SessionId> session, std::optional<RunId> run, std::string action,
               const std::wstring& target, db::AuditOutcome outcome, const ipc::Json& detail = ipc::Json::object());
    void publish(std::string_view topic, const std::wstring& owner_sid, std::string_view method, ipc::Json params);
    [[nodiscard]] std::shared_ptr<ActiveRun> active_run_locked() const;  // state_mutex_ held
    void run_thread(std::shared_ptr<ActiveRun> run, uninstall::ExecuteOptions options);
    [[nodiscard]] uninstall::ExecuteOptions leftover_options() const;
    struct AnchorState {
        std::optional<db::AuditHead> head;
        bool tampered = false;  // sticky: a violation detected earlier
    };
    void persist_audit_anchor();
    [[nodiscard]] AnchorState load_audit_anchor() const;
    void mark_audit_tampered(const std::string& reason);

    class ExclusiveScope;
    [[nodiscard]] Result<std::unique_ptr<ExclusiveScope>> begin_exclusive(std::string_view what);

    CoreConfig config_;
    db::Database db_;
    std::unique_ptr<vault::Vault> vault_;
    std::shared_ptr<const track::NoiseFilter> noise_;
    std::atomic<EventSink*> sink_{nullptr};
    std::chrono::steady_clock::time_point started_ = std::chrono::steady_clock::now();
    std::atomic<bool> audit_chain_valid_{true};
    std::string mutations_blocked_;  // non-empty: integrity problem, mutations refused
    std::atomic<bool> stopping_{false};
    bool etw_available_ = false;
    bool usn_available_ = false;

    mutable std::mutex state_mutex_;
    std::shared_ptr<ActiveTracking> tracking_;
    std::shared_ptr<ActiveRun> run_;
    std::vector<std::shared_ptr<ActiveRun>> finished_runs_;
    bool exclusive_busy_ = false;
    std::map<RunId, RunExtras> run_extras_;
    std::map<SessionId, std::vector<uninstall::LeftoverFinding>> leftover_cache_;
    std::atomic<int> next_prompt_id_{1};

    std::recursive_mutex anchor_mutex_;
    std::optional<db::AuditHead> last_anchor_;
    std::chrono::steady_clock::time_point last_purge_{};
    std::chrono::steady_clock::time_point last_progress_{};
};

}  // namespace unmark::service
