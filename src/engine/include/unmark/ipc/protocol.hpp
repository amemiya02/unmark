#pragma once
// Unmark service protocol v1 (JSON-RPC 2.0 over \\.\pipe\unmark-service-v1).
// The authoritative contract is schemas/ipc/unmark-rpc.v1.schema.json; this header holds
// the shared constants, parameter validation helpers and domain -> JSON serializers used by
// the service and the CLI. The C# client mirrors the same contract.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/core/types.hpp"
#include "unmark/ipc/jsonrpc.hpp"

namespace unmark::db {
struct ArtifactCounts;
struct AuditEntry;
}  // namespace unmark::db

namespace unmark::ipc {

inline constexpr int k_protocol_version = 1;
inline constexpr wchar_t k_pipe_name[] = L"\\\\.\\pipe\\unmark-service-v1";
inline constexpr std::int64_t k_max_page_size = 1000;

namespace method {
inline constexpr std::string_view system_ping = "system.ping";
inline constexpr std::string_view system_status = "system.status";
inline constexpr std::string_view events_subscribe = "events.subscribe";

inline constexpr std::string_view tracking_begin = "tracking.begin";
inline constexpr std::string_view tracking_attach_process = "tracking.attachProcess";
inline constexpr std::string_view tracking_end = "tracking.end";
inline constexpr std::string_view tracking_cancel = "tracking.cancel";

inline constexpr std::string_view sessions_list = "sessions.list";
inline constexpr std::string_view sessions_get = "sessions.get";
inline constexpr std::string_view sessions_artifacts = "sessions.artifacts";
inline constexpr std::string_view sessions_delete = "sessions.delete";

inline constexpr std::string_view uninstall_plan = "uninstall.plan";
inline constexpr std::string_view uninstall_execute = "uninstall.execute";
inline constexpr std::string_view uninstall_status = "uninstall.status";
inline constexpr std::string_view uninstall_respond = "uninstall.respond";
inline constexpr std::string_view uninstall_cancel = "uninstall.cancel";

inline constexpr std::string_view leftovers_scan = "leftovers.scan";
inline constexpr std::string_view leftovers_remove = "leftovers.remove";

inline constexpr std::string_view quarantine_list = "quarantine.list";
inline constexpr std::string_view quarantine_restore = "quarantine.restore";
inline constexpr std::string_view quarantine_purge = "quarantine.purge";

inline constexpr std::string_view audit_query = "audit.query";
inline constexpr std::string_view locks_query = "locks.query";
}  // namespace method

namespace notification {
inline constexpr std::string_view tracking_progress = "event.trackingProgress";
inline constexpr std::string_view uninstall_progress = "event.uninstallProgress";
inline constexpr std::string_view prompt = "event.prompt";
inline constexpr std::string_view run_completed = "event.runCompleted";
}  // namespace notification

// Methods that mutate machine state and therefore require an authorized administrator
// identity on the calling side (see service authorization policy).
[[nodiscard]] bool is_privileged_method(std::string_view method) noexcept;

// Strict, typed access to a JSON-RPC params object. Every accessor validates the type and
// reports a precise message ("params.sessionId: expected integer") on failure.
class ParamReader {
public:
    explicit ParamReader(const Json& params) noexcept : params_(params) {}

    [[nodiscard]] Status require_object() const;
    // Rejects members that are not listed (catches client typos and contract drift).
    [[nodiscard]] Status allow_only(std::initializer_list<std::string_view> keys) const;

    [[nodiscard]] Result<std::int64_t> required_int(std::string_view key) const;
    [[nodiscard]] Result<std::optional<std::int64_t>> optional_int(std::string_view key) const;
    [[nodiscard]] Result<std::int64_t> int_or(std::string_view key, std::int64_t fallback, std::int64_t min,
                                              std::int64_t max) const;
    [[nodiscard]] Result<bool> bool_or(std::string_view key, bool fallback) const;
    [[nodiscard]] Result<std::string> required_string(std::string_view key, std::size_t max_len = 32768) const;
    [[nodiscard]] Result<std::optional<std::string>> optional_string(std::string_view key,
                                                                     std::size_t max_len = 32768) const;
    [[nodiscard]] Result<std::vector<std::int64_t>> int_array(std::string_view key, bool required,
                                                              std::size_t max_items = 100000) const;
    [[nodiscard]] Result<std::vector<std::string>> string_array(std::string_view key, bool required,
                                                                std::size_t max_items = 4096) const;
    [[nodiscard]] Result<std::optional<Json>> optional_object(std::string_view key) const;

private:
    [[nodiscard]] Status check_shape() const;  // params must be an object (or absent)
    [[nodiscard]] const Json* member(std::string_view key) const;
    const Json& params_;
};

// ---- domain -> JSON ------------------------------------------------------------------------

[[nodiscard]] Json session_summary_json(const InstallSession& s, const db::ArtifactCounts* counts = nullptr);
[[nodiscard]] Json session_detail_json(const InstallSession& s, const db::ArtifactCounts* counts,
                                       const std::vector<SessionProcess>& processes);
[[nodiscard]] Json to_json(const FileArtifact& a);
[[nodiscard]] Json to_json(const RegistryArtifact& a);
[[nodiscard]] Json to_json(const SystemArtifact& a);
[[nodiscard]] Json to_json(const SessionProcess& p);
[[nodiscard]] Json to_json(const db::AuditEntry& e);
[[nodiscard]] Json to_json(const db::ArtifactCounts& c);
[[nodiscard]] Json provenance_json(const ArtifactProvenance& p);

// Human readable rendering of a registry value ("REG_DWORD 0x00000001 (1)", strings, ...).
[[nodiscard]] Json registry_value_json(const RegistryValueData& v);
[[nodiscard]] std::string_view registry_type_name(std::uint32_t type) noexcept;

}  // namespace unmark::ipc
