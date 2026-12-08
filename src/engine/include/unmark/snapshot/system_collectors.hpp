#pragma once
// Semantic collectors for system assets that are not (only) plain registry data:
// Windows services (SCM), scheduled tasks (ITaskService), firewall rules (INetFwPolicy2),
// certificates (CertOpenStore, registry physical stores) and WMI permanent event
// subscriptions (root\subscription). Each object has a stable identifier and a JSON state;
// snapshots are diffed by (type, identifier).

#include <optional>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/error.hpp"
#include "unmark/core/time.hpp"
#include "unmark/core/types.hpp"

namespace unmark::snapshot {

struct SystemObject {
    SystemArtifactType type = SystemArtifactType::service;
    std::wstring identifier;
    nlohmann::json state = nlohmann::json::object();
};

struct CollectorOptions {
    bool services = true;
    bool scheduled_tasks = true;
    bool firewall_rules = true;
    bool certificates = true;
    bool wmi_subscriptions = true;
    std::wstring user_sid;  // per-user certificate stores of the installing user
};

struct SystemSnapshot {
    std::vector<SystemObject> objects;
    std::vector<std::string> warnings;  // collectors that failed (the rest still ran)
    std::vector<SystemArtifactType> failed_types;
    FileTime taken_at = 0;
};

// Runs every enabled collector on a dedicated MTA thread. Individual collector failures are
// reported as warnings; their types are listed in failed_types so the diff does not
// misreport everything of that type as deleted/created.
[[nodiscard]] Result<SystemSnapshot> take_system_snapshot(const CollectorOptions& options);

// Collectors initialize COM for the calling thread when needed.
[[nodiscard]] Result<std::vector<SystemObject>> collect_services();
[[nodiscard]] Result<std::vector<SystemObject>> collect_scheduled_tasks();
[[nodiscard]] Result<std::vector<SystemObject>> collect_firewall_rules();
[[nodiscard]] Result<std::vector<SystemObject>> collect_certificates(const std::wstring& user_sid);
[[nodiscard]] Result<std::vector<SystemObject>> collect_wmi_subscriptions();

struct SystemChange {
    SystemArtifactType type = SystemArtifactType::service;
    std::wstring identifier;
    OpType op = OpType::created;
    std::optional<nlohmann::json> before;
    std::optional<nlohmann::json> after;
};

[[nodiscard]] std::vector<SystemChange> diff_system(const SystemSnapshot& before, const SystemSnapshot& after);

// Stable firewall rule identifier: "<name> {<12 hex of SHA-256 over the rule's key fields>}".
[[nodiscard]] std::wstring firewall_rule_identifier(const nlohmann::json& rule_state);

}  // namespace unmark::snapshot
