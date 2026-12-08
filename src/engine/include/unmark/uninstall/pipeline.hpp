#pragma once
// The 5-stage clean uninstaller.
//
//   Stage 1  official uninstaller (UninstallString / QuietUninstallString / msiexec /x)
//   Stage 2  stop services; Restart Manager lock detection; close apps / restart Explorer
//   Stage 3  manifest-driven cleanup: quarantine first, then delete through the Reparse Point
//            Guard; exact Before-State restoration; token-level PATH edits
//   Stage 4  MOVEFILE_DELAY_UNTIL_REBOOT for objects still locked by the OS
//   Stage 5  runtime-leftover heuristic scan (findings require explicit review)
//
// Every action re-validates the live state before acting (a file modified since the plan
// was built is skipped unless confirmed) and is recorded in the hash-chained audit log.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/error.hpp"
#include "unmark/persist/repositories.hpp"
#include "unmark/persist/sqlite.hpp"
#include "unmark/track/noise_filter.hpp"
#include "unmark/uninstall/leftovers.hpp"
#include "unmark/uninstall/planner.hpp"
#include "unmark/uninstall/restart_manager.hpp"
#include "unmark/vault/vault.hpp"

namespace unmark::uninstall {

enum class LockPolicy : std::uint8_t { prompt = 1, close, never };
enum class PromptDecision : std::uint8_t { close_apps = 1, restart_explorer, skip, schedule_reboot, cancel };

struct LockPrompt {
    int prompt_id = 0;
    std::vector<LockingProcess> processes;
    std::vector<std::wstring> paths;
    bool explorer = false;
};

struct ExecuteOptions {
    std::set<int> confirmed;   // items requiring confirmation that the user approved
    std::set<int> declined;    // default-selected items the user deselected
    LockPolicy locking_apps = LockPolicy::prompt;
    bool allow_reboot_cleanup = true;
    bool skip_official_uninstaller = false;
    std::chrono::seconds uninstaller_timeout{1800};
    bool scan_leftovers = true;
    std::vector<std::wstring> leftover_file_roots;      // empty: defaults
    std::vector<std::wstring> leftover_registry_roots;  // empty: defaults
    // Files up to this size are re-hashed before deletion; larger ones are compared by size
    // and last-write time (and skipped when neither can be compared).
    std::uint64_t max_hash_bytes = 2ull << 30;
};

struct ItemResult {
    int item_id = 0;
    std::string outcome;   // success | failure | skipped | scheduled_reboot
    std::string message;
    std::optional<std::int64_t> quarantine_entry_id;
};

struct ProgressUpdate {
    int stage = 0;
    std::optional<int> item_id;
    std::string message;
    std::size_t done = 0;
    std::size_t total = 0;
};

struct PipelineCallbacks {
    std::function<void(const ProgressUpdate&)> progress;
    // Blocks until the user decides. Null: LockPolicy decides (prompt -> skip).
    std::function<PromptDecision(const LockPrompt&)> on_locks;
};

struct RestoreResult {
    std::int64_t entry_id = 0;
    std::string outcome;  // success | failure | skipped
    std::string message;
};

class UninstallPipeline {
public:
    UninstallPipeline(db::Database& db, vault::Vault& vault, std::shared_ptr<const track::NoiseFilter> noise,
                      std::string actor_sid);

    // Builds a plan and records it as a 'planned' run.
    [[nodiscard]] Result<db::UninstallRun> create_plan(SessionId session_id, const PlanOptions& options);

    [[nodiscard]] Result<db::UninstallRun> execute(RunId run_id, const ExecuteOptions& options,
                                                   const PipelineCallbacks& callbacks, const std::atomic<bool>& cancel);

    // 1-click restore of everything a run archived (newest first). Pending reboot deletions
    // the run registered are cancelled first. The run becomes rolled_back only when every
    // change it made has a quarantine entry that is restored now (nothing was deleted or
    // moved without an archive), the other entries were restored too, and the official
    // uninstaller never ran; otherwise its state is kept and a result with entry_id 0 says why.
    [[nodiscard]] Result<std::vector<RestoreResult>> restore_run(RunId run_id, bool overwrite);
    // Registry values are only replaced when they are still what the uninstall left (or with
    // `overwrite`); the value being replaced is archived first. Entries are restored newest
    // first, except that an alternate data stream follows the entry for its base file.
    [[nodiscard]] Result<std::vector<RestoreResult>> restore_entries(std::vector<db::QuarantineEntry> entries,
                                                                     bool overwrite);

    [[nodiscard]] Result<std::vector<LeftoverFinding>> scan_leftovers(SessionId session_id,
                                                                      const ExecuteOptions& options);
    // Quarantines and removes reviewed findings. Findings are re-validated, never trusted:
    // a file/directory must lie strictly inside one of options.leftover_file_roots (the
    // session user's defaults when empty) and not be a protected, shared or generic
    // location; a registry key strictly inside one of options.leftover_registry_roots and
    // not a protected or shared key. Only objects that were archived are deleted.
    [[nodiscard]] Result<std::vector<ItemResult>> remove_leftovers(SessionId session_id,
                                                                   const std::vector<LeftoverFinding>& findings,
                                                                   std::optional<RunId> run_id,
                                                                   const ExecuteOptions& options = {});

private:
    struct RunContext;
    [[nodiscard]] ItemResult execute_item(RunContext& ctx, const PlanItem& item);
    [[nodiscard]] ItemResult execute_file_item(RunContext& ctx, const PlanItem& item);
    [[nodiscard]] ItemResult execute_rename_back(RunContext& ctx, const PlanItem& item);
    [[nodiscard]] ItemResult remove_leftover_object(RunContext& ctx, int id, const std::wstring& path,
                                                    LeftoverKind kind, std::optional<RunId> run_id);
    [[nodiscard]] Status restore_registry_value_entry(const db::QuarantineEntry& entry, const nlohmann::json& meta,
                                                      std::span<const std::byte> payload, bool overwrite);
    void audit(RunContext& ctx, int stage, const std::string& action, const std::wstring& target,
               db::AuditOutcome outcome, const nlohmann::json& detail);
    [[nodiscard]] Result<db::QuarantineEntry> archive_bytes(RunContext& ctx, std::span<const std::byte> payload,
                                                            db::QuarantineKind kind, const std::wstring& identifier,
                                                            nlohmann::json metadata);

    db::Database& db_;
    vault::Vault& vault_;
    std::shared_ptr<const track::NoiseFilter> noise_;
    std::string actor_sid_;
};

}  // namespace unmark::uninstall
