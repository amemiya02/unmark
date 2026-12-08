#pragma once
// Uninstall planning: turns an install manifest into an ordered, reviewable 5-stage plan.
// Planning never changes the machine. Items whose execution could destroy data the install
// did not create (modified files, excluded/low-confidence artifacts, restorations of values
// that changed since the install, renamed pre-existing content) require explicit
// confirmation and are not selected by default.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/error.hpp"
#include "unmark/core/types.hpp"
#include "unmark/persist/sqlite.hpp"

namespace unmark::uninstall {

enum class PlanAction : std::uint8_t {
    run_uninstaller = 1,
    stop_service,
    delete_service,
    restart_explorer,
    delete_file,
    delete_directory,
    remove_reparse_point,
    rename_back,
    delete_registry_key,
    delete_registry_value,
    restore_registry_value,
    remove_path_tokens,
    delete_task,
    delete_firewall_rule,
    remove_font,
    remove_certificate,
    remove_wmi_subscription,
    skip,
};

enum class PlanCategory : std::uint8_t {
    uninstaller = 1,
    service,
    process,
    file,
    directory,
    registry,
    environment,
    system,
    leftover,
};

struct PlanItem {
    int id = 0;
    int stage = 3;
    PlanCategory category = PlanCategory::file;
    PlanAction action = PlanAction::skip;
    std::wstring target;
    std::optional<std::int64_t> artifact_id;
    std::string reason;
    std::vector<std::string> flags;
    bool requires_confirmation = false;
    bool default_selected = true;
    bool quarantine = false;
    Confidence confidence = Confidence::high;
    nlohmann::json data = nlohmann::json::object();

    [[nodiscard]] bool has_flag(std::string_view f) const;
};

struct PlanOptions {
    bool run_official_uninstaller = true;
    bool prefer_quiet = true;
    std::uint64_t quarantine_max_file_bytes = 64ull * 1024 * 1024;
};

struct Plan {
    SessionId session_id = 0;
    std::vector<PlanItem> items;
    nlohmann::json summary = nlohmann::json::object();
};

[[nodiscard]] Result<Plan> build_plan(db::Database& db, SessionId session_id, const PlanOptions& options);

[[nodiscard]] nlohmann::json to_json(const PlanItem& item);
[[nodiscard]] nlohmann::json to_json(const Plan& plan);
[[nodiscard]] Result<Plan> plan_from_json(const nlohmann::json& j);

// Config-like files are always archived regardless of size (settings users care about).
[[nodiscard]] bool is_config_file(std::wstring_view path);

}  // namespace unmark::uninstall

namespace unmark {
template <>
struct EnumNames<uninstall::PlanAction> {
    static constexpr std::array entries{
        std::pair{uninstall::PlanAction::run_uninstaller, std::string_view{"run_uninstaller"}},
        std::pair{uninstall::PlanAction::stop_service, std::string_view{"stop_service"}},
        std::pair{uninstall::PlanAction::delete_service, std::string_view{"delete_service"}},
        std::pair{uninstall::PlanAction::restart_explorer, std::string_view{"restart_explorer"}},
        std::pair{uninstall::PlanAction::delete_file, std::string_view{"delete_file"}},
        std::pair{uninstall::PlanAction::delete_directory, std::string_view{"delete_directory"}},
        std::pair{uninstall::PlanAction::remove_reparse_point, std::string_view{"remove_reparse_point"}},
        std::pair{uninstall::PlanAction::rename_back, std::string_view{"rename_back"}},
        std::pair{uninstall::PlanAction::delete_registry_key, std::string_view{"delete_registry_key"}},
        std::pair{uninstall::PlanAction::delete_registry_value, std::string_view{"delete_registry_value"}},
        std::pair{uninstall::PlanAction::restore_registry_value, std::string_view{"restore_registry_value"}},
        std::pair{uninstall::PlanAction::remove_path_tokens, std::string_view{"remove_path_tokens"}},
        std::pair{uninstall::PlanAction::delete_task, std::string_view{"delete_task"}},
        std::pair{uninstall::PlanAction::delete_firewall_rule, std::string_view{"delete_firewall_rule"}},
        std::pair{uninstall::PlanAction::remove_font, std::string_view{"remove_font"}},
        std::pair{uninstall::PlanAction::remove_certificate, std::string_view{"remove_certificate"}},
        std::pair{uninstall::PlanAction::remove_wmi_subscription, std::string_view{"remove_wmi_subscription"}},
        std::pair{uninstall::PlanAction::skip, std::string_view{"skip"}},
    };
};
template <>
struct EnumNames<uninstall::PlanCategory> {
    static constexpr std::array entries{
        std::pair{uninstall::PlanCategory::uninstaller, std::string_view{"uninstaller"}},
        std::pair{uninstall::PlanCategory::service, std::string_view{"service"}},
        std::pair{uninstall::PlanCategory::process, std::string_view{"process"}},
        std::pair{uninstall::PlanCategory::file, std::string_view{"file"}},
        std::pair{uninstall::PlanCategory::directory, std::string_view{"directory"}},
        std::pair{uninstall::PlanCategory::registry, std::string_view{"registry"}},
        std::pair{uninstall::PlanCategory::environment, std::string_view{"environment"}},
        std::pair{uninstall::PlanCategory::system, std::string_view{"system"}},
        std::pair{uninstall::PlanCategory::leftover, std::string_view{"leftover"}},
    };
};
}  // namespace unmark
