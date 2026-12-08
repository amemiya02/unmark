#include "unmark/uninstall/planner.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <map>
#include <set>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/persist/repositories.hpp"
#include "unmark/snapshot/registry_classifier.hpp"
#include "unmark/track/token_list.hpp"
#include "unmark/uninstall/official_uninstaller.hpp"
#include "unmark/uninstall/shared_components.hpp"

namespace unmark::uninstall {

namespace {

using nlohmann::json;

constexpr std::uint64_t k_plan_hash_limit = 512ull * 1024 * 1024;

json value_json(const RegistryValueData& v) { return {{"type", v.type}, {"data", str::base64_encode(v.data)}}; }

std::string u8(const std::wstring& s) { return str::to_utf8(s); }

std::size_t depth_of(std::wstring_view p) { return static_cast<std::size_t>(std::count(p.begin(), p.end(), L'\\')); }

bool is_environment_key(const RegistryArtifact& a) {
    if (a.hive == L"HKLM") {
        return str::iequals(a.subkey, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment");
    }
    const auto parts = str::split(std::wstring_view(a.subkey), L'\\');
    return a.hive == L"HKU" && parts.size() == 2 && str::iequals(parts[1], L"Environment");
}

void apply_provenance(PlanItem& item, const ArtifactProvenance& p) {
    item.confidence = p.confidence;
    if (p.excluded) {
        item.flags.push_back("low_confidence");
        item.requires_confirmation = true;
        item.default_selected = false;
        if (!p.exclusion_reason.empty()) {
            item.reason += (item.reason.empty() ? "" : "; ") + p.exclusion_reason;
        }
    } else if (p.confidence == Confidence::low) {
        item.flags.push_back("low_confidence");
        item.requires_confirmation = true;
        item.default_selected = false;
    }
}

}  // namespace

bool PlanItem::has_flag(std::string_view f) const {
    return std::find(flags.begin(), flags.end(), f) != flags.end();
}

bool is_config_file(std::wstring_view p) {
    static constexpr std::array<std::wstring_view, 16> k_ext{
        L".INI", L".CFG", L".CONF", L".CONFIG", L".JSON", L".XML", L".YAML", L".YML",
        L".TOML", L".PROPERTIES", L".REG", L".LIC", L".KEY", L".SETTINGS", L".PREFS", L".PLIST",
    };
    const auto ext = str::to_upper(path::extension(p));
    return std::find(k_ext.begin(), k_ext.end(), ext) != k_ext.end();
}

Result<Plan> build_plan(db::Database& db, SessionId session_id, const PlanOptions& options) {
    db::SessionRepository sessions(db);
    db::ArtifactRepository artifacts(db);
    UM_TRY_ASSIGN(const auto session, sessions.get(session_id));
    if (session.state == SessionState::tracking || session.state == SessionState::reconciling) {
        return fail(Errc::conflict, "the session is still being tracked");
    }
    UM_TRY_ASSIGN(const auto files, artifacts.files(session_id, true));
    UM_TRY_ASSIGN(const auto registry, artifacts.registry(session_id, true));
    UM_TRY_ASSIGN(const auto system, artifacts.system(session_id, true));

    Plan plan;
    plan.session_id = session_id;
    std::vector<PlanItem> stage1, stage2, system_items, registry_values, registry_keys, file_items, dir_items, info;

    // ---- Stage 1: the vendor uninstaller -------------------------------------------------
    if (options.run_official_uninstaller) {
        if (auto cmd = build_uninstall_command(session, options.prefer_quiet)) {
            PlanItem item;
            item.stage = 1;
            item.category = PlanCategory::uninstaller;
            item.action = PlanAction::run_uninstaller;
            item.target = cmd->command_line();
            item.reason = cmd->is_msi ? "Windows Installer uninstall" : "registered uninstall command";
            item.data = {{"executable", u8(cmd->executable)},
                         {"arguments", u8(cmd->arguments)},
                         {"msi", cmd->is_msi},
                         {"quiet", cmd->quiet}};
            stage1.push_back(std::move(item));
        } else {
            PlanItem item;
            item.stage = 1;
            item.category = PlanCategory::uninstaller;
            item.action = PlanAction::skip;
            item.target = session.display_name;
            item.reason = "no official uninstaller: " + cmd.error().message;
            item.default_selected = false;
            info.push_back(std::move(item));
        }
    }

    // ---- System objects ------------------------------------------------------------------
    bool shell_extension = false;
    for (const auto& s : system) {
        if (s.type == SystemArtifactType::shell_extension && s.op == OpType::created) {
            shell_extension = true;
        }
        if (s.op != OpType::created) {
            if (s.type == SystemArtifactType::service || s.type == SystemArtifactType::scheduled_task ||
                s.type == SystemArtifactType::firewall_rule) {
                PlanItem item;
                item.category = PlanCategory::system;
                item.action = PlanAction::skip;
                item.target = s.identifier;
                item.artifact_id = s.id;
                item.reason = std::string("pre-existing ") + std::string(enum_name(s.type)) + " was " +
                              std::string(enum_name(s.op)) + " by the installer; left as is";
                item.default_selected = false;
                info.push_back(std::move(item));
            }
            continue;
        }
        PlanItem item;
        item.category = PlanCategory::system;
        item.target = s.identifier;
        item.artifact_id = s.id;
        item.quarantine = true;
        const json after = s.after_json ? json::parse(*s.after_json, nullptr, false) : json::object();
        switch (s.type) {
            case SystemArtifactType::service: {
                PlanItem stop = item;
                stop.stage = 2;
                stop.category = PlanCategory::service;
                stop.action = PlanAction::stop_service;
                stop.quarantine = false;
                stop.reason = "stop the service before removal";
                stop.data = {{"name", u8(s.identifier)}};
                apply_provenance(stop, s.provenance);
                stage2.push_back(std::move(stop));
                item.action = PlanAction::delete_service;
                item.category = PlanCategory::service;
                item.data = {{"name", u8(s.identifier)}};
                item.reason = "service registered by the install";
                break;
            }
            case SystemArtifactType::scheduled_task:
                item.action = PlanAction::delete_task;
                item.data = {{"path", u8(s.identifier)}};
                item.reason = "scheduled task registered by the install";
                break;
            case SystemArtifactType::firewall_rule:
                item.action = PlanAction::delete_firewall_rule;
                item.data = {{"identifier", u8(s.identifier)}, {"state", after}};
                item.reason = "firewall rule added by the install";
                break;
            case SystemArtifactType::root_certificate:
                item.action = PlanAction::remove_certificate;
                item.data = {{"identifier", u8(s.identifier)}};
                item.reason = "certificate added to a trust store by the install";
                break;
            case SystemArtifactType::wmi_subscription:
                item.action = PlanAction::remove_wmi_subscription;
                item.data = {{"relpath", u8(s.identifier)}};
                item.reason = "WMI permanent event subscription added by the install";
                break;
            case SystemArtifactType::font: {
                item.action = PlanAction::remove_font;
                item.quarantine = false;  // the font file and registry value have their own items
                std::string file;
                if (after.contains("file") && after["file"].is_object()) file = after["file"].value("display", "");
                item.data = {{"file", file}};
                item.reason = "unload the font before its file is removed";
                break;
            }
            default:
                continue;  // COM, ProgIDs, associations, uninstall/startup entries: registry items
        }
        item.stage = 3;
        apply_provenance(item, s.provenance);
        system_items.push_back(std::move(item));
    }
    if (shell_extension) {
        PlanItem item;
        item.stage = 2;
        item.category = PlanCategory::process;
        item.action = PlanAction::restart_explorer;
        item.target = L"explorer.exe";
        item.reason = "a shell extension was installed; Explorer is restarted only if it holds the files";
        stage2.push_back(std::move(item));
    }

    // ---- Registry ------------------------------------------------------------------------
    std::set<std::wstring> created_keys;
    for (const auto& r : registry) {
        if (r.kind == RegistryArtifactKind::key && r.op == OpType::created) {
            created_keys.insert(regpath::key(r.full_key_path()));
        }
    }
    auto under_created_key = [&](const std::wstring& key_upper, bool include_self) {
        std::wstring_view cur = key_upper;
        if (!include_self) cur = path::parent(cur);
        while (!cur.empty()) {
            if (created_keys.contains(std::wstring(cur))) return true;
            cur = path::parent(cur);
        }
        return false;
    };
    for (const auto& r : registry) {
        const auto key_path = r.full_key_path();
        const auto key_upper = regpath::key(key_path);
        PlanItem item;
        item.stage = 3;
        item.category = PlanCategory::registry;
        item.artifact_id = r.id;
        item.quarantine = true;
        if (r.kind == RegistryArtifactKind::key) {
            if (r.op != OpType::created || under_created_key(key_upper, false)) {
                continue;  // only topmost created keys get an item (the subtree goes with it)
            }
            item.action = PlanAction::delete_registry_key;
            item.target = key_path;
            item.reason = "registry key created by the install";
            item.data = {{"key", u8(key_path)}};
            apply_provenance(item, r.provenance);
            registry_keys.push_back(std::move(item));
            continue;
        }
        if (under_created_key(key_upper, true)) {
            continue;  // removed with its created key
        }
        const auto value = r.value_name.value_or(L"");
        item.target = key_path + L"\\" + (value.empty() ? L"(default)" : value);
        item.data = {{"key", u8(key_path)}, {"value", u8(value)}};
        if (r.op == OpType::created) {
            item.action = PlanAction::delete_registry_value;
            item.reason = "registry value created by the install";
            if (r.after) item.data["after"] = value_json(*r.after);
        } else if (r.op == OpType::modified) {
            const bool token_list = is_environment_key(r) && track::is_path_list_variable(value) && r.before &&
                                    r.after && snapshot::value_as_string(*r.before) &&
                                    snapshot::value_as_string(*r.after);
            if (token_list) {
                item.category = PlanCategory::environment;
                item.action = PlanAction::remove_path_tokens;
                item.reason = "remove only the entries the install added to " + u8(value);
                item.data["before"] = u8(*snapshot::value_as_string(*r.before));
                item.data["after"] = u8(*snapshot::value_as_string(*r.after));
                item.data["type"] = r.after->type;
            } else {
                item.action = PlanAction::restore_registry_value;
                item.reason = "restore the exact value that existed before the install";
                if (r.before) item.data["before"] = value_json(*r.before);
                if (r.after) item.data["after"] = value_json(*r.after);
                if (is_environment_key(r)) item.category = PlanCategory::environment;
            }
        } else {
            item.action = PlanAction::restore_registry_value;
            item.reason = "the install deleted this value; restoring re-creates it";
            if (r.before) item.data["before"] = value_json(*r.before);
            item.flags.push_back("pre_existing");
            item.requires_confirmation = true;
            item.default_selected = false;
        }
        apply_provenance(item, r.provenance);
        registry_values.push_back(std::move(item));
    }

    // ---- Files and directories -----------------------------------------------------------
    std::set<std::wstring> deleted_with_file;  // files whose streams go with them
    for (const auto& f : files) {
        if (f.op == OpType::created && f.stream_name.empty() && !f.is_directory) {
            deleted_with_file.insert(path::key(f.path));
        }
    }
    std::uint64_t quarantine_bytes = 0;
    for (const auto& f : files) {
        const std::wstring target = f.stream_name.empty() ? f.path : f.path + L":" + f.stream_name;
        PlanItem item;
        item.stage = 3;
        item.target = target;
        item.artifact_id = f.id;
        if (f.op != OpType::created) {
            item.category = f.is_directory ? PlanCategory::directory : PlanCategory::file;
            item.action = PlanAction::skip;
            item.flags.push_back("pre_existing");
            item.reason = f.op == OpType::modified
                              ? "pre-existing file modified by the install; its original content is unknown"
                              : "pre-existing file deleted by the install";
            item.default_selected = false;
            info.push_back(std::move(item));
            continue;
        }
        if (f.is_directory) {
            item.category = PlanCategory::directory;
            if (is_protected_directory(f.path)) {
                item.action = PlanAction::skip;
                item.flags.push_back("shared_component");
                item.reason = "protected system folder";
                item.default_selected = false;
                info.push_back(std::move(item));
                continue;
            }
            item.action = f.is_reparse_point ? PlanAction::remove_reparse_point : PlanAction::delete_directory;
            item.reason = f.is_reparse_point ? "link created by the install (its target is never touched)"
                                             : "directory created by the install (removed only when empty)";
            item.quarantine = f.is_reparse_point;
            item.data = {{"path", u8(f.path)}};
            if (f.is_reparse_point) {
                item.flags.push_back("reparse_point");
                // Execution removes the link only while it still is this link.
                if (const auto st = fs::query_file_state(f.path); st && st->exists && st->reparse) {
                    item.data["reparse"] = {{"tag", st->reparse->tag},
                                            {"substituteName", u8(st->reparse->substitute_name)}};
                }
            }
            apply_provenance(item, f.provenance);
            dir_items.push_back(std::move(item));
            continue;
        }
        if (!f.stream_name.empty() && deleted_with_file.contains(path::key(f.path))) {
            continue;  // the stream is removed together with its new file
        }
        item.category = PlanCategory::file;
        item.data = {{"path", u8(f.path)}, {"stream", u8(f.stream_name)}};
        if (f.post_install_sha256) item.data["sha256"] = *f.post_install_sha256;
        if (f.post_install_size) item.data["size"] = *f.post_install_size;
        if (f.post_install_mtime) item.data["mtime"] = *f.post_install_mtime;

        if (is_shared_runtime_path(f.path)) {
            item.action = PlanAction::skip;
            item.flags.push_back("shared_component");
            item.reason = "shared runtime component; never removed";
            item.default_selected = false;
            info.push_back(std::move(item));
            continue;
        }
        if (const auto refs = shared_dll_refcount(f.path); refs && *refs > 1) {
            item.action = PlanAction::skip;
            item.flags.push_back("shared_component");
            item.reason = "referenced by other products (SharedDLLs count " + std::to_string(*refs) + ")";
            item.default_selected = false;
            info.push_back(std::move(item));
            continue;
        }

        fs::QueryOptions q;
        q.compute_hash = f.post_install_sha256.has_value();
        q.max_hash_bytes = k_plan_hash_limit;
        const auto current = fs::query_file_state(target, q);
        if (current && !current->exists) {
            item.action = PlanAction::skip;
            item.flags.push_back("missing");
            item.reason = "already removed";
            item.default_selected = false;
            info.push_back(std::move(item));
            continue;
        }
        if (current && current->exists) {
            // What the user reviews: execution re-checks the live object against this.
            json seen = {{"size", current->size}, {"mtime", current->last_write_time}, {"fileId", current->file_id}};
            if (current->sha256) seen["sha256"] = *current->sha256;
            item.data["planned"] = std::move(seen);
        }
        const bool reparse = f.is_reparse_point || (current && current->is_reparse_point);
        if (reparse) {
            item.action = PlanAction::remove_reparse_point;
            item.flags.push_back("reparse_point");
            item.reason = "link created by the install (its target is never touched)";
            item.quarantine = true;
            if (current && current->reparse) {
                item.data["reparse"] = {{"tag", current->reparse->tag},
                                        {"substituteName", u8(current->reparse->substitute_name)}};
            }
        } else if (f.renamed_from) {
            item.action = PlanAction::rename_back;
            item.flags.push_back("pre_existing");
            item.reason = "pre-existing content was moved here by the install";
            if (f.renamed_origin_modified) {
                item.flags.push_back("modified_since_install");
                item.reason += " after being rewritten";
            }
            item.data["renamedFrom"] = u8(*f.renamed_from);
            item.requires_confirmation = true;
            item.default_selected = false;
        } else {
            item.action = PlanAction::delete_file;
            item.reason = "file created by the install";
        }
        bool modified = false;
        if (current) {
            if (current->sha256 && f.post_install_sha256) {
                modified = *current->sha256 != *f.post_install_sha256;
            } else if (f.post_install_size && f.post_install_mtime) {
                modified = current->size != *f.post_install_size || current->last_write_time != *f.post_install_mtime;
            } else if (current->exists && item.action == PlanAction::delete_file) {
                // Nothing recorded to compare with: it cannot be shown to be the installed file.
                item.flags.push_back("unverifiable");
                item.reason += " (no post-install state to compare with)";
                item.requires_confirmation = true;
                item.default_selected = false;
            }
        } else {
            item.flags.push_back("locked");
            item.reason += " (could not be inspected: " + current.error().message + ")";
        }
        if (modified) {
            // No Silent Destruction: changed since the install = user data or a self-update.
            item.flags.push_back("modified_since_install");
            item.flags.push_back("user_data");
            item.requires_confirmation = true;
            item.default_selected = false;
        }
        const std::uint64_t size = current && current->exists ? current->size : f.post_install_size.value_or(0);
        if (item.action != PlanAction::remove_reparse_point) {
            if (size <= options.quarantine_max_file_bytes || is_config_file(f.path) || modified) {
                item.quarantine = size <= options.quarantine_max_file_bytes;
                if (!item.quarantine) {
                    item.flags.push_back("too_large_to_quarantine");
                    item.requires_confirmation = true;  // modified/config and not restorable
                    item.default_selected = false;
                } else {
                    quarantine_bytes += size;
                }
            } else {
                // Quarantine first: what cannot be archived is never deleted by default.
                item.flags.push_back("too_large_to_quarantine");
                item.requires_confirmation = true;
                item.default_selected = false;
            }
        }
        apply_provenance(item, f.provenance);
        file_items.push_back(std::move(item));
    }

    // Deepest first so children go before their parents.
    auto deepest_first = [](const PlanItem& a, const PlanItem& b) {
        const auto da = depth_of(a.target), db2 = depth_of(b.target);
        return da != db2 ? da > db2 : a.target < b.target;
    };
    std::sort(registry_keys.begin(), registry_keys.end(), deepest_first);
    std::sort(file_items.begin(), file_items.end(), deepest_first);
    std::sort(dir_items.begin(), dir_items.end(), deepest_first);

    for (auto* group : {&stage1, &stage2, &system_items, &registry_values, &registry_keys, &file_items, &dir_items,
                        &info}) {
        for (auto& item : *group) {
            plan.items.push_back(std::move(item));
        }
    }
    int id = 1;
    json by_stage = json::object();
    int confirmations = 0;
    for (auto& item : plan.items) {
        item.id = id++;
        const auto stage_key = std::to_string(item.stage);
        by_stage[stage_key] = by_stage.value(stage_key, 0) + 1;
        confirmations += item.requires_confirmation ? 1 : 0;
    }
    plan.summary = {{"total", plan.items.size()},
                    {"requiresConfirmation", confirmations},
                    {"byStage", by_stage},
                    {"estimatedQuarantineBytes", quarantine_bytes}};
    return plan;
}

json to_json(const PlanItem& i) {
    json j = {{"itemId", i.id},
              {"stage", i.stage},
              {"category", enum_name(i.category)},
              {"action", enum_name(i.action)},
              {"target", str::to_utf8(i.target)},
              {"reason", i.reason},
              {"flags", i.flags},
              {"requiresConfirmation", i.requires_confirmation},
              {"defaultSelected", i.default_selected},
              {"quarantine", i.quarantine},
              {"confidence", enum_name(i.confidence)},
              {"data", i.data}};
    j["artifactId"] = i.artifact_id ? json(*i.artifact_id) : json(nullptr);
    return j;
}

json to_json(const Plan& p) {
    json items = json::array();
    for (const auto& i : p.items) items.push_back(to_json(i));
    return {{"sessionId", p.session_id}, {"items", std::move(items)}, {"summary", p.summary}};
}

Result<Plan> plan_from_json(const json& j) {
    if (!j.is_object() || !j.contains("items") || !j["items"].is_array()) {
        return fail(Errc::parse_error, "malformed plan");
    }
    Plan p;
    p.session_id = j.value("sessionId", SessionId{0});
    p.summary = j.value("summary", json::object());
    for (const auto& e : j["items"]) {
        PlanItem i;
        i.id = e.value("itemId", 0);
        i.stage = e.value("stage", 3);
        const auto cat = enum_parse<PlanCategory>(e.value("category", std::string{}));
        const auto act = enum_parse<PlanAction>(e.value("action", std::string{}));
        if (!cat || !act || i.id <= 0) {
            return fail(Errc::parse_error, "malformed plan item");
        }
        i.category = *cat;
        i.action = *act;
        i.target = str::to_wide(e.value("target", std::string{}));
        if (e.contains("artifactId") && e["artifactId"].is_number_integer()) i.artifact_id = e["artifactId"].get<std::int64_t>();
        i.reason = e.value("reason", std::string{});
        i.flags = e.value("flags", std::vector<std::string>{});
        i.requires_confirmation = e.value("requiresConfirmation", false);
        i.default_selected = e.value("defaultSelected", true);
        i.quarantine = e.value("quarantine", false);
        i.confidence = enum_parse<Confidence>(e.value("confidence", std::string("high"))).value_or(Confidence::low);
        i.data = e.value("data", json::object());
        p.items.push_back(std::move(i));
    }
    return p;
}

}  // namespace unmark::uninstall
