#include "unmark/uninstall/pipeline.hpp"

#include <windows.h>

#include <algorithm>
#include <format>
#include <iterator>
#include <map>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/snapshot/registry_classifier.hpp"
#include "unmark/snapshot/registry_snapshot.hpp"
#include "unmark/track/token_list.hpp"
#include "unmark/uninstall/official_uninstaller.hpp"
#include "unmark/uninstall/registry_ops.hpp"
#include "unmark/uninstall/safe_delete.hpp"
#include "unmark/uninstall/shared_components.hpp"
#include "unmark/uninstall/system_ops.hpp"
#include "unmark/vault/registry_archive.hpp"

namespace unmark::uninstall {

namespace {

using nlohmann::json;

constexpr DWORD k_share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr int k_max_tree_depth = 256;

std::string u8(const std::wstring& s) { return str::to_utf8(s); }
std::wstring w(const json& j, const char* key) { return str::to_wide(j.value(key, std::string{})); }
std::string dump(const json& j) { return j.dump(-1, ' ', false, json::error_handler_t::replace); }

std::optional<RegistryValueData> value_from(const json& j) {
    if (!j.is_object() || !j.contains("type") || !j.contains("data")) return std::nullopt;
    auto data = str::base64_decode(j["data"].get<std::string>());
    if (!data) return std::nullopt;
    return RegistryValueData{j["type"].get<std::uint32_t>(), std::move(*data)};
}
json value_json(const RegistryValueData& v) { return {{"type", v.type}, {"data", str::base64_encode(v.data)}}; }

ItemResult ok(int id, std::string msg, std::optional<std::int64_t> q = std::nullopt) {
    return ItemResult{id, "success", std::move(msg), q};
}
ItemResult skipped(int id, std::string msg) { return ItemResult{id, "skipped", std::move(msg), std::nullopt}; }
ItemResult failed(int id, std::string msg, std::optional<std::int64_t> q = std::nullopt) {
    return ItemResult{id, "failure", std::move(msg), q};
}

json to_json(const ItemResult& r) {
    json j = {{"itemId", r.item_id}, {"outcome", r.outcome}, {"message", r.message}};
    j["quarantineEntryId"] = r.quarantine_entry_id ? json(*r.quarantine_entry_id) : json(nullptr);
    return j;
}

db::AuditOutcome audit_outcome(const std::string& outcome) {
    if (outcome == "success" || outcome == "scheduled_reboot") return db::AuditOutcome::success;
    if (outcome == "skipped") return db::AuditOutcome::skipped;
    return db::AuditOutcome::failure;
}

std::wstring font_path(const std::wstring& file) {
    if (file.empty() || path::is_absolute(file)) return file;
    wchar_t windows[MAX_PATH] = {};
    ::GetWindowsDirectoryW(windows, MAX_PATH);
    return std::wstring(windows) + L"\\Fonts\\" + file;
}

// The object a file plan item acts on, normalized identically for stage 2 lock detection,
// the user's skip list and execution.
std::wstring item_target(const PlanItem& item) {
    const auto& d = item.data;
    const auto file = path::normalize(w(d, "path").empty() ? item.target : w(d, "path"));
    const auto stream = w(d, "stream");
    return stream.empty() ? file : file + L":" + stream;
}

bool in_use(const Error& e) { return e.is_win32(ERROR_SHARING_VIOLATION) || e.is_win32(ERROR_LOCK_VIOLATION); }

std::string refusal(const Error& e) {
    return (e.code == Errc::precondition_failed ? "refused: " : "cannot open: ") + e.message;
}

// One handle for check, archive and delete. Everyone else is denied write and delete access
// while it is open, so the object verified is the object archived and then deleted.
struct Opened {
    wil::unique_hfile handle;
    bool deletable = false;  // opened with DELETE
    bool readable = false;   // FILE_READ_DATA with writers denied
};

Result<Opened> open_for_removal(const std::wstring& target) {
    constexpr DWORD read = FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
    auto h = fs::open_verified(target, DELETE | read, FILE_SHARE_READ, FILE_FLAG_SEQUENTIAL_SCAN);
    if (h) return Opened{std::move(*h), true, true};
    if (!in_use(h.error())) return std::unexpected(h.error());
    // Held open without delete sharing: it can only go at reboot, but is still read with
    // writers denied.
    h = fs::open_verified(target, read, FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_FLAG_SEQUENTIAL_SCAN);
    if (h) return Opened{std::move(*h), false, true};
    if (!in_use(h.error())) return std::unexpected(h.error());
    // A writer holds it: attribute-only access is not subject to sharing.
    UM_TRY_ASSIGN(auto attr, fs::open_verified(target, FILE_READ_ATTRIBUTES | SYNCHRONIZE, k_share_all));
    return Opened{std::move(attr), false, false};
}

struct Observed {
    std::uint64_t size = 0;
    FileTime mtime = 0;
    std::optional<std::string> sha256;
};

Result<Observed> observe(HANDLE h, bool hash, std::uint64_t max_hash_bytes) {
    FILE_STANDARD_INFO standard{};
    FILE_BASIC_INFO basic{};
    if (!::GetFileInformationByHandleEx(h, FileStandardInfo, &standard, sizeof(standard)) ||
        !::GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic))) {
        return fail_win32("query file state");
    }
    Observed o;
    o.size = static_cast<std::uint64_t>(standard.EndOfFile.QuadPart);
    o.mtime = basic.LastWriteTime.QuadPart;
    if (hash && o.size <= max_hash_bytes) {
        UM_TRY_ASSIGN(o.sha256, fs::sha256_handle(h));
    }
    return o;
}

enum class Match : std::uint8_t { same, differ, unknown };

// Compares the live state with a reference ({sha256?, size?, mtime?}): by hash when both
// sides have one, else by size + last-write time, else unknown.
Match compare_to(const Observed& cur, const json& ref) {
    if (!ref.is_object()) return Match::unknown;
    if (cur.sha256 && ref.contains("sha256") && ref["sha256"].is_string()) {
        return *cur.sha256 == ref["sha256"].get<std::string>() ? Match::same : Match::differ;
    }
    if (ref.contains("size") && ref["size"].is_number_integer() && ref.contains("mtime") &&
        ref["mtime"].is_number_integer()) {
        return cur.size == ref["size"].get<std::uint64_t>() && cur.mtime == ref["mtime"].get<FileTime>()
                   ? Match::same
                   : Match::differ;
    }
    return Match::unknown;
}

bool wants_hash(const json& d) {
    return d.contains("sha256") || (d.contains("planned") && d["planned"].is_object() && d["planned"].contains("sha256"));
}

// Atomic planned -> running transition: of two concurrent executions only one wins.
Status claim_run(db::Database& db, RunId id, FileTime started_at) {
    std::scoped_lock lock(db.mutex());
    UM_TRY_ASSIGN(auto q, db.prepare("UPDATE uninstall_runs SET state = ?1, current_stage = 1, started_at = ?2 "
                                     "WHERE id = ?3 AND state = ?4"));
    UM_TRY(q.bind_all(enum_name(db::RunState::running), started_at, id, enum_name(db::RunState::planned)));
    UM_TRY(q.exec());
    if (db.changes() != 1) {
        return fail(Errc::conflict, "the uninstall run was already executed");
    }
    return {};
}

// The first path component of `key` below `root_key` (both keys, root strictly above).
std::wstring_view first_below(std::wstring_view key, std::wstring_view root_key) {
    auto rest = key.substr(root_key.size());
    while (!rest.empty() && rest.front() == L'\\') rest.remove_prefix(1);
    return rest.substr(0, rest.find(L'\\'));
}

std::optional<std::string> refuse_file_finding(const std::wstring& p, const std::vector<std::wstring>& root_keys,
                                               const track::NoiseFilter& noise) {
    if (!path::is_absolute(p) || path::is_drive_root(p)) return "not an absolute path below a leftover location";
    const auto key = path::key(p);
    const auto root = std::find_if(root_keys.begin(), root_keys.end(),
                                   [&](const std::wstring& r) { return path::is_under(key, r, false); });
    if (root == root_keys.end()) return "outside the leftover locations";
    if (is_protected_directory(p) || is_shared_runtime_path(p)) return "a protected or shared location";
    if (is_generic_container_name(first_below(key, *root))) return "a folder shared by many products";
    if (noise.evaluate_file(p).excluded) return "excluded by the noise rules";
    return std::nullopt;
}

std::optional<std::string> refuse_registry_finding(const std::wstring& key_path,
                                                   const std::vector<std::wstring>& root_keys) {
    const auto key = regpath::key(key_path);
    const auto root = std::find_if(root_keys.begin(), root_keys.end(),
                                   [&](const std::wstring& r) { return path::is_under(key, r, false); });
    if (root == root_keys.end()) return "outside the leftover registry locations";
    if (is_protected_registry_key(key_path)) return "a protected registry key";
    const auto first = first_below(key, *root);
    if (is_shared_registry_container(first) || is_generic_container_name(first)) return "a shared registry key";
    return std::nullopt;
}

// What phase 1 of a leftover tree removal archived, by file id.
struct ArchivedFile {
    std::uint64_t size = 0;
    LONGLONG last_write = 0;
    LONGLONG change = 0;
    std::set<std::wstring> streams;
};

bool same_as_archived(HANDLE h, const ArchivedFile& a) {
    FILE_STANDARD_INFO standard{};
    FILE_BASIC_INFO basic{};
    if (!::GetFileInformationByHandleEx(h, FileStandardInfo, &standard, sizeof(standard)) ||
        !::GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic))) {
        return false;
    }
    if (static_cast<std::uint64_t>(standard.EndOfFile.QuadPart) != a.size || basic.LastWriteTime.QuadPart != a.last_write ||
        basic.ChangeTime.QuadPart != a.change) {
        return false;
    }
    const auto streams = fs::list_streams_handle(h);
    return streams && std::all_of(streams->begin(), streams->end(),
                                  [&](const std::wstring& s) { return a.streams.contains(str::to_upper(s)); });
}

bool is_stream_entry(const db::QuarantineEntry& e) {
    return e.kind == db::QuarantineKind::file && path::split_stream(e.original_identifier).stream.has_value();
}
std::wstring base_key(const db::QuarantineEntry& e) {
    return path::normalized_key(path::split_stream(e.original_identifier).file);
}

// Keeps the order, except that a stream entry whose base file has an entry later in the
// list moves right behind that entry.
std::vector<db::QuarantineEntry> base_files_before_streams(std::vector<db::QuarantineEntry> entries) {
    std::set<std::wstring> pending_bases;
    for (const auto& e : entries) {
        if (e.kind == db::QuarantineKind::file && !is_stream_entry(e)) pending_bases.insert(base_key(e));
    }
    std::map<std::wstring, std::vector<db::QuarantineEntry>> deferred;
    std::vector<db::QuarantineEntry> out;
    out.reserve(entries.size());
    for (auto& e : entries) {
        if (e.kind != db::QuarantineKind::file) {
            out.push_back(std::move(e));
            continue;
        }
        const bool stream = is_stream_entry(e);
        auto key = base_key(e);
        if (stream && pending_bases.contains(key)) {
            deferred[key].push_back(std::move(e));
            continue;
        }
        out.push_back(std::move(e));
        if (!stream && pending_bases.erase(key) != 0) {
            if (const auto it = deferred.find(key); it != deferred.end()) {
                std::move(it->second.begin(), it->second.end(), std::back_inserter(out));
                deferred.erase(it);
            }
        }
    }
    return out;
}

}  // namespace

struct UninstallPipeline::RunContext {
    db::UninstallRun run;
    InstallSession session;
    const ExecuteOptions* options = nullptr;
    const PipelineCallbacks* callbacks = nullptr;
    const std::atomic<bool>* cancel = nullptr;
    std::set<int> confirmed;
    std::vector<std::pair<std::wstring, int>> reboot_paths;  // stage 4 queue: (path, item id)
    std::set<std::wstring> locked_skip;       // keys of item_target() paths the user chose to skip
    std::set<int> unarchived;  // items that changed something no quarantine entry can restore
    bool reboot_required = false;
};

UninstallPipeline::UninstallPipeline(db::Database& db, vault::Vault& vault,
                                     std::shared_ptr<const track::NoiseFilter> noise, std::string actor_sid)
    : db_(db), vault_(vault), noise_(std::move(noise)), actor_sid_(std::move(actor_sid)) {}

void UninstallPipeline::audit(RunContext& ctx, int stage, const std::string& action, const std::wstring& target,
                              db::AuditOutcome outcome, const json& detail) {
    db::AuditLog log(db_);
    db::AuditEntry e;
    e.session_id = ctx.session.id;
    e.run_id = ctx.run.id;
    e.stage = stage;
    e.actor_sid = actor_sid_;
    e.action = action;
    e.target = u8(target);
    e.outcome = outcome;
    e.detail_json = dump(detail);
    (void)log.append(std::move(e));
}

Result<db::QuarantineEntry> UninstallPipeline::archive_bytes(RunContext& ctx, std::span<const std::byte> payload,
                                                             db::QuarantineKind kind, const std::wstring& identifier,
                                                             json metadata) {
    vault::StoreOptions o;
    o.kind = kind;
    o.original_identifier = identifier;
    o.session_id = ctx.session.id;
    o.run_id = ctx.run.id;
    o.metadata = std::move(metadata);
    return vault_.store_bytes(payload, std::move(o));
}

Result<db::UninstallRun> UninstallPipeline::create_plan(SessionId session_id, const PlanOptions& options) {
    UM_TRY_ASSIGN(const auto plan, build_plan(db_, session_id, options));
    db::UninstallRun run;
    run.session_id = session_id;
    run.state = db::RunState::planned;
    run.plan_json = dump(to_json(plan));
    run.requested_by_sid = actor_sid_;
    db::RunRepository runs(db_);
    UM_TRY(runs.insert(run).transform([](RunId) {}));
    return run;
}

ItemResult UninstallPipeline::execute_file_item(RunContext& ctx, const PlanItem& item) {
    const auto& d = item.data;
    const bool confirmed = ctx.confirmed.contains(item.id);
    const bool link_item = item.action == PlanAction::remove_reparse_point;
    const auto target = item_target(item);
    if (ctx.locked_skip.contains(path::key(target))) {
        return skipped(item.id, "locked by a running application (skipped by the user)");
    }
    auto opened = open_for_removal(target);
    if (!opened) {
        if (opened.error().code == Errc::not_found) return ok(item.id, "already removed");
        return failed(item.id, refusal(opened.error()));
    }
    const HANDLE h = opened->handle.get();
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag))) {
        return failed(item.id, "cannot inspect: " + Error::last_win32("query").message);
    }
    const bool is_link = (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if (link_item) {
        if (!is_link) return skipped(item.id, "no longer a link; not deleted");
        // Only the link that was planned: same tag, same target.
        if (d.contains("reparse") && d["reparse"].is_object()) {
            const auto rp = fs::read_reparse_data(h);
            if (!rp) return failed(item.id, "cannot read the link: " + rp.error().message);
            if (rp->tag != d["reparse"].value("tag", 0u) ||
                !str::iequals(rp->substitute_name, w(d["reparse"], "substituteName"))) {
                return skipped(item.id, "the link was changed since the plan was made; not deleted");
            }
        }
    } else {
        if (is_link) return skipped(item.id, "replaced by a link since the plan was made; not deleted");
        if ((tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return skipped(item.id, "replaced by a directory since the plan was made; not deleted");
        }
        // No Silent Destruction, re-checked through the handle that will delete.
        const auto cur = observe(h, wants_hash(d) && opened->readable, ctx.options->max_hash_bytes);
        if (!cur) return failed(item.id, "cannot inspect: " + cur.error().message);
        if (item.has_flag("modified_since_install") || item.has_flag("unverifiable")) {
            // The confirmation covers the state the user reviewed, nothing newer.
            if (!confirmed) return skipped(item.id, "modified since the install; confirm to delete");
            if (compare_to(*cur, d.value("planned", json())) != Match::same) {
                return skipped(item.id, "changed again after the plan was reviewed; not deleted");
            }
        } else {
            // Unmodified at planning: a later change is never covered by a confirmation.
            const auto m = compare_to(*cur, d);
            if (m == Match::differ) {
                return skipped(item.id, "modified since the plan was made; not deleted (plan again to review it)");
            }
            if (m == Match::unknown && !confirmed) {
                return skipped(item.id, "cannot be compared with its post-install state; confirm to delete");
            }
        }
        if (!item.quarantine && !confirmed) {
            return skipped(item.id, "too large to archive; confirm to delete it without a backup");
        }
    }
    std::optional<std::int64_t> qid;
    if (item.quarantine || is_link) {
        if (!opened->readable) {
            return failed(item.id, "in use by a writing process; it cannot be archived consistently, so it is kept");
        }
        vault::StoreOptions o;
        o.kind = db::QuarantineKind::file;
        o.original_identifier = target;
        o.session_id = ctx.session.id;
        o.run_id = ctx.run.id;
        o.metadata = {{"itemId", item.id}};
        auto entry = vault_.store_handle(h, target, std::move(o));
        if (!entry) {
            // Transactional quarantine: nothing is deleted that could not be archived.
            return failed(item.id, "could not archive before deletion: " + entry.error().message);
        }
        qid = entry->id;
    }
    if (opened->deletable) {
        const auto r = delete_open_object(h);
        if (r.ok()) {
            if (!qid) ctx.unarchived.insert(item.id);  // confirmed without a backup
            return ok(item.id, is_link ? "link removed (target untouched)" : "deleted", qid);
        }
        if (r.outcome != DeleteOutcome::locked && r.outcome != DeleteOutcome::access_denied) {
            return failed(item.id, r.message, qid);
        }
    }
    // In use. Session Manager deletes by name at boot, so links are never queued.
    if (is_link) return failed(item.id, "the link is in use; links are not scheduled for deletion at reboot", qid);
    if (!ctx.options->allow_reboot_cleanup) return failed(item.id, "in use by another process", qid);
    ctx.reboot_paths.emplace_back(target, item.id);
    if (!qid) ctx.unarchived.insert(item.id);
    return ItemResult{item.id, "scheduled_reboot", "in use; scheduled for deletion at reboot", qid};
}

ItemResult UninstallPipeline::execute_rename_back(RunContext& ctx, const PlanItem& item) {
    const auto& d = item.data;
    const auto from = path::normalize(w(d, "path").empty() ? item.target : w(d, "path"));
    const auto to = path::normalize(w(d, "renamedFrom"));
    const std::wstring to_parent(path::parent(to));
    const std::wstring to_leaf(path::filename(to));
    if (!path::is_absolute(from) || !path::is_absolute(to) || to_parent.empty() || to_leaf.empty()) {
        return failed(item.id, "malformed rename item");
    }
    // The content to move back, held with writers and deleters denied.
    auto src = fs::open_verified(from, DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ,
                                 FILE_FLAG_SEQUENTIAL_SCAN);
    if (!src) {
        if (src.error().code == Errc::not_found) return skipped(item.id, "the moved content no longer exists");
        return failed(item.id, refusal(src.error()));
    }
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(src->get(), FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        return skipped(item.id, "no longer the file the plan reviewed; not moved");
    }
    // It must be the object the plan reviewed: same file id, else same content.
    const json planned = d.value("planned", json::object());
    Match identity = Match::unknown;
    if (planned.contains("fileId") && planned["fileId"].is_string() && !planned["fileId"].get<std::string>().empty()) {
        identity = fs::file_id_of(src->get()) == planned["fileId"].get<std::string>() ? Match::same : Match::differ;
    } else {
        const auto cur = observe(src->get(), wants_hash(d), ctx.options->max_hash_bytes);
        if (!cur) return failed(item.id, "cannot inspect: " + cur.error().message);
        identity = compare_to(*cur, planned);
        if (identity == Match::unknown) identity = compare_to(*cur, d);
    }
    if (identity == Match::differ) return skipped(item.id, "replaced since the plan was made; not moved");
    if (identity == Match::unknown) return skipped(item.id, "cannot be verified against the plan; not moved");
    // The destination folder is opened from the volume root without crossing any link; the
    // rename is relative to that handle.
    auto dir = fs::open_directory_chain(to_parent, false);
    if (!dir) return failed(item.id, "the original folder cannot be used safely: " + dir.error().message);
    auto occupant = fs::open_relative(dir->get(), to_leaf, FILE_READ_ATTRIBUTES, k_share_all, fs::Disposition::open);
    if (occupant) return skipped(item.id, "the original location is occupied again");
    if (occupant.error().code != Errc::not_found) {
        return failed(item.id, "cannot inspect the original location: " + occupant.error().message);
    }
    if (auto st = fs::rename_relative(src->get(), dir->get(), to_leaf, false); !st) {
        if (st.error().code == Errc::already_exists) return skipped(item.id, "the original location is occupied again");
        return failed(item.id, st.error().message);
    }
    ctx.unarchived.insert(item.id);  // a restore does not move it again
    return ok(item.id, "moved back to " + u8(to));
}

ItemResult UninstallPipeline::execute_item(RunContext& ctx, const PlanItem& item) {
    const auto& d = item.data;
    const bool confirmed = ctx.confirmed.contains(item.id);
    switch (item.action) {
        case PlanAction::delete_file:
        case PlanAction::remove_reparse_point:
            return execute_file_item(ctx, item);
        case PlanAction::delete_directory: {
            const auto dir = path::normalize(w(d, "path").empty() ? item.target : w(d, "path"));
            if (const auto st = fs::query_file_state(dir, fs::QueryOptions{false, 0, false, true});
                st && st->exists && st->is_reparse_point) {
                return skipped(item.id, "replaced by a link since the plan was made; not deleted");
            }
            const auto r = delete_object(dir);
            if (r.ok()) return ok(item.id, "removed");
            if (r.outcome == DeleteOutcome::not_empty) {
                // Children still pending a reboot delete: the directory follows them.
                const auto key = path::key(dir);
                const bool pending = std::any_of(ctx.reboot_paths.begin(), ctx.reboot_paths.end(), [&](const auto& p) {
                    return path::is_under(path::key(p.first), key);
                });
                if (pending && ctx.options->allow_reboot_cleanup) {
                    ctx.reboot_paths.emplace_back(dir, item.id);
                    return ItemResult{item.id, "scheduled_reboot", "removed at reboot after its contents", std::nullopt};
                }
                return skipped(item.id, "contains files that were not created by the install; kept");
            }
            if (r.outcome == DeleteOutcome::locked && ctx.options->allow_reboot_cleanup) {
                ctx.reboot_paths.emplace_back(dir, item.id);
                return ItemResult{item.id, "scheduled_reboot", "in use; scheduled for deletion at reboot", std::nullopt};
            }
            return failed(item.id, r.message);
        }
        case PlanAction::rename_back:
            return execute_rename_back(ctx, item);
        case PlanAction::delete_registry_value: {
            const auto key = w(d, "key");
            const auto value = w(d, "value");
            const auto current = snapshot::read_registry_value(key, value);
            if (!current) return failed(item.id, current.error().message);
            if (!*current) return ok(item.id, "already removed");
            const auto after = d.contains("after") ? value_from(d["after"]) : std::nullopt;
            if (after && !(**current == *after) && !confirmed) {
                return skipped(item.id, "changed since the install; confirm to delete");
            }
            auto entry = archive_bytes(ctx, (*current)->data, db::QuarantineKind::registry_value, key + L"\\" + value,
                                       {{"key", u8(key)}, {"value", u8(value)}, {"type", (*current)->type}});
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            if (auto st = delete_registry_value(key, value); !st) return failed(item.id, st.error().message, entry->id);
            return ok(item.id, "deleted", entry->id);
        }
        case PlanAction::restore_registry_value: {
            const auto key = w(d, "key");
            const auto value = w(d, "value");
            const auto before = d.contains("before") ? value_from(d["before"]) : std::nullopt;
            if (!before) return failed(item.id, "no Before-State recorded");
            const auto current = snapshot::read_registry_value(key, value);
            if (!current) return failed(item.id, current.error().message);
            if (*current && **current == *before) return ok(item.id, "already at its original value");
            const auto after = d.contains("after") ? value_from(d["after"]) : std::nullopt;
            // Never blindly overwrite: only revert a value nobody changed since the install.
            if (*current && after && !(**current == *after) && !confirmed) {
                return skipped(item.id, "changed since the install; confirm to restore");
            }
            // The install left a value that is gone now: the user (or the uninstaller)
            // deleted it on purpose.
            if (!*current && after && !confirmed) {
                return skipped(item.id, "deleted since the install; confirm to re-create the original value");
            }
            json meta = {{"key", u8(key)}, {"value", u8(value)}, {"written", value_json(*before)}};
            std::vector<std::byte> payload;
            if (*current) {
                meta["type"] = (*current)->type;
                payload = (*current)->data;
            } else {
                meta["absent"] = true;  // restoring this entry deletes the value again
            }
            auto entry = archive_bytes(ctx, payload, db::QuarantineKind::registry_value, key + L"\\" + value, meta);
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            if (auto st = set_registry_value(key, value, *before); !st) return failed(item.id, st.error().message, entry->id);
            if (item.category == PlanCategory::environment) broadcast_environment_change();
            return ok(item.id, "restored the original value", entry->id);
        }
        case PlanAction::remove_path_tokens: {
            const auto key = w(d, "key");
            const auto value = w(d, "value");
            const auto current = snapshot::read_registry_value(key, value);
            if (!current) return failed(item.id, current.error().message);
            if (!*current) return ok(item.id, "variable no longer exists");
            const auto text = snapshot::value_as_string(**current);
            if (!text) return skipped(item.id, "variable is no longer a string");
            const auto revert = track::revert_path_list(w(d, "before"), w(d, "after"), *text, L';',
                                                        [](std::wstring_view s) { return path::expand_environment(s); });
            if (!revert.changed) return ok(item.id, "installer entries already removed");
            const auto updated = snapshot::make_string_value(revert.value, (*current)->type);
            auto entry = archive_bytes(ctx, (*current)->data, db::QuarantineKind::registry_value, key + L"\\" + value,
                                       {{"key", u8(key)},
                                        {"value", u8(value)},
                                        {"type", (*current)->type},
                                        {"written", value_json(updated)}});
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            if (auto st = set_registry_value(key, value, updated); !st) return failed(item.id, st.error().message, entry->id);
            broadcast_environment_change();
            std::string removed;
            for (const auto& t : revert.removed) removed += (removed.empty() ? "" : "; ") + u8(t);
            return ok(item.id, "removed " + removed, entry->id);
        }
        case PlanAction::delete_registry_key: {
            const auto key = w(d, "key");
            const auto exists = registry_key_exists(key);
            if (!exists) return failed(item.id, exists.error().message);
            if (!*exists) return ok(item.id, "already removed");
            auto tree = vault::read_registry_tree(key);
            if (!tree) return failed(item.id, "could not read the key for archiving: " + tree.error().message);
            const auto blob = vault::serialize_registry_tree(*tree);
            auto entry = archive_bytes(ctx, blob, db::QuarantineKind::registry_tree, key, {{"key", u8(key)}});
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            if (auto st = delete_registry_tree(key); !st) return failed(item.id, st.error().message, entry->id);
            return ok(item.id, "deleted", entry->id);
        }
        case PlanAction::stop_service: {
            if (auto st = stop_service(w(d, "name"), std::chrono::seconds(60)); !st) {
                return failed(item.id, st.error().message);
            }
            return ok(item.id, "stopped");
        }
        case PlanAction::delete_service: {
            const auto name = w(d, "name");
            if (!service_exists(name)) return ok(item.id, "already removed");
            auto config = export_service(name);
            if (!config) return failed(item.id, "could not export the service: " + config.error().message);
            const auto text = dump(*config);
            auto entry = archive_bytes(ctx, std::as_bytes(std::span<const char>(text.data(), text.size())),
                                       db::QuarantineKind::system_object, name,
                                       {{"objectType", "service"}, {"name", u8(name)}});
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            (void)stop_service(name, std::chrono::seconds(60));
            if (auto st = delete_service(name); !st) return failed(item.id, st.error().message, entry->id);
            return ok(item.id, "deleted", entry->id);
        }
        case PlanAction::delete_task: {
            const auto task = w(d, "path");
            auto xml = export_task_xml(task);
            if (!xml) {
                return xml.error().code == Errc::not_found ? ok(item.id, "already removed")
                                                           : failed(item.id, xml.error().message);
            }
            const auto bytes = str::to_utf8(*xml);
            auto entry = archive_bytes(ctx, std::as_bytes(std::span<const char>(bytes.data(), bytes.size())),
                                       db::QuarantineKind::system_object, task,
                                       {{"objectType", "scheduled_task"}, {"path", u8(task)}});
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            if (auto st = delete_task(task); !st) return failed(item.id, st.error().message, entry->id);
            return ok(item.id, "deleted", entry->id);
        }
        case PlanAction::delete_firewall_rule: {
            const auto id = w(d, "identifier");
            // The live rule, not the planning-time snapshot: it may have been re-scoped since.
            auto live = export_firewall_rule(id);
            if (!live) {
                return live.error().code == Errc::not_found ? ok(item.id, "already removed")
                                                            : failed(item.id, live.error().message);
            }
            const auto state = dump(*live);
            auto entry = archive_bytes(ctx, std::as_bytes(std::span<const char>(state.data(), state.size())),
                                       db::QuarantineKind::system_object, id, {{"objectType", "firewall_rule"}});
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            if (auto st = delete_firewall_rule(id); !st) return failed(item.id, st.error().message, entry->id);
            return ok(item.id, "deleted", entry->id);
        }
        case PlanAction::remove_certificate: {
            const auto id = w(d, "identifier");
            auto element = export_certificate(id);
            if (!element) {
                return element.error().code == Errc::not_found ? ok(item.id, "already removed")
                                                               : failed(item.id, element.error().message);
            }
            auto entry = archive_bytes(ctx, *element, db::QuarantineKind::system_object, id,
                                       {{"objectType", "root_certificate"},
                                        {"identifier", u8(id)},
                                        {"format", "serialized_store_element"}});
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            if (auto st = delete_certificate(id); !st) return failed(item.id, st.error().message, entry->id);
            return ok(item.id, "removed from the store", entry->id);
        }
        case PlanAction::remove_wmi_subscription: {
            const auto relpath = w(d, "relpath");
            auto mof = export_wmi_object(relpath);
            if (!mof) return failed(item.id, "could not export: " + mof.error().message);
            const auto bytes = str::to_utf8(*mof);
            auto entry = archive_bytes(ctx, std::as_bytes(std::span<const char>(bytes.data(), bytes.size())),
                                       db::QuarantineKind::system_object, relpath,
                                       {{"objectType", "wmi_subscription"}, {"relpath", u8(relpath)}});
            if (!entry) return failed(item.id, "could not archive: " + entry.error().message);
            if (auto st = delete_wmi_object(relpath); !st) return failed(item.id, st.error().message, entry->id);
            return ok(item.id, "deleted", entry->id);
        }
        case PlanAction::remove_font:
            (void)unregister_font(font_path(w(d, "file")));
            return ok(item.id, "font unloaded");
        case PlanAction::restart_explorer:
            return ok(item.id, "not needed");
        case PlanAction::run_uninstaller:
        case PlanAction::skip:
            return skipped(item.id, item.reason);
    }
    return skipped(item.id, "unsupported action");
}

Result<db::UninstallRun> UninstallPipeline::execute(RunId run_id, const ExecuteOptions& options,
                                                    const PipelineCallbacks& callbacks,
                                                    const std::atomic<bool>& cancel) {
    db::RunRepository runs(db_);
    db::SessionRepository sessions(db_);
    UM_TRY_ASSIGN(auto run, runs.get(run_id));
    if (run.state != db::RunState::planned) {
        return fail(Errc::conflict, "the uninstall run was already executed");
    }
    UM_TRY_ASSIGN(const auto plan, plan_from_json(json::parse(run.plan_json, nullptr, false)));
    RunContext ctx;
    UM_TRY_ASSIGN(ctx.session, sessions.get(run.session_id));
    ctx.run = run;
    ctx.options = &options;
    ctx.callbacks = &callbacks;
    ctx.cancel = &cancel;
    ctx.confirmed = options.confirmed;

    auto selected = [&](const PlanItem& i) {
        if (i.action == PlanAction::skip) return false;
        if (options.confirmed.contains(i.id)) return true;
        return i.default_selected && !i.requires_confirmation && !options.declined.contains(i.id);
    };
    std::vector<const PlanItem*> todo;
    for (const auto& i : plan.items) {
        if (selected(i)) todo.push_back(&i);
    }
    std::map<int, ItemResult> results;
    std::size_t done = 0;
    bool uninstaller_started = false;  // the vendor's uninstaller ran (possibly partly)
    auto progress = [&](int stage, std::optional<int> item, std::string message) {
        if (callbacks.progress) {
            try {
                callbacks.progress(ProgressUpdate{stage, item, std::move(message), done, todo.size()});
            } catch (...) {
            }
        }
    };
    auto record = [&](const PlanItem& i, ItemResult r) {
        audit(ctx, i.stage, "uninstall." + std::string(enum_name(i.action)), i.target, audit_outcome(r.outcome),
              to_json(r));
        results[i.id] = std::move(r);
        ++done;
    };
    auto update_run = [&](db::RunState state, int stage) {
        ctx.run.state = state;
        ctx.run.current_stage = stage;
        (void)runs.update(ctx.run);
    };

    ctx.run.started_at = now_filetime();
    UM_TRY(claim_run(db_, run_id, *ctx.run.started_at));
    ctx.run.state = db::RunState::running;
    ctx.run.current_stage = 1;
    (void)sessions.set_state(ctx.session.id, SessionState::uninstalling);
    audit(ctx, 0, "uninstall.started", ctx.session.display_name, db::AuditOutcome::info,
          {{"items", todo.size()}, {"confirmed", std::vector<int>(options.confirmed.begin(), options.confirmed.end())}});

    bool cancelled = false;
    json reboot_deletes = json::array();
    auto finish = [&](bool was_cancelled) -> Result<db::UninstallRun> {
        if (was_cancelled) {
            // Stage 4 never ran: nothing queued for it was scheduled.
            for (const auto& [p, item_id] : ctx.reboot_paths) {
                if (auto it = results.find(item_id); it != results.end() && it->second.outcome == "scheduled_reboot") {
                    it->second.outcome = "skipped";
                    it->second.message = "in use; not scheduled for deletion at reboot because the run was cancelled";
                }
            }
        }
        // Something was changed (judged from the final outcomes): a cancelled run then leaves a
        // partial uninstall.
        const bool destructive = uninstaller_started || std::any_of(todo.begin(), todo.end(), [&](const PlanItem* i) {
                                     const auto it = results.find(i->id);
                                     return i->stage == 3 && it != results.end() &&
                                            (it->second.outcome == "success" ||
                                             it->second.outcome == "scheduled_reboot");
                                 });
        bool failures = false, partial = false;
        json res = json::array();
        for (const auto& [id, r] : results) {
            auto j = to_json(r);
            if (ctx.unarchived.contains(id) && (r.outcome == "success" || r.outcome == "scheduled_reboot")) {
                j["unarchived"] = true;  // restore_run cannot undo it
            }
            res.push_back(std::move(j));
            failures = failures || r.outcome == "failure";
            partial = partial || r.outcome != "success";
        }
        // Items the user did not select also leave the product partially in place.
        partial = partial || std::any_of(plan.items.begin(), plan.items.end(), [&](const PlanItem& i) {
            return i.action != PlanAction::skip && !selected(i);
        });
        ctx.run.ended_at = now_filetime();
        ctx.run.reboot_required = ctx.reboot_required;
        ctx.run.state = was_cancelled ? db::RunState::cancelled
                        : failures    ? db::RunState::completed_with_warnings
                                      : db::RunState::completed;
        json result = {{"results", res}, {"rebootRequired", ctx.reboot_required}, {"rebootDeletes", reboot_deletes}};
        if (!was_cancelled && options.scan_leftovers) {
            progress(5, std::nullopt, "scanning for runtime leftovers");
            if (auto found = scan_leftovers(ctx.session.id, options)) {
                json leftovers = json::array();
                for (const auto& f : *found) leftovers.push_back(to_json(f));
                result["leftovers"] = std::move(leftovers);
            } else {
                result["leftoversError"] = found.error().message;
            }
            ctx.run.current_stage = 5;
        }
        ctx.run.result_json = dump(result);
        UM_TRY(runs.update(ctx.run));
        (void)sessions.set_state(ctx.session.id, was_cancelled ? (destructive ? SessionState::partially_uninstalled
                                                                              : SessionState::completed)
                                                 : partial     ? SessionState::partially_uninstalled
                                                               : SessionState::uninstalled);
        audit(ctx, 0, "uninstall.finished", ctx.session.display_name,
              was_cancelled ? db::AuditOutcome::warning
              : failures    ? db::AuditOutcome::warning
                            : db::AuditOutcome::success,
              {{"state", enum_name(ctx.run.state)}, {"rebootRequired", ctx.reboot_required}});
        return ctx.run;
    };

    // ---- Stage 1 -------------------------------------------------------------------------
    for (const auto* i : todo) {
        if (i->stage != 1 || i->action != PlanAction::run_uninstaller) continue;
        if (options.skip_official_uninstaller) {
            record(*i, skipped(i->id, "official uninstaller skipped by request"));
            continue;
        }
        progress(1, i->id, "running the official uninstaller");
        UninstallCommand cmd;
        cmd.executable = w(i->data, "executable");
        cmd.arguments = w(i->data, "arguments");
        cmd.is_msi = i->data.value("msi", false);
        cmd.quiet = i->data.value("quiet", false);
        cmd.user_sid = ctx.session.user_sid;
        const auto run_as = choose_run_as(ctx.session, cmd);
        auto r = run_uninstaller(cmd, run_as, options.uninstaller_timeout, &cancel);
        if (r) uninstaller_started = true;
        if (!r) {
            record(*i, failed(i->id, r.error().message));
        } else if (r->cancelled) {
            record(*i, failed(i->id, "cancelled"));
            cancelled = true;
        } else {
            ctx.reboot_required = ctx.reboot_required || r->reboot_required;
            record(*i, r->success ? ok(i->id, r->message) : failed(i->id, r->message));
        }
    }
    if (cancelled || cancel.load()) return finish(true);

    // ---- Stage 2 -------------------------------------------------------------------------
    update_run(db::RunState::running, 2);
    for (const auto* i : todo) {
        if (i->stage != 2 || i->action != PlanAction::stop_service) continue;
        progress(2, i->id, "stopping " + u8(i->target));
        record(*i, execute_item(ctx, *i));
    }
    std::vector<std::wstring> lock_targets;
    for (const auto* i : todo) {
        if (i->stage == 3 && (i->action == PlanAction::delete_file || i->action == PlanAction::remove_reparse_point)) {
            const auto target = item_target(*i);
            if (::GetFileAttributesW(path::to_extended(target).c_str()) != INVALID_FILE_ATTRIBUTES) {
                lock_targets.push_back(target);
            }
        }
    }
    std::unique_ptr<RestartManagerSession> rm;
    bool restart_apps = false;
    if (!lock_targets.empty()) {
        if (auto session = RestartManagerSession::create(lock_targets)) {
            rm = std::move(*session);
            auto report = rm->query();
            if (report && !report->processes.empty()) {
                // Paths actually locked (per process) are not reported by RM; ask per batch.
                LockPrompt prompt;
                prompt.prompt_id = 1;
                prompt.processes = report->processes;
                prompt.paths = lock_targets;
                prompt.explorer = std::any_of(report->processes.begin(), report->processes.end(),
                                              [](const LockingProcess& p) { return p.type == AppType::explorer; });
                PromptDecision decision = PromptDecision::skip;
                if (options.locking_apps == LockPolicy::close) {
                    decision = prompt.explorer ? PromptDecision::restart_explorer : PromptDecision::close_apps;
                } else if (options.locking_apps == LockPolicy::never) {
                    decision = options.allow_reboot_cleanup ? PromptDecision::schedule_reboot : PromptDecision::skip;
                } else if (callbacks.on_locks) {
                    update_run(db::RunState::awaiting_input, 2);
                    decision = callbacks.on_locks(prompt);
                    update_run(db::RunState::running, 2);
                }
                audit(ctx, 2, "uninstall.locks", L"", db::AuditOutcome::info,
                      {{"processes", report->processes.size()}, {"decision", static_cast<int>(decision)}});
                switch (decision) {
                    case PromptDecision::close_apps:
                    case PromptDecision::restart_explorer:
                        if (auto st = rm->shutdown(false, false); !st) {
                            (void)rm->shutdown(true, false);
                        }
                        restart_apps = decision == PromptDecision::restart_explorer;
                        break;
                    case PromptDecision::skip:
                        for (const auto& p : lock_targets) {
                            // Only files that are actually in use are skipped.
                            const auto single = query_locks(std::span<const std::wstring>(&p, 1));
                            if (single && !single->processes.empty()) ctx.locked_skip.insert(path::key(p));
                        }
                        break;
                    case PromptDecision::schedule_reboot:
                        break;  // locked files fall through to stage 4 when deletion fails
                    case PromptDecision::cancel:
                        return finish(true);
                }
            }
        }
    }

    // ---- Stage 3 -------------------------------------------------------------------------
    update_run(db::RunState::running, 3);
    for (const auto* i : todo) {
        if (i->stage != 3) continue;
        if (cancel.load()) return finish(true);
        progress(3, i->id, u8(i->target));
        ItemResult r;
        try {
            r = execute_item(ctx, *i);
        } catch (const std::exception& ex) {
            r = failed(i->id, std::string("unexpected error: ") + ex.what());
        }
        record(*i, std::move(r));
    }
    for (const auto* i : todo) {
        if (i->stage == 2 && i->action == PlanAction::restart_explorer && !results.contains(i->id)) {
            record(*i, ok(i->id, restart_apps ? "Explorer restarted" : "not needed"));
        }
    }
    if (rm && restart_apps) {
        (void)rm->restart();
    }
    rm.reset();

    // ---- Stage 4 -------------------------------------------------------------------------
    update_run(db::RunState::running, 4);
    // Children were queued before their directories (items run deepest first), which is the
    // order PendingFileRenameOperations needs. Each path is verified again right before it
    // is registered (schedule_delete_on_reboot) and recorded so restore_run can cancel it.
    for (const auto& [p, item_id] : ctx.reboot_paths) {
        if (auto st = schedule_delete_on_reboot(p); st) {
            ctx.reboot_required = true;
            reboot_deletes.push_back({{"path", u8(p)}, {"itemId", item_id}});
            audit(ctx, 4, "uninstall.schedule_reboot_delete", p, db::AuditOutcome::success, {{"itemId", item_id}});
        } else {
            audit(ctx, 4, "uninstall.schedule_reboot_delete", p, db::AuditOutcome::failure,
                  {{"itemId", item_id}, {"error", st.error().message}});
            if (auto it = results.find(item_id); it != results.end()) {
                it->second.outcome = "failure";
                it->second.message =
                    st.error().code == Errc::precondition_failed
                        ? "in use; cannot be scheduled safely for deletion at restart; left in place (" +
                              st.error().message + ")"
                        : "in use and could not be scheduled for deletion at reboot: " + st.error().message;
            }
        }
    }
    return finish(false);
}

Result<std::vector<LeftoverFinding>> UninstallPipeline::scan_leftovers(SessionId session_id,
                                                                       const ExecuteOptions& options) {
    db::SessionRepository sessions(db_);
    db::ArtifactRepository artifacts(db_);
    UM_TRY_ASSIGN(const auto session, sessions.get(session_id));
    LeftoverQuery q;
    q.session = session;
    q.file_roots = options.leftover_file_roots;
    q.registry_roots = options.leftover_registry_roots;
    UM_TRY_ASSIGN(const auto files, artifacts.files(session_id, true));
    for (const auto& f : files) q.manifest_keys.insert(path::key(f.path));
    UM_TRY_ASSIGN(const auto registry, artifacts.registry(session_id, true));
    for (const auto& r : registry) {
        if (r.kind == RegistryArtifactKind::key) q.manifest_keys.insert(regpath::key(r.full_key_path()));
    }
    UM_TRY_ASSIGN(const auto system, artifacts.system(session_id, true));
    for (const auto& s : system) {
        if (s.type == SystemArtifactType::com_class) {
            q.guid_tokens.emplace_back(path::filename(s.identifier));
        }
    }
    return uninstall::scan_leftovers(q, *noise_);
}

ItemResult UninstallPipeline::remove_leftover_object(RunContext& ctx, int id, const std::wstring& root,
                                                     LeftoverKind kind, std::optional<RunId> run_id) {
    // Archives one object (its default stream or link data, then every alternate stream)
    // through `h`; returns the upper-cased stream names archived.
    auto archive = [&](HANDLE h, const std::wstring& p, bool is_link) -> Result<std::set<std::wstring>> {
        vault::StoreOptions o;
        o.kind = db::QuarantineKind::file;
        o.original_identifier = p;
        o.session_id = ctx.session.id;
        o.run_id = run_id;
        o.metadata = {{"leftover", true}};
        UM_TRY(vault_.store_handle(h, p, o).transform([](auto&&) {}));
        std::set<std::wstring> streams;
        if (is_link) return streams;
        UM_TRY_ASSIGN(const auto names, fs::list_streams_handle(h));
        for (const auto& name : names) {
            UM_TRY_ASSIGN(auto s, fs::open_relative(h, L":" + name, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                                                    FILE_SHARE_READ | FILE_SHARE_DELETE, fs::Disposition::open,
                                                    fs::ObjectKind::file));
            o.original_identifier = p + L":" + name;
            UM_TRY(vault_.store_handle(s.handle.get(), o.original_identifier, o).transform([](auto&&) {}));
            streams.insert(str::to_upper(name));
        }
        return streams;
    };
    auto archive_error = [&](const Error& e) {
        return failed(id, (e.code == Errc::precondition_failed ? "could not archive (nothing deleted): "
                                                               : "could not archive: ") +
                              e.message);
    };

    constexpr DWORD file_access = DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
    constexpr DWORD dir_access =
        DELETE | FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
    auto top = fs::open_verified(root, kind == LeftoverKind::directory ? dir_access : file_access,
                                 kind == LeftoverKind::directory ? (FILE_SHARE_READ | FILE_SHARE_WRITE) : FILE_SHARE_READ);
    if (!top) {
        if (top.error().code == Errc::not_found) return ok(id, "already removed");
        return failed(id, refusal(top.error()));
    }
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(top->get(), FileAttributeTagInfo, &tag, sizeof(tag))) {
        return failed(id, "cannot inspect: " + Error::last_win32("query").message);
    }
    const bool top_link = (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    const bool top_dir = (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (!top_link && top_dir != (kind == LeftoverKind::directory)) {
        return failed(id, "refused: the object is no longer the kind the scan reported");
    }
    if (top_link || !top_dir) {
        // A single file, or a link (removed as itself; its target is never touched).
        if (auto a = archive(top->get(), root, top_link); !a) return archive_error(a.error());
        const auto d = delete_open_object(top->get());
        return d.ok() ? ok(id, top_link ? "link removed (target untouched)" : "deleted") : failed(id, d.message);
    }

    // Phase 1: archive every file, stream and link, walking verified directory handles only.
    std::map<std::string, ArchivedFile> archived;
    std::string error;
    auto archive_tree = [&](auto&& self, HANDLE dir, const std::wstring& dir_path, int depth) -> bool {
        if (depth > k_max_tree_depth) {
            error = "directory tree too deep: " + u8(dir_path);
            return false;
        }
        auto children = fs::list_directory_handle(dir);
        if (!children) {
            error = children.error().message + " " + u8(dir_path);
            return false;
        }
        for (const auto& c : *children) {
            const auto child = path::join(dir_path, c.name);
            const bool sub = (c.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && (c.attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
            auto h = fs::open_relative(dir, c.name,
                                       sub ? (FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES)
                                           : (FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL),
                                       sub ? (FILE_SHARE_READ | FILE_SHARE_WRITE) : (FILE_SHARE_READ | FILE_SHARE_DELETE),
                                       fs::Disposition::open);
            if (!h) {
                if (h.error().code == Errc::not_found) continue;  // vanished: nothing to archive or delete
                error = h.error().message + " " + u8(child);
                return false;
            }
            FILE_ATTRIBUTE_TAG_INFO t{};
            if (!::GetFileInformationByHandleEx(h->handle.get(), FileAttributeTagInfo, &t, sizeof(t))) {
                error = "cannot inspect " + u8(child);
                return false;
            }
            const bool link = (t.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (!link && (t.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                if (!self(self, h->handle.get(), child, depth + 1)) return false;
                continue;
            }
            FILE_STANDARD_INFO standard{};
            FILE_BASIC_INFO basic{};
            if (!::GetFileInformationByHandleEx(h->handle.get(), FileStandardInfo, &standard, sizeof(standard)) ||
                !::GetFileInformationByHandleEx(h->handle.get(), FileBasicInfo, &basic, sizeof(basic))) {
                error = "cannot inspect " + u8(child);
                return false;
            }
            auto streams = archive(h->handle.get(), child, link);
            if (!streams) {
                error = streams.error().message;
                return false;
            }
            archived[fs::file_id_of(h->handle.get())] =
                ArchivedFile{static_cast<std::uint64_t>(standard.EndOfFile.QuadPart), basic.LastWriteTime.QuadPart,
                             basic.ChangeTime.QuadPart, std::move(*streams)};
        }
        return true;
    };
    if (!archive_tree(archive_tree, top->get(), root, 0)) {
        return failed(id, "could not archive (nothing deleted): " + error);
    }

    // Phase 2: delete, post-order, only what phase 1 archived and is unchanged; anything new
    // or modified since (and the directories that keep it) stays.
    std::size_t deleted = 0, kept = 0;
    auto delete_tree_handles = [&](auto&& self, HANDLE dir, int depth) -> void {
        auto children = fs::list_directory_handle(dir);
        if (!children || depth > k_max_tree_depth) {
            ++kept;
            return;
        }
        for (const auto& c : *children) {
            const bool sub = (c.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && (c.attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
            auto h = fs::open_relative(dir, c.name,
                                       sub ? (DELETE | FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES)
                                           : (DELETE | FILE_READ_ATTRIBUTES),
                                       sub ? (FILE_SHARE_READ | FILE_SHARE_WRITE) : FILE_SHARE_READ,
                                       fs::Disposition::open);
            if (!h) {
                if (h.error().code != Errc::not_found) ++kept;
                continue;
            }
            FILE_ATTRIBUTE_TAG_INFO t{};
            if (!::GetFileInformationByHandleEx(h->handle.get(), FileAttributeTagInfo, &t, sizeof(t))) {
                ++kept;
                continue;
            }
            const bool link = (t.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (!link && (t.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                self(self, h->handle.get(), depth + 1);
            } else {
                const auto it = archived.find(fs::file_id_of(h->handle.get()));
                if (it == archived.end() || (!link && !same_as_archived(h->handle.get(), it->second))) {
                    ++kept;
                    continue;
                }
            }
            const auto r = delete_open_object(h->handle.get());
            if (r.ok()) {
                ++deleted;
            } else if (r.outcome != DeleteOutcome::not_empty) {
                ++kept;
            }
        }
    };
    delete_tree_handles(delete_tree_handles, top->get(), 0);
    if (kept == 0) {
        if (const auto r = delete_open_object(top->get()); r.ok()) {
            return ok(id, std::format("deleted {} objects", deleted + 1));
        } else {
            return failed(id, std::format("deleted {} objects; the folder itself remains: {}", deleted, r.message));
        }
    }
    return failed(id, std::format("deleted {} objects; kept {} that changed, appeared after archiving or could not "
                                  "be deleted",
                                  deleted, kept));
}

Result<std::vector<ItemResult>> UninstallPipeline::remove_leftovers(SessionId session_id,
                                                                    const std::vector<LeftoverFinding>& findings,
                                                                    std::optional<RunId> run_id,
                                                                    const ExecuteOptions& options) {
    db::SessionRepository sessions(db_);
    RunContext ctx;
    UM_TRY_ASSIGN(ctx.session, sessions.get(session_id));
    ctx.run.id = run_id.value_or(0);
    // Findings arrive from the caller: each is validated again against the same roots the
    // scan uses, and its object is inspected again before anything is removed.
    const auto file_roots = options.leftover_file_roots.empty() ? default_leftover_file_roots(ctx.session.user_sid)
                                                                : options.leftover_file_roots;
    const auto reg_roots = options.leftover_registry_roots.empty()
                               ? default_leftover_registry_roots(ctx.session.user_sid)
                               : options.leftover_registry_roots;
    std::vector<std::wstring> file_root_keys, reg_root_keys;
    for (const auto& r : file_roots) {
        if (!r.empty()) file_root_keys.push_back(path::normalized_key(r));
    }
    for (const auto& r : reg_roots) {
        if (!r.empty()) reg_root_keys.push_back(regpath::key(regpath::normalize(r)));
    }
    std::vector<ItemResult> out;
    for (const auto& f : findings) {
        const int id = static_cast<int>(f.id);
        ItemResult r;
        if (f.kind == LeftoverKind::registry_key) {
            const auto key = regpath::normalize(f.path);
            if (const auto why = refuse_registry_finding(key, reg_root_keys)) {
                r = failed(id, "refused: " + *why);
            } else if (const auto exists = registry_key_exists(key); !exists) {
                r = failed(id, exists.error().message);
            } else if (!*exists) {
                r = ok(id, "already removed");
            } else if (auto tree = vault::read_registry_tree(key); !tree) {
                r = failed(id, tree.error().message);
            } else {
                const auto blob = vault::serialize_registry_tree(*tree);
                vault::StoreOptions o;
                o.kind = db::QuarantineKind::registry_tree;
                o.original_identifier = key;
                o.session_id = session_id;
                o.run_id = run_id;
                o.metadata = {{"key", u8(key)}, {"leftover", true}};
                auto entry = vault_.store_bytes(blob, std::move(o));
                if (!entry) {
                    r = failed(id, "could not archive: " + entry.error().message);
                } else if (auto st = delete_registry_tree(key); !st) {
                    r = failed(id, st.error().message, entry->id);
                } else {
                    r = ok(id, "deleted", entry->id);
                }
            }
        } else {
            const auto p = path::normalize(f.path);
            if (const auto why = refuse_file_finding(p, file_root_keys, *noise_)) {
                r = failed(id, "refused: " + *why);
            } else {
                r = remove_leftover_object(ctx, id, p, f.kind, run_id);
            }
        }
        audit(ctx, 5, "leftovers.remove", f.path, audit_outcome(r.outcome), to_json(r));
        out.push_back(std::move(r));
    }
    return out;
}

Status UninstallPipeline::restore_registry_value_entry(const db::QuarantineEntry& e, const json& m,
                                                       std::span<const std::byte> payload, bool overwrite) {
    const auto key = w(m, "key");
    const auto value = w(m, "value");
    UM_TRY_ASSIGN(const auto current, snapshot::read_registry_value(key, value));
    const bool want_absent = m.value("absent", false);
    const RegistryValueData wanted{m.value("type", 0u), std::vector<std::byte>(payload.begin(), payload.end())};
    if (want_absent ? !current : (current && *current == wanted)) {
        return {};  // already in the archived state
    }
    // What the uninstall left behind ("written"; absent when it deleted the value). Anything
    // else was changed afterwards and is only replaced with `overwrite`.
    const auto left = m.contains("written") ? value_from(m["written"]) : std::nullopt;
    const bool as_left = left ? (current && *current == *left) : !current;
    if (!as_left && !overwrite) {
        return fail(Errc::conflict, "the value changed after the uninstall; restore with overwrite to replace it: " +
                                        u8(key + L"\\" + value));
    }
    if (current) {
        // Restoring replaces data too: archive the value being replaced first.
        vault::StoreOptions o;
        o.kind = db::QuarantineKind::registry_value;
        o.original_identifier = key + L"\\" + value;
        o.session_id = e.session_id;
        o.metadata = {{"key", u8(key)}, {"value", u8(value)}, {"type", current->type}, {"replacedByRestoreOf", e.id}};
        UM_TRY(vault_.store_bytes(current->data, std::move(o)).transform([](auto&&) {}));
    }
    return want_absent ? delete_registry_value(key, value) : set_registry_value(key, value, wanted);
}

Result<std::vector<RestoreResult>> UninstallPipeline::restore_entries(std::vector<db::QuarantineEntry> entries,
                                                                      bool overwrite) {
    // Newest first: undo in the reverse order of the uninstall. Alternate data streams follow
    // their base file (restored first, a stream would create an empty base file that the
    // base's own restore then collides with).
    std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) { return a.id > b.id; });
    entries = base_files_before_streams(std::move(entries));
    db::QuarantineRepository repo(db_);
    std::vector<RestoreResult> out;
    RunContext ctx;
    for (const auto& e : entries) {
        RestoreResult r{e.id, "success", "restored"};
        if (e.state != db::QuarantineState::stored) {
            out.push_back({e.id, "skipped", "entry is " + std::string(enum_name(e.state))});
            continue;
        }
        Status st;
        if (e.kind == db::QuarantineKind::file || e.kind == db::QuarantineKind::directory) {
            st = vault_.restore_file(e, overwrite);
        } else {
            auto loaded = vault_.load(e);
            if (!loaded) {
                st = std::unexpected(loaded.error());
            } else {
                const auto& m = loaded->metadata;
                if (e.kind == db::QuarantineKind::registry_tree) {
                    auto node = vault::deserialize_registry_tree(loaded->payload);
                    st = node ? vault::write_registry_tree(w(m, "key"), *node, overwrite)
                              : Status(std::unexpected(node.error()));
                } else if (e.kind == db::QuarantineKind::registry_value) {
                    st = restore_registry_value_entry(e, m, loaded->payload, overwrite);
                } else {
                    const auto type = m.value("objectType", std::string{});
                    const std::string text(reinterpret_cast<const char*>(loaded->payload.data()), loaded->payload.size());
                    if (type == "service") {
                        st = recreate_service(w(m, "name"), json::parse(text, nullptr, false));
                    } else if (type == "scheduled_task") {
                        st = register_task_xml(w(m, "path"), str::to_wide(text));
                    } else if (type == "firewall_rule") {
                        st = add_firewall_rule(json::parse(text, nullptr, false));
                    } else if (type == "root_certificate") {
                        st = add_certificate(w(m, "identifier"), loaded->payload);
                    } else if (type == "wmi_subscription") {
                        st = compile_wmi_mof(str::to_wide(text));
                    } else {
                        st = fail(Errc::unsupported, "unknown archived object type");
                    }
                }
                if (st) {
                    st = repo.set_state(e.id, db::QuarantineState::restored, now_filetime());
                }
            }
        }
        if (!st) {
            r.outcome = st.error().code == Errc::conflict ? "skipped" : "failure";
            r.message = st.error().message;
        }
        ctx.session.id = e.session_id.value_or(0);
        ctx.run.id = e.run_id.value_or(0);
        audit(ctx, 0, "quarantine.restore", e.original_identifier, audit_outcome(r.outcome),
              {{"entryId", e.id}, {"message", r.message}});
        out.push_back(std::move(r));
    }
    return out;
}

Result<std::vector<RestoreResult>> UninstallPipeline::restore_run(RunId run_id, bool overwrite) {
    db::RunRepository runs(db_);
    UM_TRY_ASSIGN(auto run, runs.get(run_id));
    const json result = run.result_json.empty() ? json::object() : json::parse(run.result_json, nullptr, false);
    const json no_items = json::array();
    const json& items =
        result.is_object() && result.contains("results") && result["results"].is_array() ? result["results"] : no_items;
    std::vector<RestoreResult> notes;

    // First take back the reboot deletions this run registered: a restored file (or one that
    // was never deleted because it was in use) must not vanish at the next boot. Each path is
    // cancelled on its own, so only those actually taken back count as never removed; one no
    // longer pending (the restart already happened) has nothing to cancel.
    std::set<std::wstring> cancelled_keys;
    std::set<int> cancelled_items;
    bool pending_ok = true;
    if (result.is_object() && result.contains("rebootDeletes") && result["rebootDeletes"].is_array()) {
        for (const auto& p : result["rebootDeletes"]) {
            if (!p.is_object() || !p.contains("path") || !p["path"].is_string()) continue;
            const auto target = path::normalize(str::to_wide(p["path"].get<std::string>()));
            if (const auto c = cancel_delete_on_reboot(std::span<const std::wstring>(&target, 1)); c) {
                cancelled_keys.insert(path::key(target));
                cancelled_items.insert(p.value("itemId", 0));
            } else if (c.error().code != Errc::not_found && pending_ok) {
                pending_ok = false;
                notes.push_back({0, "failure", "pending reboot deletions could not be cancelled: " + c.error().message});
            }
        }
    }

    db::QuarantineRepository repo(db_);
    db::QuarantineFilter f;
    f.run_id = run_id;
    f.state = db::QuarantineState::stored;
    f.page = {0, -1};
    UM_TRY_ASSIGN(auto entries, repo.list(f));
    std::map<std::int64_t, std::wstring> identifiers;
    for (const auto& e : entries) identifiers[e.id] = e.original_identifier;
    UM_TRY_ASSIGN(auto results, restore_entries(std::move(entries), overwrite));
    for (auto& r : results) {
        // An in-use file whose reboot deletion was cancelled was never removed.
        if (r.outcome == "skipped" && cancelled_keys.contains(path::normalized_key(identifiers[r.entry_id]))) {
            r.outcome = "success";
            r.message = "its pending deletion at reboot was cancelled; it was never removed";
            (void)repo.set_state(r.entry_id, db::QuarantineState::restored, now_filetime());
        }
    }

    // The official uninstaller's own changes are not in the vault.
    bool uninstaller_ran = false;
    if (const auto plan = plan_from_json(json::parse(run.plan_json, nullptr, false)); plan) {
        for (const auto& item : plan->items) {
            if (item.action != PlanAction::run_uninstaller) continue;
            for (const auto& r : items) {
                if (r.value("itemId", 0) == item.id && r.value("outcome", std::string{}) != "skipped") {
                    uninstaller_ran = true;
                }
            }
        }
    }
    // Every change the run made must be undone: each destructive success has an entry that is
    // restored now, and none changed anything without one (a confirmed deletion of a file too
    // large to archive) unless that was a reboot deletion taken back above.
    std::map<std::int64_t, std::string> item_outcome;  // by quarantine entry
    std::vector<std::int64_t> changed_entries;
    bool unarchived = false;
    for (const auto& r : items) {
        if (!r.is_object()) continue;
        const auto outcome = r.value("outcome", std::string{});
        const bool has_entry = r.contains("quarantineEntryId") && r["quarantineEntryId"].is_number_integer();
        if (has_entry) item_outcome[r["quarantineEntryId"].get<std::int64_t>()] = outcome;
        if (outcome != "success" && outcome != "scheduled_reboot") continue;
        if (r.value("unarchived", false) &&
            !(outcome == "scheduled_reboot" && cancelled_items.contains(r.value("itemId", 0)))) {
            unarchived = true;
        }
        if (has_entry) changed_entries.push_back(r["quarantineEntryId"].get<std::int64_t>());
    }
    const bool changes_restored = std::all_of(changed_entries.begin(), changed_entries.end(), [&](std::int64_t id) {
        const auto e = repo.find(id);
        return e && *e && (*e)->state == db::QuarantineState::restored;
    });
    // Other entries must be restored too, except where the restore met the object itself
    // because the run's step failed after archiving it (nothing was removed).
    const bool others_restored = std::all_of(results.begin(), results.end(), [&](const RestoreResult& r) {
        if (r.outcome == "success") return true;
        const auto it = item_outcome.find(r.entry_id);
        return r.outcome == "skipped" && it != item_outcome.end() && it->second != "success" &&
               it->second != "scheduled_reboot";
    });
    if (pending_ok && !uninstaller_ran && !unarchived && changes_restored && others_restored) {
        run.state = db::RunState::rolled_back;
        UM_TRY(runs.update(run));
        db::SessionRepository sessions(db_);
        (void)sessions.set_state(run.session_id, SessionState::completed);
    } else {
        notes.push_back({0, "skipped",
                         uninstaller_ran ? "the run is not marked rolled back: the official uninstaller ran and its "
                                           "changes are not in the vault"
                         : unarchived    ? "the run is not marked rolled back: some of its changes were made without "
                                           "an archive (a confirmed deletion of a file too large to archive, a file "
                                           "moved back) and cannot be restored"
                         : !pending_ok   ? "the run is not marked rolled back: its pending reboot deletions could not "
                                           "be cancelled"
                                         : "the run is not marked rolled back: not every archived entry was restored"});
        RunContext ctx;
        ctx.session.id = run.session_id;
        ctx.run.id = run.id;
        audit(ctx, 0, "quarantine.restore_run", L"", db::AuditOutcome::warning,
              {{"rolledBack", false}, {"uninstallerRan", uninstaller_ran}, {"message", notes.back().message}});
    }
    results.insert(results.end(), notes.begin(), notes.end());
    return results;
}

}  // namespace unmark::uninstall
