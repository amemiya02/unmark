#include "unmark/reconcile/tracking_session.hpp"

#include <windows.h>

#include <algorithm>
#include <format>
#include <map>
#include <set>
#include <thread>

#include "unmark/core/path.hpp"
#include "unmark/core/process_info.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/persist/repositories.hpp"
#include "unmark/snapshot/registry_classifier.hpp"
#include "unmark/snapshot/usn_events.hpp"
#include "unmark/track/net_change.hpp"

namespace unmark::reconcile {

namespace {

using nlohmann::json;

constexpr std::size_t k_max_file_objects = 1'000'000;
// Roots must be launched after begin(); allow for clock granularity.
constexpr FileTime k_root_start_slack = 5 * k_filetime_ticks_per_second;

std::string u8(const std::wstring& s) { return str::to_utf8(s); }
std::string dump(const json& j) { return j.dump(-1, ' ', false, json::error_handler_t::replace); }

// Local, absolute DOS paths only: never UNC shares (NTLM to a remote host), device or pipe
// namespaces, or drive-relative paths.
bool is_local_path(const std::wstring& p) {
    const auto n = path::normalize(p);
    return n.size() >= 3 && n[1] == L':' && n[2] == L'\\';
}

ArtifactProvenance provenance_of(const Decision& d, FileTime first, FileTime last) {
    ArtifactProvenance p;
    p.attribution = d.attribution;
    p.confidence = d.confidence;
    p.pid = d.pid;
    p.excluded = d.excluded;
    p.exclusion_reason = d.excluded ? d.reason : std::string{};
    p.first_seen = first;
    p.last_seen = last;
    return p;
}

bool trusted(const std::optional<Evidence>& e) { return e && (e->tracked || e->broker) && !e->other; }

}  // namespace

TrackingSession::TrackingSession(db::Database& db, TrackingOptions options,
                                 std::shared_ptr<const track::NoiseFilter> noise, ProgressFn progress)
    : db_(db),
      options_(std::move(options)),
      noise_(std::move(noise)),
      progress_(std::move(progress)),
      self_pid_(::GetCurrentProcessId()),
      started_(std::chrono::steady_clock::now()) {}

TrackingSession::~TrackingSession() {
    if (tracer_) {
        (void)tracer_->stop();
    }
}

void TrackingSession::report(std::string phase, std::string message, std::optional<int> percent) {
    if (progress_) {
        try {
            progress_(TrackingProgress{std::move(phase), std::move(message), percent});
        } catch (...) {
            // progress sinks must never break tracking
        }
    }
}

void TrackingSession::mark_failed(const Error& e) {
    db::SessionRepository sessions(db_);
    session_.state = SessionState::failed;
    session_.error_message = e.describe();
    session_.ended_at = now_filetime();
    (void)sessions.update(session_);
}

Result<std::unique_ptr<TrackingSession>> TrackingSession::begin(db::Database& db, TrackingOptions options,
                                                                std::shared_ptr<const track::NoiseFilter> noise,
                                                                ProgressFn progress) {
    if (options.display_name.empty()) {
        return fail(Errc::invalid_argument, "display name is required");
    }
    if (!noise) {
        return fail(Errc::invalid_argument, "noise filter is required");
    }
    if (!options.installer_path.empty() && !is_local_path(options.installer_path)) {
        return fail(Errc::invalid_argument, "installer path must be a local absolute path");
    }
    for (const auto& r : options.scan_roots) {
        if (!is_local_path(r)) {
            return fail(Errc::invalid_argument, "scan roots must be local absolute paths");
        }
    }
    std::unique_ptr<TrackingSession> s(
        new TrackingSession(db, std::move(options), std::move(noise), std::move(progress)));
    Status st;
    try {
        st = s->start();
    } catch (const std::exception& ex) {
        st = fail(Errc::internal, std::string("unexpected exception while starting: ") + ex.what());
    }
    if (!st) {
        if (s->tracer_) {
            (void)s->tracer_->stop();
        }
        if (s->session_.id != 0) {
            s->mark_failed(st.error());
        }
        return std::unexpected(st.error());
    }
    return s;
}

Status TrackingSession::start() {
    if (options_.user_sid.empty()) {
        UM_TRY_ASSIGN(options_.user_sid, security::current_user_sid());
    }
    session_.display_name = options_.display_name;
    session_.installer_path = options_.installer_path;
    session_.user_sid = options_.user_sid;
    session_.state = SessionState::tracking;
    session_.started_at = now_filetime();
    if (!options_.installer_path.empty()) {
        installer_key_ = path::normalized_key(options_.installer_path);
        if (options_.installer_sha256) {
            session_.installer_sha256 = *options_.installer_sha256;  // hashed by the caller
        } else if (auto h = fs::sha256_file(options_.installer_path)) {
            session_.installer_sha256 = *h;
        }
    }
    db::SessionRepository sessions(db_);
    UM_TRY(sessions.insert(session_));

    // 1) Real-time tracing first: evidence must cover the whole delta window.
    if (options_.capture_etw) {
        report("baseline", "starting process tracing");
        UM_TRY_ASSIGN(auto mapper, snapshot::DevicePathMapper::from_system());
        mapper_ = std::move(mapper);
        tree_.seed_running_processes();
        etw::EtwOptions eo;
        eo.session_name = L"Unmark Install Tracker " + str::to_wide(session_.uuid);
        UM_TRY_ASSIGN(tracer_, etw::EtwTracer::start(eo, [this](const etw::EtwEvent& e) { on_etw_event(e); }));
    }

    // 2) USN cursors. Everything from here on is part of the delta.
    report("baseline", "capturing change-journal cursors");
    json cursors = json::array();
    if (options_.use_usn) {
        UM_TRY_ASSIGN(auto volumes, snapshot::journaled_fixed_volumes());
        for (auto& v : volumes) {
            if (!options_.volume_roots.empty() &&
                std::none_of(options_.volume_roots.begin(), options_.volume_roots.end(), [&](const std::wstring& r) {
                    return std::any_of(v.mount_points.begin(), v.mount_points.end(),
                                       [&](const std::wstring& mp) { return str::iequals(mp, r); });
                })) {
                continue;
            }
            UM_TRY_ASSIGN(auto journal, snapshot::UsnJournal::open(v));
            auto cursor = journal.query(false);
            if (!cursor) {
                warnings_.push_back(std::format("volume {} has no active change journal: {}", u8(v.root()),
                                                cursor.error().describe()));
                continue;
            }
            cursors.push_back(snapshot::to_json(*cursor));
            journals_.push_back(VolumeJournal{v, std::move(journal), *cursor});
        }
    }
    session_.usn_cursors_json = dump(cursors);

    // 3) Directory snapshots for explicitly scanned roots.
    for (const auto& root : options_.scan_roots) {
        UM_TRY_ASSIGN(auto snap, snapshot::take_dir_snapshot(
                                     root, [&](std::wstring_view p) { return noise_->evaluate_file(p).excluded; }));
        dirs_before_.push_back(std::move(snap));
    }

    // 4) Registry baseline.
    report("baseline", "capturing registry baseline");
    registry_roots_ = options_.registry_roots.empty() ? snapshot::default_registry_roots(options_.user_sid)
                                                      : options_.registry_roots;
    snapshot::SnapshotOptions reg_opts;
    reg_opts.skip_subtree = [noise = noise_](std::wstring_view p) { return noise->excludes_registry_subtree(p); };
    UM_TRY_ASSIGN(registry_before_, snapshot::take_registry_snapshot(registry_roots_, reg_opts));

    // 5) System assets.
    report("baseline", "capturing services, tasks, firewall rules, certificates and WMI subscriptions");
    auto sys_opts = options_.system;
    sys_opts.user_sid = options_.user_sid;
    UM_TRY_ASSIGN(system_before_, snapshot::take_system_snapshot(sys_opts));
    for (const auto& w : system_before_.warnings) {
        warnings_.push_back(w);
    }

    UM_TRY(sessions.update(session_));
    report("tracing", options_.capture_etw ? "tracing installer activity" : "waiting for the installer");
    return {};
}

std::optional<std::wstring> TrackingSession::to_dos(const std::wstring& nt_path) const {
    if (nt_path.empty()) {
        return std::nullopt;
    }
    if (mapper_) {
        return mapper_->to_dos(nt_path);
    }
    return path::is_absolute(nt_path) ? std::optional<std::wstring>(path::normalize(nt_path)) : std::nullopt;
}

Role TrackingSession::role_of(std::uint32_t pid, FileTime ts) const {
    if (tree_.is_tracked_at(pid, ts)) {
        return Role::tracked;
    }
    if (tree_.is_broker_at(pid, ts)) {
        return Role::broker;
    }
    return Role::other;  // includes OS background noise: it is evidence of a foreign writer
}

void TrackingSession::on_etw_event(const etw::EtwEvent& e) {
    using etw::EventKind;
    switch (e.kind) {
        case EventKind::process_start: {
            auto image = to_dos(e.image).value_or(e.image);
            tree_.on_start(e.process_id, e.parent_pid, e.timestamp, image);
            // Auto-attach: the installer may be launched by the client (possibly through a UAC
            // prompt) before tracking.attachProcess arrives; its first children would otherwise
            // be missed. Only a fresh process whose image is exactly the declared installer
            // becomes a root.
            if (!installer_key_.empty() && !tree_.is_tracked(e.process_id) &&
                e.timestamp + k_root_start_slack >= session_.started_at && path::normalized_key(image) == installer_key_) {
                tree_.add_root(e.process_id, image, e.timestamp);
            }
            if (tree_.is_tracked(e.process_id)) {
                tree_.enrich(e.process_id, process::image_path(e.process_id).value_or(L""),
                             process::command_line(e.process_id).value_or(L""));
            }
            return;
        }
        case EventKind::process_stop:
            tree_.on_stop(e.process_id, e.timestamp, e.exit_code);
            return;
        default: break;
    }
    if (e.pid == self_pid_ || e.pid == 0) {
        return;
    }
    const Role role = role_of(e.pid, e.timestamp);
    const auto image = tree_.image_of(e.pid);
    switch (e.kind) {
        case EventKind::file_create: {
            const auto dos = to_dos(e.path);
            if (!dos) return;
            if (role != Role::other) {
                std::scoped_lock lock(file_objects_mutex_);
                if (file_objects_.size() >= k_max_file_objects) {
                    file_objects_.clear();
                }
                file_objects_[e.file_object] = *dos;
            }
            if (etw::disposition_may_write(e.create_disposition)) {
                evidence_.record_file(*dos, e.pid, role, e.timestamp, image);
            }
            return;
        }
        case EventKind::file_write: {
            if (role == Role::other) return;  // other processes' handle names are not tracked
            std::wstring name;
            {
                std::scoped_lock lock(file_objects_mutex_);
                const auto it = file_objects_.find(e.file_object);
                if (it == file_objects_.end()) return;
                name = it->second;
            }
            evidence_.record_file(name, e.pid, role, e.timestamp, image);
            return;
        }
        case EventKind::file_delete:
        case EventKind::file_rename:
        case EventKind::file_link: {
            if (const auto dos = to_dos(e.path)) {
                evidence_.record_file(*dos, e.pid, role, e.timestamp, image);
            }
            if (role != Role::other) {
                std::wstring name;
                {
                    std::scoped_lock lock(file_objects_mutex_);
                    if (const auto it = file_objects_.find(e.file_object); it != file_objects_.end()) {
                        name = it->second;
                    }
                }
                if (!name.empty()) {
                    evidence_.record_file(name, e.pid, role, e.timestamp, image);
                }
            }
            return;
        }
        case EventKind::registry_create_key:
            // Opening an existing key through RegCreateKeyEx is not a creation.
            if (e.status != 0 || e.key_name.empty() || e.create_disposition != etw::k_reg_created_new_key) return;
            evidence_.record_registry(regpath::normalize(e.key_name), nullptr, e.pid, role, e.timestamp, image);
            return;
        case EventKind::registry_delete_key:
            if (e.status != 0 || e.key_name.empty()) return;
            evidence_.record_registry(regpath::normalize(e.key_name), nullptr, e.pid, role, e.timestamp, image);
            return;
        case EventKind::registry_set_value:
        case EventKind::registry_delete_value:
            if (e.status != 0 || e.key_name.empty()) return;
            evidence_.record_registry(regpath::normalize(e.key_name), &e.value_name, e.pid, role, e.timestamp, image);
            return;
        default: return;
    }
}

Result<std::wstring> TrackingSession::attach_process(std::uint32_t pid) {
    if (finished_.load()) {
        return fail(Errc::conflict, "session already finished");
    }
    if (pid == 0 || pid == self_pid_) {
        return fail(Errc::invalid_argument, "invalid process id");
    }
    UM_TRY_ASSIGN(auto image, process::image_path(pid));
    UM_TRY_ASSIGN(const auto started, process::start_time(pid));
    // Only a process launched for this session can be a root: attaching a long-running
    // process (Explorer, a browser) would attribute all of its activity to the install.
    if (started + k_root_start_slack < session_.started_at) {
        return fail(Errc::precondition_failed, "the process started before the tracking session");
    }
    tree_.add_root(pid, image, started);
    return image;
}

TrackingSession::Live TrackingSession::live() const {
    Live l;
    l.etw = tracer_ != nullptr;
    l.tracked_processes = tree_.tracked_count();
    l.tracked_alive = tree_.any_tracked_alive();
    if (tracer_) {
        const auto s = tracer_->stats();
        l.events = s.events;
        l.events_lost = s.events_lost + s.buffers_lost;
    }
    return l;
}

Status TrackingSession::cancel() {
    if (finished_.exchange(true)) {
        return {};
    }
    if (tracer_) {
        (void)tracer_->stop();
    }
    db::SessionRepository sessions(db_);
    session_.state = SessionState::cancelled;
    session_.ended_at = now_filetime();
    return sessions.update(session_);
}

Result<InstallSession> TrackingSession::end() {
    if (finished_.exchange(true)) {
        return fail(Errc::conflict, "session already finished");
    }
    Result<InstallSession> r = fail(Errc::internal, "reconciliation did not run");
    try {
        r = reconcile_and_persist();
    } catch (const std::exception& ex) {
        r = fail(Errc::internal, std::string("unexpected exception during reconciliation: ") + ex.what());
    }
    if (tracer_) {
        (void)tracer_->stop();
    }
    if (!r) {
        mark_failed(r.error());
    }
    return r;
}

Result<InstallSession> TrackingSession::reconcile_and_persist() {
    report("settling", "waiting for delayed writes");
    std::this_thread::sleep_for(options_.settle);

    db::SessionRepository sessions(db_);
    session_.state = SessionState::reconciling;
    UM_TRY(sessions.update(session_));

    // ---- file-system delta (tracing continues until every delta has been read) ---------
    report("usn", "reading the change journal");
    track::NetChangeTracker files;
    json usn_stats = json::array();
    bool usn_incomplete = false;
    for (auto& vj : journals_) {
        UM_TRY_ASSIGN(const auto end_cursor, vj.journal.query(false));
        UM_TRY_ASSIGN(const auto delta, vj.journal.read_range(vj.start, end_cursor.next_usn));
        auto& journal = vj.journal;
        const auto built = snapshot::build_change_events(
            delta.records,
            [&journal](const snapshot::FileId128& id) -> std::optional<std::wstring> {
                auto p = journal.path_from_id(id);
                return p ? *p : std::nullopt;
            },
            [](const std::wstring& p) {
                return ::GetFileAttributesW(path::to_extended(p).c_str()) != INVALID_FILE_ATTRIBUTES;
            });
        for (const auto& e : built.events) {
            files.apply(e);
            if (e.kind == track::ChangeKind::rename) {
                // Kernel-File reports rename sources only: carry the writer to the destination.
                evidence_.alias_file(e.identity, e.new_identity);
            }
        }
        usn_incomplete = usn_incomplete || delta.truncated || delta.journal_reset || delta.record_limit_hit;
        if (delta.truncated || delta.journal_reset || delta.record_limit_hit) {
            warnings_.push_back(std::format("change journal on {} {}: some file changes may be missing",
                                            u8(vj.volume.root()),
                                            delta.journal_reset ? "was reset"
                                            : delta.truncated   ? "wrapped"
                                                                : "exceeded the record limit"));
        }
        if (built.unresolved_paths != 0) {
            warnings_.push_back(std::format("{} change-journal paths on {} could not be resolved",
                                            built.unresolved_paths, u8(vj.volume.root())));
        }
        usn_stats.push_back({{"volume", u8(vj.volume.root())},
                             {"records", built.records},
                             {"unresolved", built.unresolved_paths},
                             {"truncated", delta.truncated},
                             {"reset", delta.journal_reset},
                             {"limitHit", delta.record_limit_hit}});
    }

    for (const auto& before : dirs_before_) {
        UM_TRY_ASSIGN(const auto after, snapshot::take_dir_snapshot(before.root, [&](std::wstring_view p) {
                          return noise_->evaluate_file(p).excluded;
                      }));
        for (const auto& e : snapshot::diff_dir_snapshots(before, after)) {
            files.apply(e);
        }
    }

    // ---- registry and system delta -------------------------------------------------------
    report("registry", "diffing the registry");
    snapshot::SnapshotOptions reg_opts;
    reg_opts.skip_subtree = [noise = noise_](std::wstring_view p) { return noise->excludes_registry_subtree(p); };
    UM_TRY_ASSIGN(const auto registry_after, snapshot::take_registry_snapshot(registry_roots_, reg_opts));
    const auto registry_changes = snapshot::diff_registry(registry_before_, registry_after);

    report("system", "diffing services, tasks, firewall rules, certificates and WMI subscriptions");
    auto sys_opts = options_.system;
    sys_opts.user_sid = options_.user_sid;
    UM_TRY_ASSIGN(const auto system_after, snapshot::take_system_snapshot(sys_opts));
    const auto system_changes = snapshot::diff_system(system_before_, system_after);
    for (const auto& w : system_after.warnings) {
        warnings_.push_back(w);
    }

    // ---- stop tracing: every delta source has been read ----------------------------------
    json stats = json::object();
    if (tracer_) {
        UM_TRY(tracer_->stop());
        const auto s = tracer_->stats();
        session_.etw_events_lost = s.events_lost;
        session_.etw_buffers_lost = s.buffers_lost;
        stats["etw"] = {{"events", s.events},           {"ignored", s.ignored},
                        {"eventsLost", s.events_lost},  {"buffersLost", s.buffers_lost},
                        {"evidence", evidence_.size()}, {"evidenceDropped", evidence_.dropped()}};
    }
    stats["usn"] = {{"volumes", usn_stats}, {"incomplete", usn_incomplete}};

    // ---- correlation context --------------------------------------------------------------
    report("reconcile", "attributing changes");
    CorrelationContext ctx;
    ctx.etw_active = tracer_ != nullptr;
    ctx.etw_lossy = session_.etw_events_lost + session_.etw_buffers_lost + evidence_.dropped() > 0;

    std::map<std::string, std::int64_t> noise_counts;
    std::vector<track::NetChange> file_changes;
    for (auto& c : files.results()) {
        if (c.object_class != track::ObjectClass::file && c.object_class != track::ObjectClass::directory) {
            continue;
        }
        if (c.identity.starts_with(L"\\\\?\\unresolved\\")) {
            continue;  // counted in the USN warnings
        }
        const auto verdict = noise_->evaluate_file(c.identity);
        if (verdict.excluded) {
            ++noise_counts[verdict.rule_id];
            continue;
        }
        if (c.state == track::NetState::created) {
            const auto key = path::key(c.identity);
            ctx.created_file_keys.insert(key);
            // A directory created by the installer tree defines its footprint; ancestors and
            // pre-existing shared folders never do.
            if (c.object_class == track::ObjectClass::directory) {
                const auto ev = evidence_.file(c.identity);
                if (ev && ev->tracked && !ev->other) {
                    ctx.created_dirs.insert(key);
                }
            }
        }
        file_changes.push_back(std::move(c));
    }

    // Uninstall entries are trusted only when the installer tree (or a broker) wrote them;
    // without tracing, only when the entry key itself was created in this session.
    std::set<std::wstring> created_keys;
    for (const auto& c : registry_changes) {
        if (c.kind == RegistryArtifactKind::key && c.op == OpType::created) {
            created_keys.insert(regpath::key(regpath::resolve_user_aliases(c.key_path, options_.user_sid)));
        }
    }
    std::vector<snapshot::UninstallEntryInfo> entries;
    for (auto& e : snapshot::extract_uninstall_entries(registry_changes)) {
        const auto path = regpath::resolve_user_aliases(e.key_path, options_.user_sid);
        if (noise_->evaluate_registry(path).excluded) {
            continue;
        }
        const bool ok = ctx.etw_active ? (trusted(evidence_.registry_key(path)) ||
                                          trusted(evidence_.registry_value(path, L"DisplayName")))
                                       : created_keys.contains(regpath::key(path));
        if (ok) {
            entries.push_back(std::move(e));
        } else {
            warnings_.push_back("ignored uninstall entry not written by the installer: " + u8(path));
        }
    }
    const snapshot::UninstallEntryInfo* primary = nullptr;
    for (const auto& e : entries) {
        if (e.display_name.empty()) continue;
        if (primary == nullptr || (primary->system_component && !e.system_component)) {
            primary = &e;
        }
    }
    if (primary != nullptr) {
        session_.product_name = primary->display_name;
        session_.publisher = primary->publisher;
        session_.product_version = primary->display_version;
        session_.install_location = primary->install_location;
        session_.uninstall_string = primary->uninstall_string;
        session_.quiet_uninstall_string = primary->quiet_uninstall_string;
        session_.uninstall_key_path = primary->key_path;
        session_.msi_product_code = primary->msi_product_code;
    }
    for (const auto* name : {&session_.display_name, &session_.product_name, &session_.publisher,
                             &options_.expected_product_name, &options_.expected_publisher}) {
        ctx.add_name_tokens(*name);
    }
    // Install locations count only if the directory itself was created in this session.
    auto add_location = [&](const std::wstring& raw) {
        if (raw.empty()) return;
        const auto loc = path::normalize(path::expand_environment(raw));
        if (!ctx.created_file_keys.contains(path::key(loc))) {
            return;
        }
        if (!ctx.add_location(loc)) {
            warnings_.push_back("install location rejected as a shared folder: " + u8(loc));
        }
    };
    for (const auto& e : entries) add_location(e.install_location);
    add_location(options_.install_location_hint);

    // ---- file artifacts ------------------------------------------------------------------
    std::vector<FileArtifact> file_artifacts;
    std::size_t vanished = 0;
    for (const auto& c : file_changes) {
        FileArtifact a;
        a.session_id = session_.id;
        a.path = c.identity;
        a.op = track::to_op_type(c.state);
        a.is_directory = c.object_class == track::ObjectClass::directory;
        a.renamed_from = c.renamed_from;
        a.renamed_origin_modified = c.origin_modified;
        if (a.op != OpType::deleted) {
            fs::QueryOptions q;
            q.compute_hash = !a.is_directory;
            q.max_hash_bytes = options_.max_hash_bytes;
            auto st = fs::query_file_state(a.path, q);
            if (!st) {
                warnings_.push_back("cannot inspect " + u8(a.path) + ": " + st.error().describe());
            } else if (!st->exists) {
                if (a.op == OpType::created) {
                    ++vanished;  // removed after the journal window
                    continue;
                }
                a.op = OpType::deleted;
            } else {
                a.is_directory = st->is_directory;
                a.file_attributes = st->attributes;
                a.is_reparse_point = st->is_reparse_point;
                if (st->is_reparse_point) {
                    a.reparse_tag = st->reparse_tag;
                    if (st->reparse) a.reparse_target = st->reparse->target();
                }
                if (!st->is_directory) {
                    a.post_install_size = st->size;
                    a.post_install_sha256 = st->sha256;
                }
                a.post_install_mtime = st->last_write_time;
                a.hard_link_count = st->link_count;
                a.volume_serial = static_cast<std::uint32_t>(st->volume_serial);
                a.file_reference = st->file_id;
            }
        }
        const auto decision = decide_file(evidence_.file(a.path), a.path, ctx);
        a.provenance = provenance_of(decision, c.first_seen, c.last_seen);
        file_artifacts.push_back(a);

        // Alternate data streams of new files belong to the install as well.
        if (a.op == OpType::created && !a.is_directory && !a.is_reparse_point) {
            if (auto streams = fs::list_streams(a.path)) {
                for (const auto& stream : *streams) {
                    FileArtifact s = a;
                    s.stream_name = stream;
                    fs::QueryOptions q;
                    q.compute_hash = true;
                    q.max_hash_bytes = options_.max_hash_bytes;
                    if (auto sst = fs::query_file_state(a.path + L":" + stream, q); sst && sst->exists) {
                        s.post_install_size = sst->size;
                        s.post_install_sha256 = sst->sha256;
                    } else {
                        s.post_install_size.reset();
                        s.post_install_sha256.reset();
                    }
                    file_artifacts.push_back(std::move(s));
                }
            }
        }
    }

    // ---- registry artifacts --------------------------------------------------------------
    std::vector<RegistryArtifact> registry_artifacts;
    std::int64_t registry_noise = 0;
    for (const auto& c : registry_changes) {
        const auto path = regpath::resolve_user_aliases(c.key_path, options_.user_sid);
        const auto verdict = noise_->evaluate_registry(path, c.value_name ? &*c.value_name : nullptr);
        if (verdict.excluded) {
            ++registry_noise;
            continue;
        }
        const auto parts = regpath::split_root(path);
        if (parts.root != L"HKLM" && parts.root != L"HKU") {
            warnings_.push_back("registry change outside HKLM/HKU ignored: " + u8(path));
            continue;
        }
        RegistryArtifact a;
        a.session_id = session_.id;
        a.hive = parts.root;
        a.subkey = parts.subkey;
        a.kind = c.kind;
        a.value_name = c.value_name;
        a.wow64_view = regpath::is_wow64_path(path) ? 32 : 64;
        a.op = c.op;
        a.before = c.before;
        a.after = c.after;
        const auto evidence = c.kind == RegistryArtifactKind::key ? evidence_.registry_key(path)
                                                                  : evidence_.registry_value(path, *c.value_name);
        const auto decision = decide_registry(evidence, path, c.after ? c.after : c.before, ctx);
        a.provenance = provenance_of(decision, evidence ? evidence->first : 0, evidence ? evidence->last : 0);
        registry_artifacts.push_back(std::move(a));
    }

    // ---- system artifacts ----------------------------------------------------------------
    std::vector<SystemArtifact> system_artifacts;
    std::set<std::pair<SystemArtifactType, std::wstring>> seen;
    wchar_t windows_dir[MAX_PATH] = {};
    ::GetWindowsDirectoryW(windows_dir, MAX_PATH);
    const std::wstring tasks_dir = std::wstring(windows_dir) + L"\\System32\\Tasks";

    auto add_system = [&](SystemArtifactType type, const std::wstring& identifier, OpType op,
                          const std::optional<json>& before, const std::optional<json>& after,
                          const std::optional<Evidence>& evidence) {
        if (!seen.insert({type, str::to_upper(identifier)}).second) {
            return;
        }
        SystemArtifact a;
        a.session_id = session_.id;
        a.type = type;
        a.identifier = identifier;
        a.op = op;
        if (op != OpType::created) a.before_json = dump(before ? *before : json::object());
        if (op != OpType::deleted) a.after_json = dump(after ? *after : json::object());
        const json state = after ? *after : (before ? *before : json::object());
        const auto decision = decide_system(type, identifier, state, evidence, ctx);
        a.provenance = provenance_of(decision, evidence ? evidence->first : 0, evidence ? evidence->last : 0);
        system_artifacts.push_back(std::move(a));
    };

    for (const auto& c : system_changes) {
        std::optional<Evidence> evidence;
        if (c.type == SystemArtifactType::service) {
            const auto key = L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + c.identifier;
            if (noise_->evaluate_registry(key).excluded) continue;
            evidence = evidence_.registry_key(key);
        } else if (c.type == SystemArtifactType::scheduled_task) {
            const auto file = tasks_dir + c.identifier;
            if (noise_->evaluate_file(file).excluded) continue;
            evidence = evidence_.file(file);
        }
        add_system(c.type, c.identifier, c.op, c.before, c.after, evidence);
    }
    for (const auto& c : snapshot::classify_registry_changes(registry_changes)) {
        const auto key_path = regpath::resolve_user_aliases(c.key_path, options_.user_sid);
        const auto identifier = c.type == SystemArtifactType::environment_variable
                                    ? c.identifier
                                    : regpath::resolve_user_aliases(c.identifier, options_.user_sid);
        const auto* value = c.value_name ? &*c.value_name : nullptr;
        if (noise_->evaluate_registry(key_path, value).excluded) continue;
        // Exact level: value evidence for value-defined artifacts, key evidence otherwise.
        const auto evidence = value != nullptr ? evidence_.registry_value(key_path, *value)
                                               : evidence_.registry_key(key_path);
        add_system(c.type, identifier, c.op, c.before, c.after, evidence);
    }

    // ---- processes -----------------------------------------------------------------------
    std::vector<SessionProcess> processes;
    for (const auto& p : tree_.session_processes()) {
        SessionProcess sp;
        sp.session_id = session_.id;
        sp.pid = p.pid;
        if (p.parent_pid != 0) sp.parent_pid = p.parent_pid;
        sp.image_path = p.image;
        sp.command_line = p.command_line;
        sp.started_at = p.started_at != 0 ? p.started_at : session_.started_at;
        sp.ended_at = p.ended_at;
        sp.exit_code = p.exit_code;
        sp.is_root = p.root;
        sp.is_broker = p.broker && !p.tracked;
        processes.push_back(std::move(sp));
    }

    // ---- persist -------------------------------------------------------------------------
    report("persist", "saving the install manifest");
    auto count_ops = [](const auto& items) {
        std::int64_t created = 0, modified = 0, deleted = 0, excluded = 0;
        for (const auto& i : items) {
            created += i.op == OpType::created;
            modified += i.op == OpType::modified;
            deleted += i.op == OpType::deleted;
            excluded += i.provenance.excluded;
        }
        return json{{"created", created}, {"modified", modified}, {"deleted", deleted}, {"excluded", excluded}};
    };
    json noise_json = json::object();
    for (const auto& [rule, n] : noise_counts) noise_json[rule] = n;
    stats["files"] = count_ops(file_artifacts);
    stats["files"]["noise"] = std::move(noise_json);
    stats["files"]["vanished"] = vanished;
    stats["registry"] = count_ops(registry_artifacts);
    stats["registry"]["noise"] = registry_noise;
    stats["registry"]["keysBefore"] = registry_before_.key_count;
    stats["registry"]["keysAfter"] = registry_after.key_count;
    stats["registry"]["unreadable"] = registry_after.errors;
    stats["system"] = count_ops(system_artifacts);
    stats["processes"] = processes.size();
    stats["warnings"] = json::array();
    for (const auto& w : warnings_) stats["warnings"].push_back(w);
    stats["durationMs"] =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started_).count();

    db::ArtifactRepository repo(db_);
    UM_TRY_ASSIGN(auto tx, db_.transaction());
    UM_TRY(repo.insert_files(file_artifacts));
    UM_TRY(repo.insert_registry(registry_artifacts));
    UM_TRY(repo.insert_system(system_artifacts));
    UM_TRY(repo.insert_processes(processes));
    session_.state = SessionState::completed;
    session_.ended_at = now_filetime();
    session_.stats_json = dump(stats);
    UM_TRY(sessions.update(session_));
    db::AuditLog audit(db_);
    db::AuditEntry entry;
    entry.session_id = session_.id;
    entry.stage = 0;
    entry.actor_sid = u8(options_.user_sid);
    entry.action = "tracking.completed";
    entry.target = u8(session_.display_name);
    entry.outcome = db::AuditOutcome::success;
    entry.detail_json = dump(json{{"files", file_artifacts.size()},
                                  {"registry", registry_artifacts.size()},
                                  {"system", system_artifacts.size()}});
    UM_TRY(audit.append(std::move(entry)).transform([](std::int64_t) {}));
    UM_TRY(tx.commit());
    report("done", "manifest saved", 100);
    return session_;
}

}  // namespace unmark::reconcile
