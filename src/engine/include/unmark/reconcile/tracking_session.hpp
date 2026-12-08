#pragma once
// One install-tracking session: baseline -> (installer runs) -> reconcile -> manifest.
//
//   begin()   USN cursors per volume, directory snapshots for scan roots, registry and
//             system baselines, then the real-time ETW session (process tree + evidence).
//   attach()  marks the launched installer (usually created suspended) as a tracked root.
//   end()     settles, stops ETW, reads the USN delta, diffs every snapshot, folds all file
//             events through the net-change state machine, drops OS noise, attributes every
//             remaining change, inspects post-install file state (SHA-256, reparse data, ADS)
//             and persists the manifest in a single transaction.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/core/types.hpp"
#include "unmark/etw/etw_tracer.hpp"
#include "unmark/etw/process_tree.hpp"
#include "unmark/persist/sqlite.hpp"
#include "unmark/reconcile/attribution.hpp"
#include "unmark/snapshot/dir_snapshot.hpp"
#include "unmark/snapshot/registry_snapshot.hpp"
#include "unmark/snapshot/system_collectors.hpp"
#include "unmark/snapshot/usn_journal.hpp"
#include "unmark/snapshot/volumes.hpp"
#include "unmark/track/noise_filter.hpp"

namespace unmark::reconcile {

struct TrackingOptions {
    std::wstring display_name;
    std::wstring installer_path;
    // SHA-256 of the installer computed by the caller (the service hashes it while
    // impersonating the client, so SYSTEM never reads a file the client could not).
    std::optional<std::string> installer_sha256;
    std::wstring expected_product_name;
    std::wstring expected_publisher;
    std::wstring install_location_hint;
    std::wstring user_sid;                 // installing user (HKU hive); empty: process user

    bool capture_etw = true;               // requires administrator rights
    bool use_usn = true;                   // requires administrator rights
    std::vector<std::wstring> volume_roots;  // empty: every fixed journaled volume
    std::vector<std::wstring> scan_roots;    // directory-snapshot roots (non-journaled media)
    std::vector<snapshot::RegistryRoot> registry_roots;  // empty: default roots for user_sid
    snapshot::CollectorOptions system;     // which system collectors run

    std::chrono::milliseconds settle{2000};
    std::uint64_t max_hash_bytes = 512ull * 1024 * 1024;
};

struct TrackingProgress {
    std::string phase;     // baseline, tracing, settling, usn, registry, system, reconcile, persist, done
    std::string message;
    std::optional<int> percent;
};
using ProgressFn = std::function<void(const TrackingProgress&)>;

class TrackingSession {
public:
    [[nodiscard]] static Result<std::unique_ptr<TrackingSession>> begin(
        db::Database& db, TrackingOptions options, std::shared_ptr<const track::NoiseFilter> noise,
        ProgressFn progress = {});

    TrackingSession(const TrackingSession&) = delete;
    TrackingSession& operator=(const TrackingSession&) = delete;
    ~TrackingSession();

    [[nodiscard]] SessionId id() const noexcept { return session_.id; }
    [[nodiscard]] const InstallSession& session() const noexcept { return session_; }

    // Marks `pid` as a root of the tracked process tree; returns its image path.
    [[nodiscard]] Result<std::wstring> attach_process(std::uint32_t pid);

    // Overrides TrackingOptions::settle for the coming end() call.
    void set_settle(std::chrono::milliseconds settle) noexcept { options_.settle = settle; }

    [[nodiscard]] Result<InstallSession> end();
    [[nodiscard]] Status cancel();
    [[nodiscard]] bool finished() const noexcept { return finished_.load(); }

    struct Live {
        bool etw = false;
        std::size_t tracked_processes = 0;
        bool tracked_alive = false;
        std::uint64_t events = 0;
        std::uint64_t events_lost = 0;
    };
    [[nodiscard]] Live live() const;

    // ETW event entry point (public for tests that replay synthetic events).
    void on_etw_event(const etw::EtwEvent& e);

private:
    TrackingSession(db::Database& db, TrackingOptions options, std::shared_ptr<const track::NoiseFilter> noise,
                    ProgressFn progress);

    [[nodiscard]] Status start();
    [[nodiscard]] Result<InstallSession> reconcile_and_persist();
    void report(std::string phase, std::string message, std::optional<int> percent = std::nullopt);
    [[nodiscard]] Role role_of(std::uint32_t pid, FileTime ts) const;
    [[nodiscard]] std::optional<std::wstring> to_dos(const std::wstring& nt_path) const;
    void mark_failed(const Error& e);

    struct VolumeJournal {
        snapshot::VolumeInfo volume;
        snapshot::UsnJournal journal;
        snapshot::UsnCursor start;
    };

    db::Database& db_;
    TrackingOptions options_;
    std::shared_ptr<const track::NoiseFilter> noise_;
    ProgressFn progress_;
    InstallSession session_;
    std::uint32_t self_pid_ = 0;
    std::wstring installer_key_;  // normalized key of options_.installer_path (auto-attach)

    std::vector<VolumeJournal> journals_;
    std::vector<snapshot::DirSnapshot> dirs_before_;
    std::vector<snapshot::RegistryRoot> registry_roots_;
    snapshot::RegistrySnapshot registry_before_;
    snapshot::SystemSnapshot system_before_;

    std::unique_ptr<etw::EtwTracer> tracer_;
    std::optional<snapshot::DevicePathMapper> mapper_;
    etw::ProcessTree tree_;
    AttributionIndex evidence_;
    mutable std::mutex file_objects_mutex_;
    std::unordered_map<std::uint64_t, std::wstring> file_objects_;  // tracked/broker FILE_OBJECT -> path

    std::vector<std::string> warnings_;
    std::chrono::steady_clock::time_point started_;
    std::atomic<bool> finished_{false};
};

}  // namespace unmark::reconcile
