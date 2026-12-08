#pragma once
// Installer process tree tracking.
//
// A process is "tracked" when it is a root attached by the client (the launched installer)
// or was started by a tracked process. UAC elevation through AppInfo re-parents the elevated
// process onto the requester, and children started after their parent exited are still
// matched by the recorded parent PID, so both are covered. PID reuse is handled by keying
// live processes by PID and archiving the previous record when a PID starts again.
//
// "Brokers" are system processes that perform work on behalf of installers (msiexec service
// instances, TrustedInstaller, the SCM, Task Scheduler and firewall hosts); their writes are
// attributed through correlation rather than process ancestry.

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "unmark/core/time.hpp"

namespace unmark::etw {

struct ProcessRecord {
    std::uint32_t pid = 0;
    std::uint32_t parent_pid = 0;
    FileTime started_at = 0;
    std::optional<FileTime> ended_at;
    std::optional<std::uint32_t> exit_code;
    std::wstring image;          // DOS path when known
    std::wstring command_line;
    bool tracked = false;
    bool root = false;
    bool broker = false;
};

// Image file names treated as brokers (case-insensitive). A process is a broker only when its
// full image path is the system copy (System32 / SysWOW64 / servicing / wbem).
[[nodiscard]] const std::vector<std::wstring>& default_broker_images();

class ProcessTree {
public:
    explicit ProcessTree(std::vector<std::wstring> broker_images = default_broker_images());

    // Records the processes that are already running (image names from a toolhelp snapshot)
    // so brokers started before the session are recognized.
    void seed_running_processes();
    void seed(std::uint32_t pid, std::uint32_t parent_pid, std::wstring image);

    // Marks `pid` (and every live descendant already known) as tracked.
    void add_root(std::uint32_t pid, std::wstring image = {}, FileTime started_at = 0);

    void on_start(std::uint32_t pid, std::uint32_t parent_pid, FileTime ts, std::wstring image,
                  std::wstring command_line = {});
    void on_stop(std::uint32_t pid, FileTime ts, std::uint32_t exit_code);
    // Fills in details queried from the live process after its start event.
    void enrich(std::uint32_t pid, std::wstring image, std::wstring command_line);

    [[nodiscard]] bool is_tracked(std::uint32_t pid) const;
    [[nodiscard]] bool is_broker(std::uint32_t pid) const;
    // Role of the process that owned the PID at time ts (handles PID reuse and events that
    // are delivered out of order across CPUs).
    [[nodiscard]] bool is_tracked_at(std::uint32_t pid, FileTime ts) const;
    [[nodiscard]] bool is_broker_at(std::uint32_t pid, FileTime ts) const;
    [[nodiscard]] std::optional<ProcessRecord> live(std::uint32_t pid) const;
    [[nodiscard]] std::wstring image_of(std::uint32_t pid) const;

    // Every tracked or broker process seen during the session (live and exited).
    [[nodiscard]] std::vector<ProcessRecord> session_processes() const;
    [[nodiscard]] std::size_t tracked_count() const;
    [[nodiscard]] bool any_tracked_alive() const;

    [[nodiscard]] bool is_broker_image(std::wstring_view image) const;

private:
    void mark_descendants_locked(std::uint32_t pid);
    [[nodiscard]] const ProcessRecord* record_at_locked(std::uint32_t pid, FileTime ts) const;

    mutable std::mutex mutex_;
    std::vector<std::wstring> brokers_;   // upper-cased file names
    std::map<std::uint32_t, ProcessRecord> live_;
    std::vector<ProcessRecord> exited_;   // only tracked/broker records are kept
};

}  // namespace unmark::etw
