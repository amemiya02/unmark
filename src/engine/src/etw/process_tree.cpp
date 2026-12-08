#include "unmark/etw/process_tree.hpp"

#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/process_info.hpp"
#include "unmark/core/strings.hpp"

namespace unmark::etw {

namespace {

// Tolerance for timestamps of events delivered from different CPUs.
constexpr FileTime k_clock_slack = 2 * k_filetime_ticks_per_second / 1000;  // 2 ms

const std::vector<std::wstring>& broker_directories() {
    static const std::vector<std::wstring> dirs = [] {
        wchar_t windows[MAX_PATH] = {};
        ::GetWindowsDirectoryW(windows, MAX_PATH);
        const std::wstring w = path::normalize(windows);
        std::vector<std::wstring> d;
        for (const auto* sub : {L"System32", L"SysWOW64", L"servicing", L"System32\\wbem", L"SysWOW64\\wbem"}) {
            d.push_back(path::key(w + L"\\" + sub));
        }
        return d;
    }();
    return dirs;
}

}  // namespace

const std::vector<std::wstring>& default_broker_images() {
    static const std::vector<std::wstring> k_brokers{
        L"msiexec.exe",          // Windows Installer service + custom action servers
        L"TrustedInstaller.exe", // servicing
        L"services.exe",         // SCM: CreateService writes the Services key
        L"svchost.exe",          // Task Scheduler, firewall (MpsSvc/BFE), Winmgmt
        L"DrvInst.exe",          // driver package installation
        L"WmiPrvSE.exe",         // WMI providers (permanent subscriptions)
    };
    return k_brokers;
}

ProcessTree::ProcessTree(std::vector<std::wstring> broker_images) {
    for (auto& b : broker_images) {
        brokers_.push_back(str::to_upper(b));
    }
}

bool ProcessTree::is_broker_image(std::wstring_view image) const {
    const auto normalized = path::normalized_key(image);
    const auto name = std::wstring(path::filename(normalized));
    if (std::find(brokers_.begin(), brokers_.end(), name) == brokers_.end()) {
        return false;
    }
    // Only the system copy counts: a "svchost.exe" elsewhere is just a process.
    const auto dir = std::wstring(path::parent(normalized));
    const auto& dirs = broker_directories();
    return std::find(dirs.begin(), dirs.end(), dir) != dirs.end();
}

void ProcessTree::seed_running_processes() {
    wil::unique_handle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap || snap.get() == INVALID_HANDLE_VALUE) {
        return;
    }
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!::Process32FirstW(snap.get(), &pe)) {
        return;
    }
    do {
        // The snapshot only has bare names; brokers need the full path.
        auto image = process::image_path(pe.th32ProcessID).value_or(std::wstring(pe.szExeFile));
        seed(pe.th32ProcessID, pe.th32ParentProcessID, std::move(image));
    } while (::Process32NextW(snap.get(), &pe));
}

void ProcessTree::seed(std::uint32_t pid, std::uint32_t parent_pid, std::wstring image) {
    std::scoped_lock lock(mutex_);
    if (live_.contains(pid)) {
        return;
    }
    ProcessRecord r;
    r.pid = pid;
    r.parent_pid = parent_pid;
    r.broker = is_broker_image(image);
    r.image = std::move(image);
    live_.emplace(pid, std::move(r));
}

void ProcessTree::mark_descendants_locked(std::uint32_t pid) {
    std::vector<std::uint32_t> stack{pid};
    while (!stack.empty()) {
        const auto cur = stack.back();
        stack.pop_back();
        const auto parent = live_.find(cur);
        if (parent == live_.end()) {
            continue;
        }
        for (auto& [child_pid, rec] : live_) {
            if (rec.parent_pid != cur || rec.tracked || child_pid == cur) {
                continue;
            }
            // A child must have started while this parent existed. Seeded records have no
            // start time, so their parent PID may be stale (reused): never adopt them.
            const auto& p = parent->second;
            if (rec.started_at == 0 || (p.started_at != 0 && rec.started_at + k_clock_slack < p.started_at) ||
                (p.ended_at && rec.started_at > *p.ended_at + k_clock_slack)) {
                continue;
            }
            rec.tracked = true;
            stack.push_back(child_pid);
        }
    }
}

void ProcessTree::add_root(std::uint32_t pid, std::wstring image, FileTime started_at) {
    std::scoped_lock lock(mutex_);
    auto& r = live_[pid];
    r.pid = pid;
    if (!image.empty()) {
        r.image = std::move(image);
    }
    if (started_at != 0) {
        r.started_at = started_at;
    }
    r.tracked = true;
    r.root = true;
    r.broker = r.broker || is_broker_image(r.image);
    mark_descendants_locked(pid);
}

void ProcessTree::on_start(std::uint32_t pid, std::uint32_t parent_pid, FileTime ts, std::wstring image,
                           std::wstring command_line) {
    std::scoped_lock lock(mutex_);
    if (const auto it = live_.find(pid); it != live_.end()) {
        // PID reused (the stop event was lost or arrives later): archive the previous record.
        if (it->second.tracked || it->second.broker) {
            exited_.push_back(it->second);
        }
        live_.erase(it);
    }
    ProcessRecord r;
    r.pid = pid;
    r.parent_pid = parent_pid;
    r.started_at = ts;
    r.image = std::move(image);
    r.command_line = std::move(command_line);
    r.broker = is_broker_image(r.image);
    // Inherit tracking only from the process that owned the parent PID when this one was
    // created (it must have been alive at that time).
    if (const auto* parent = record_at_locked(parent_pid, ts); parent != nullptr && parent->tracked) {
        r.tracked = true;
    }
    live_.emplace(pid, std::move(r));
}

void ProcessTree::on_stop(std::uint32_t pid, FileTime ts, std::uint32_t exit_code) {
    std::scoped_lock lock(mutex_);
    const auto it = live_.find(pid);
    if (it == live_.end()) {
        return;
    }
    // Tracked/broker records stay until their PID is reused: their late events (other CPUs)
    // must still resolve to them.
    it->second.ended_at = ts;
    it->second.exit_code = exit_code;
    if (!it->second.tracked && !it->second.broker) {
        live_.erase(it);
    }
}

void ProcessTree::enrich(std::uint32_t pid, std::wstring image, std::wstring command_line) {
    std::scoped_lock lock(mutex_);
    const auto it = live_.find(pid);
    if (it == live_.end()) {
        return;
    }
    if (!image.empty()) {
        it->second.image = std::move(image);
        it->second.broker = it->second.broker || is_broker_image(it->second.image);
    }
    if (!command_line.empty()) {
        it->second.command_line = std::move(command_line);
    }
}

const ProcessRecord* ProcessTree::record_at_locked(std::uint32_t pid, FileTime ts) const {
    auto covers = [&](const ProcessRecord& r) {
        if (ts == 0) return true;
        if (r.started_at != 0 && ts + k_clock_slack < r.started_at) return false;
        if (r.ended_at && ts > *r.ended_at + k_clock_slack) return false;
        return true;
    };
    if (const auto it = live_.find(pid); it != live_.end() && covers(it->second)) {
        return &it->second;
    }
    for (auto it = exited_.rbegin(); it != exited_.rend(); ++it) {
        if (it->pid == pid && covers(*it)) {
            return &*it;
        }
    }
    return nullptr;
}

bool ProcessTree::is_tracked(std::uint32_t pid) const {
    std::scoped_lock lock(mutex_);
    const auto it = live_.find(pid);
    return it != live_.end() && it->second.tracked;
}

bool ProcessTree::is_broker(std::uint32_t pid) const {
    std::scoped_lock lock(mutex_);
    const auto it = live_.find(pid);
    return it != live_.end() && it->second.broker;
}

bool ProcessTree::is_tracked_at(std::uint32_t pid, FileTime ts) const {
    std::scoped_lock lock(mutex_);
    const auto* r = record_at_locked(pid, ts);
    return r != nullptr && r->tracked;
}

bool ProcessTree::is_broker_at(std::uint32_t pid, FileTime ts) const {
    std::scoped_lock lock(mutex_);
    const auto* r = record_at_locked(pid, ts);
    return r != nullptr && r->broker;
}

std::optional<ProcessRecord> ProcessTree::live(std::uint32_t pid) const {
    std::scoped_lock lock(mutex_);
    const auto it = live_.find(pid);
    if (it == live_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::wstring ProcessTree::image_of(std::uint32_t pid) const {
    std::scoped_lock lock(mutex_);
    const auto it = live_.find(pid);
    return it == live_.end() ? std::wstring{} : it->second.image;
}

std::vector<ProcessRecord> ProcessTree::session_processes() const {
    std::scoped_lock lock(mutex_);
    std::vector<ProcessRecord> out = exited_;
    for (const auto& [pid, r] : live_) {
        // Brokers that merely existed are not interesting; only those that started during
        // the session (they have a start time) or tracked processes are reported.
        if (r.tracked || (r.broker && r.started_at != 0)) {
            out.push_back(r);
        }
    }
    std::sort(out.begin(), out.end(), [](const ProcessRecord& a, const ProcessRecord& b) {
        return a.started_at != b.started_at ? a.started_at < b.started_at : a.pid < b.pid;
    });
    return out;
}

std::size_t ProcessTree::tracked_count() const {
    std::scoped_lock lock(mutex_);
    std::size_t n = 0;
    for (const auto& [pid, r] : live_) {
        n += r.tracked ? 1 : 0;
    }
    for (const auto& r : exited_) {
        n += r.tracked ? 1 : 0;
    }
    return n;
}

bool ProcessTree::any_tracked_alive() const {
    std::scoped_lock lock(mutex_);
    return std::any_of(live_.begin(), live_.end(),
                       [](const auto& kv) { return kv.second.tracked && !kv.second.ended_at.has_value(); });
}

}  // namespace unmark::etw
