#pragma once
// Windows Restart Manager: which processes hold files open, and graceful shutdown/restart
// of them (including Explorer when a locked shell extension must be removed).

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/core/time.hpp"

namespace unmark::uninstall {

enum class AppType : std::uint8_t { unknown = 0, main_window, other_window, service, explorer, console, critical };

struct LockingProcess {
    std::uint32_t pid = 0;
    std::wstring name;
    std::wstring service_name;
    AppType type = AppType::unknown;
    bool restartable = false;
    FileTime start_time = 0;
};

struct LockReport {
    std::vector<LockingProcess> processes;
    bool reboot_required = false;  // a critical process or the system holds a resource
};

// One Restart Manager session with a fixed set of registered files.
class RestartManagerSession {
public:
    [[nodiscard]] static Result<std::unique_ptr<RestartManagerSession>> create(std::span<const std::wstring> paths);
    ~RestartManagerSession();
    RestartManagerSession(const RestartManagerSession&) = delete;
    RestartManagerSession& operator=(const RestartManagerSession&) = delete;

    [[nodiscard]] Result<LockReport> query();
    // Asks the locking applications to close (WM_QUERYENDSESSION / service stop). With
    // `force`, unresponsive applications are terminated. Only applications are shut down
    // when `only_restartable` is set.
    [[nodiscard]] Status shutdown(bool force, bool only_restartable);
    // Restarts the applications shut down by this session (e.g. Explorer).
    [[nodiscard]] Status restart();

private:
    RestartManagerSession() = default;
    std::uint32_t handle_ = 0;
    bool open_ = false;
};

[[nodiscard]] Result<LockReport> query_locks(std::span<const std::wstring> paths);

}  // namespace unmark::uninstall
