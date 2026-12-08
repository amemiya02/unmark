#pragma once
// Stage 1: the application's own uninstaller (UninstallString / QuietUninstallString or
// msiexec /x {ProductCode}), so licenses, drivers and cloud hooks are unregistered by the
// vendor's logic before any manifest-driven cleanup.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>

#include "unmark/core/error.hpp"
#include "unmark/core/types.hpp"

namespace unmark::uninstall {

struct UninstallCommand {
    std::wstring executable;     // absolute path
    std::wstring arguments;
    bool is_msi = false;
    bool quiet = false;
    // RunAs::interactive_user runs as this user (the session's installing user) and fails
    // when that user has no interactive logon. Empty: the active console user.
    std::wstring user_sid;
    [[nodiscard]] std::wstring command_line() const;
};

[[nodiscard]] Result<UninstallCommand> build_uninstall_command(const InstallSession& session, bool prefer_quiet);

enum class RunAs : std::uint8_t {
    current_context = 1,   // the calling process' token (LocalSystem inside the service)
    interactive_user,      // the active console user's token, on their desktop
};

// Chooses the security context. Commands that could run or load code a standard user can
// modify (see command_targets_user_writable), per-user installs (HKU uninstall keys) and
// non-quiet (UI) uninstallers run as the interactive user: a SYSTEM process must never
// execute user-controlled code.
[[nodiscard]] RunAs choose_run_as(const InstallSession& session, const UninstallCommand& command);
// Same decision for an explicit context (`as_system`: the caller runs as LocalSystem).
[[nodiscard]] RunAs choose_run_as(const InstallSession& session, const UninstallCommand& command, bool as_system);

// True when anyone but SYSTEM, Administrators, TrustedInstaller or CREATOR OWNER could change
// what `executable` runs, judged from owners and DACLs (not from one user's token): the file
// grants write/append/WRITE_DAC/WRITE_OWNER/DELETE, its directory additionally add-file /
// add-subdirectory / delete-child (DLL and .local planting), or any higher ancestor
// WRITE_DAC/WRITE_OWNER/DELETE/delete-child (replacing a path component); or one of them
// has another owner, is a link, or cannot be inspected (fail safe).
[[nodiscard]] bool is_user_writable_path(const std::wstring& executable);

// True when running `command` as SYSTEM could execute or load something a standard user
// controls. The arguments are split with CommandLineToArgvW rules, then:
//   * the executable is user-writable (is_user_writable_path);
//   * an argument is or contains an absolute path ("C:\x", "KEY=C:\x", "/opt:C:\x",
//     "C:\x.dll,Entry", "\\server\share") that is user-writable, or that does not exist
//     below a folder that is; network and device paths always count; a relative
//     "name.dll,Entry" must resolve to admin-only files;
//   * the executable is a script host or loader (rundll32, regsvr32, cmd, powershell, pwsh,
//     wscript, cscript, mshta, msiexec with a package path, conhost, wmic, java, python)
//     whose script or DLL does not resolve to existing admin-only files (inline code, URLs
//     and module searches never do). "msiexec /x {ProductCode}" names no file and is safe.
[[nodiscard]] bool command_targets_user_writable(const UninstallCommand& command);

struct UninstallerResult {
    std::uint32_t exit_code = 0;
    bool success = false;
    bool reboot_required = false;
    bool timed_out = false;
    bool cancelled = false;
    std::string message;
};

// Runs the command inside a job object and waits for the whole process tree (uninstallers
// commonly relaunch a copy of themselves from %TEMP%). The tree is terminated on timeout or
// cancellation. Run as SYSTEM, the child gets a private TEMP/TMP (SYSTEM/Administrators
// only, created for this run and removed afterwards) instead of the shared Windows\Temp.
[[nodiscard]] Result<UninstallerResult> run_uninstaller(const UninstallCommand& command, RunAs run_as,
                                                        std::chrono::seconds timeout,
                                                        const std::atomic<bool>* cancel = nullptr);

// Exit codes treated as success (0, 3010, 1641, 1605 "already uninstalled", 1614).
[[nodiscard]] bool is_success_exit_code(std::uint32_t code, bool& reboot_required) noexcept;

}  // namespace unmark::uninstall
