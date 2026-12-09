#pragma once
// OS integration seam of unmark-setup. Everything that changes machine state outside the
// install tree (registry, Service Control Manager, Start Menu, other processes) goes through
// Platform, so the install/update/uninstall flows can run against a temp directory with a
// fake in the tests. SystemPlatform is the real implementation; its registry locations and
// shortcut path are configurable (tests point them at HKCU and a temp directory).

#include <windows.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/crypto/authenticode.hpp"
#include "version.hpp"

namespace unmark::setup {

class Log;

inline constexpr wchar_t k_install_key[] = L"SOFTWARE\\Unmark\\Install";  // HKLM, 64-bit view
inline constexpr wchar_t k_machine_key[] = L"SOFTWARE\\Unmark";            // Install, Policy, State
inline constexpr wchar_t k_uninstall_key[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Unmark";
inline constexpr wchar_t k_service_name[] = L"UnmarkSvc";
inline constexpr wchar_t k_shortcut_name[] = L"Unmark.lnk";
// <machine key>\Policy DWORD DisableUpdateCheck = 1: no automatic update checks (UI and setup).
inline constexpr wchar_t k_policy_subkey[] = L"Policy";
inline constexpr wchar_t k_disable_update_check_value[] = L"DisableUpdateCheck";

// HKLM\SOFTWARE\Unmark\Install. The UI relaunches CurrentDir\app\Unmark.exe after an update.
struct InstallRecord {
    std::wstring install_root;  // InstallRoot
    Version version;            // CurrentVersion
    std::wstring current_dir;   // CurrentDir (= InstallRoot, or InstallRoot\<ver> for legacy 0.1.x)
    // SignerSha256: Authenticode signer thumbprint of the installed service (lower-case hex),
    // empty for unsigned installations. Every later update must carry the same signer.
    std::string signer_sha256;
};

// The Add/Remove Programs entry.
struct UninstallEntry {
    Version version;
    std::wstring install_root;
    std::wstring version_dir;
    std::uint32_t estimated_size_kb = 0;
    std::wstring install_date;  // YYYYMMDD
};
using RegValueData = std::variant<std::wstring, std::uint32_t>;
struct RegValueSpec {
    std::wstring name;
    RegValueData data;
};
// The exact values written for the entry (DisplayName, UninstallString, ...).
[[nodiscard]] std::vector<RegValueSpec> uninstall_entry_values(const UninstallEntry& e);

enum class ServiceState : std::uint8_t { not_installed, stopped, running, pending };
struct ServiceInfo {
    ServiceState state = ServiceState::not_installed;
    std::uint32_t pid = 0;
    std::wstring binary_path;  // ImagePath (command line)
};

struct BusyInfo {
    enum class State : std::uint8_t { not_running, idle, busy, unknown };
    State state = State::not_running;
    std::string detail;
};

class Platform {
public:
    virtual ~Platform() = default;

    // Errc::parse_error when the key exists but is inconsistent.
    [[nodiscard]] virtual Result<std::optional<InstallRecord>> read_install_record() = 0;
    [[nodiscard]] virtual Status write_install_record(const InstallRecord& record) = 0;
    [[nodiscard]] virtual Status delete_install_record() = 0;
    [[nodiscard]] virtual Status write_uninstall_entry(const UninstallEntry& entry) = 0;
    [[nodiscard]] virtual Status delete_uninstall_entry() = 0;
    [[nodiscard]] virtual Status create_shortcut(const std::wstring& target) = 0;
    [[nodiscard]] virtual Status delete_shortcut() = 0;
    // HKLM\SOFTWARE\Unmark and everything below it (Policy, State, Install).
    [[nodiscard]] virtual Status delete_machine_settings() = 0;
    // HKLM\SOFTWARE\Unmark\Policy DisableUpdateCheck is the DWORD 1 (anything else, or an
    // unreadable value, means enabled, as in the UI).
    [[nodiscard]] virtual bool update_checks_disabled() = 0;

    [[nodiscard]] virtual Result<ServiceInfo> query_service() = 0;
    // Stops the service (if installed and running) and waits for its process to exit.
    [[nodiscard]] virtual Status stop_service() = 0;
    // Runs "<service_exe> --install" (creates or reconfigures and starts UnmarkSvc), then waits
    // up to 60 s for SERVICE_RUNNING with this binary.
    [[nodiscard]] virtual Status install_service(const std::wstring& service_exe) = 0;
    // Stops and deletes the service; a missing service is not an error.
    [[nodiscard]] virtual Status delete_service() = 0;
    // Asks the running service whether an install is being tracked or an uninstall runs.
    // `installed_cli` (may be empty) is the fallback client when the pipe refuses this process.
    [[nodiscard]] virtual BusyInfo query_busy(const std::wstring& installed_cli) = 0;

    [[nodiscard]] virtual Result<Version> file_version(const std::wstring& file) = 0;
    [[nodiscard]] virtual crypto::SignatureInfo signature(const std::wstring& file) = 0;
    // Terminates processes whose image lives below `dir` (the UI, the CLI), except
    // unmark-setup.exe instances and the service (stopped through the SCM).
    virtual void close_processes_under(const std::wstring& dir, Log& log) = 0;
};

struct SystemPlatformConfig {
    HKEY hive = HKEY_LOCAL_MACHINE;
    std::wstring install_key = k_install_key;
    std::wstring machine_key = k_machine_key;
    std::wstring uninstall_key = k_uninstall_key;
    std::wstring shortcut_path;  // empty: %ProgramData%\Microsoft\Windows\Start Menu\Programs\Unmark.lnk
    std::wstring service_name = k_service_name;
};

class SystemPlatform final : public Platform {
public:
    explicit SystemPlatform(SystemPlatformConfig config = {});

    Result<std::optional<InstallRecord>> read_install_record() override;
    Status write_install_record(const InstallRecord& record) override;
    Status delete_install_record() override;
    Status write_uninstall_entry(const UninstallEntry& entry) override;
    Status delete_uninstall_entry() override;
    Status create_shortcut(const std::wstring& target) override;
    Status delete_shortcut() override;
    Status delete_machine_settings() override;
    bool update_checks_disabled() override;

    Result<ServiceInfo> query_service() override;
    Status stop_service() override;
    Status install_service(const std::wstring& service_exe) override;
    Status delete_service() override;
    BusyInfo query_busy(const std::wstring& installed_cli) override;

    Result<Version> file_version(const std::wstring& file) override;
    crypto::SignatureInfo signature(const std::wstring& file) override;
    void close_processes_under(const std::wstring& dir, Log& log) override;

private:
    SystemPlatformConfig config_;
};

// ---- one setup at a time -----------------------------------------------------------------------

// A mutex in a private namespace whose boundary requires BUILTIN\Administrators: a standard
// user cannot create that namespace first, so the lock cannot be squatted (a plain Global\
// mutex could be pre-created with a deny-all DACL and block every update for good).
class SetupLock {
public:
    enum class State : std::uint8_t {
        acquired,
        held_elsewhere,  // another unmark-setup holds it
        unavailable,     // the namespace could not be created or opened (see detail)
    };
    [[nodiscard]] static std::unique_ptr<SetupLock> acquire();
    ~SetupLock();
    SetupLock(const SetupLock&) = delete;
    SetupLock& operator=(const SetupLock&) = delete;

    [[nodiscard]] State state() const noexcept { return state_; }
    [[nodiscard]] const std::string& detail() const noexcept { return detail_; }

private:
    SetupLock() = default;
    State state_ = State::unavailable;
    std::string detail_;
    HANDLE namespace_ = nullptr;
    HANDLE mutex_ = nullptr;
};

// ---- processes ---------------------------------------------------------------------------------

// Quotes one argument for CommandLineToArgvW / the MSVC runtime.
[[nodiscard]] std::wstring quote_arg(std::wstring_view arg);

struct ProcessOptions {
    std::optional<std::chrono::milliseconds> timeout;  // nullopt: wait forever
    bool capture_output = false;                       // stdout + stderr into ProcessResult::output
    std::size_t capture_limit = 1024 * 1024;
};
struct ProcessResult {
    std::uint32_t exit_code = 0;
    std::string output;
};
// Starts `exe` (an absolute path; never searched) with `arguments`, current directory
// System32, no inherited handles except the capture pipe, and waits for it. A timeout
// terminates the process (Errc::timeout).
[[nodiscard]] Result<ProcessResult> run_process(const std::wstring& exe, const std::wstring& arguments,
                                                const ProcessOptions& options = {});

}  // namespace unmark::setup
