// unmark-service.exe: the LocalSystem Windows service (SERVICE_WIN32_OWN_PROCESS).
//
//   unmark-service.exe              run under the Service Control Manager
//   unmark-service.exe --install    register (auto start, recovery actions, least privileges)
//   unmark-service.exe --uninstall  stop and unregister
//   unmark-service.exe --console    run in the foreground (diagnostics; Ctrl+C stops)
//   unmark-service.exe --version
//   unmark-service.exe --console --sandbox <dir> [...]
//                                   development builds (UNMARK_DEV_HARNESS) only: the real host
//                                   as the current user on \\.\pipe\unmark-dev-v1 (dev_sandbox.hpp)

#include <windows.h>
#include <objbase.h>

#include <wil/resource.h>

#include <sddl.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "dev_sandbox.hpp"
#include "service_host.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/diag/crash_handler.hpp"
#include "unmark/diag/logging.hpp"
#include "unmark/fs/file_info.hpp"

using namespace unmark;
using namespace unmark::service;

namespace {

#if defined(UNMARK_DEV_HARNESS)
const char* const k_usage = R"(usage: unmark-service [--install | --uninstall | --console | --version | --help]
  --install      register UnmarkSvc (auto start, recovery actions, least privileges) and start it
  --uninstall    stop and unregister UnmarkSvc (state in %ProgramData%\Unmark is kept)
  --console      run the service in the foreground (diagnostics; Ctrl+C stops)
  --version      print the version

development sandbox (this build has UNMARK_DEV_HARNESS):
  --console --sandbox <dir> [--pipe-name unmark-dev-<suffix>] [--trust-client-dir <dir>]...
            [--scan-root <dir>]... [--registry-root <HKCU\...>]... [--leftover-root <dir>]...
      runs the real service host as the CURRENT user: state in <dir>\state, pipe
      \\.\pipe\unmark-dev-v1 (or unmark-dev-<suffix>), audit anchor below
      HKCU\Software\Unmark\DevSandbox\State, no client signature requirement, no USN/ETW
      tracking unless elevated. A UAC-filtered administrator may call privileged methods.
      Connect with: unmark.exe --pipe \\.\pipe\unmark-dev-v1 --no-verify-server status
)";
#else
const char* const k_usage = R"(usage: unmark-service [--install | --uninstall | --console | --version | --help]
  --install      register UnmarkSvc (auto start, recovery actions, least privileges) and start it
  --uninstall    stop and unregister UnmarkSvc (state in %ProgramData%\Unmark is kept)
  --console      run the service in the foreground (diagnostics; Ctrl+C stops)
  --version      print the version
)";
#endif

SERVICE_STATUS_HANDLE g_status_handle = nullptr;
SERVICE_STATUS g_status{};
wil::unique_event g_stop;
DWORD g_checkpoint = 0;

void report(DWORD state, DWORD exit_code = NO_ERROR, DWORD wait_hint_ms = 0, DWORD specific = 0) {
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = specific != 0 ? ERROR_SERVICE_SPECIFIC_ERROR : exit_code;
    g_status.dwServiceSpecificExitCode = specific;
    g_status.dwWaitHint = wait_hint_ms;
    g_status.dwControlsAccepted =
        state == SERVICE_RUNNING ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN) : 0;
    g_status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : ++g_checkpoint;
    if (g_status_handle != nullptr) {
        ::SetServiceStatus(g_status_handle, &g_status);
    }
}

// Process-wide hardening that does not depend on configuration.
void harden_process() {
    ::HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
    ::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    ::SetDllDirectoryW(L"");  // remove the current directory from the search path

    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{};
    ext.DisableExtensionPoints = 1;  // no AppInit DLLs, IMEs, winevent hooks in this process
    ::SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &ext, sizeof(ext));

    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img{};
    img.NoRemoteImages = 1;
    img.NoLowMandatoryLabelImages = 1;
    img.PreferSystem32Images = 1;
    ::SetProcessMitigationPolicy(ProcessImageLoadPolicy, &img, sizeof(img));

    // Never follow junctions created by non-administrators (Windows 10 2004+; ignored where
    // unsupported). Every path the service touches on a user's behalf is a redirection risk.
    PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY redirection{};
    redirection.EnforceRedirectionTrust = 1;
    ::SetProcessMitigationPolicy(ProcessRedirectionTrustPolicy, &redirection, sizeof(redirection));
}

Status init_diagnostics(const HostConfig& config, bool console) {
    const auto* sddl = config.core.restrict_acl ? fs::k_sddl_system_admins_only : nullptr;
    UM_TRY(fs::ensure_directory(config.core.state_dir.wstring(), sddl));
    diag::LogConfig lc;
    lc.directory = config.core.state_dir / L"logs";
    UM_TRY(fs::ensure_directory(lc.directory.wstring(), sddl));
    lc.file_stem = "unmark-service";
    lc.console = console;
    UM_TRY(diag::init_logging(lc));
    diag::CrashHandlerConfig cc;
    cc.dump_directory = config.core.state_dir / L"dumps";
    cc.application_name = L"unmark-service";
    cc.restrict_directory_acl = config.core.restrict_acl;
    return diag::install_crash_handler(cc);
}

// COM security for WMI / Task Scheduler / firewall access from every worker thread. The
// calling thread stays in the MTA for the life of the service.
Status init_com() {
    const HRESULT hr = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) return fail_hr(hr, "CoInitializeEx");
    // Inbound COM calls into this SYSTEM process (callbacks, sinks) are access-checked: only
    // SYSTEM and Administrators (COM_RIGHTS_EXECUTE | EXECUTE_LOCAL). CoInitializeSecurity
    // needs an absolute security descriptor with owner and group.
    PSECURITY_DESCRIPTOR relative = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SYD:(A;;0x3;;;SY)(A;;0x3;;;BA)", SDDL_REVISION_1,
                                                                &relative, nullptr)) {
        return fail_win32("ConvertStringSecurityDescriptorToSecurityDescriptor(COM)");
    }
    auto free_relative = wil::scope_exit([&] { ::LocalFree(relative); });
    DWORD sd_size = 0, dacl_size = 0, sacl_size = 0, owner_size = 0, group_size = 0;
    ::MakeAbsoluteSD(relative, nullptr, &sd_size, nullptr, &dacl_size, nullptr, &sacl_size, nullptr, &owner_size,
                     nullptr, &group_size);
    // Process lifetime: COM keeps referencing the descriptor.
    static std::vector<std::byte> sd(sd_size), dacl(dacl_size), sacl(sacl_size), owner(owner_size), group(group_size);
    sd.resize(sd_size);
    dacl.resize(std::max<DWORD>(dacl_size, 1));
    sacl.resize(std::max<DWORD>(sacl_size, 1));
    owner.resize(std::max<DWORD>(owner_size, 1));
    group.resize(std::max<DWORD>(group_size, 1));
    if (!::MakeAbsoluteSD(relative, sd.data(), &sd_size, reinterpret_cast<PACL>(dacl.data()), &dacl_size,
                          reinterpret_cast<PACL>(sacl.data()), &sacl_size, owner.data(), &owner_size, group.data(),
                          &group_size)) {
        return fail_win32("MakeAbsoluteSD");
    }
    const HRESULT sec = ::CoInitializeSecurity(sd.data(), -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                                               RPC_C_IMP_LEVEL_IMPERSONATE, nullptr,
                                               EOAC_DISABLE_AAA | EOAC_NO_CUSTOM_MARSHAL, nullptr);
    if (FAILED(sec) && sec != RPC_E_TOO_LATE) return fail_hr(sec, "CoInitializeSecurity");
    return {};
}

void enable_privileges() {
    // Backup/restore: archive and restore files regardless of their DACLs; security and
    // take-ownership: restore archived security descriptors exactly.
    for (const auto* p : {SE_BACKUP_NAME, SE_RESTORE_NAME, SE_SECURITY_NAME, SE_TAKE_OWNERSHIP_NAME}) {
        if (auto st = security::enable_privilege(p); !st) {
            diag::logger("service")->warn("cannot enable {}: {}", str::to_utf8(p), st.error().message);
        }
    }
}

// `sandbox`: a development sandbox configuration (console only) instead of production.
int run_host(bool console, std::optional<HostConfig> sandbox = std::nullopt) {
    const bool is_sandbox = sandbox.has_value();
    auto config = is_sandbox ? Result<HostConfig>(std::move(*sandbox)) : production_config();
    if (!config) {
        std::fprintf(stderr, "configuration error: %s\n", config.error().describe().c_str());
        return 2;
    }
    // Before anything (logs included) is written below %ProgramData%\Unmark.
    if (config->core.restrict_acl) {
        if (auto st = secure_state_directory(config->core.state_dir); !st) {
            std::fprintf(stderr, "state directory error: %s\n", st.error().describe().c_str());
            return 2;
        }
    }
    if (auto st = init_diagnostics(*config, console); !st) {
        std::fprintf(stderr, "diagnostics error: %s\n", st.error().describe().c_str());
        // keep running: a missing log directory must not take the service down
    }
    if (auto st = init_com(); !st) {
        diag::logger("service")->critical("COM initialization failed: {}", st.error().describe());
        return 3;
    }
    // A sandbox as a standard (or UAC-filtered) user holds none of these privileges.
    if (!is_sandbox || security::is_process_elevated()) enable_privileges();
    if (!console) report(SERVICE_START_PENDING, NO_ERROR, 60000);
    const auto pipe_name = config->pipe.pipe_name;
    const auto state_dir = config->core.state_dir;
    auto host = ServiceHost::start(std::move(*config));
    if (!host) {
        diag::logger("service")->critical("service start failed: {}", host.error().describe());
        if (console) std::fprintf(stderr, "start failed: %s\n", host.error().describe().c_str());
        ::CoUninitialize();
        return 4;
    }
    if (!console) report(SERVICE_RUNNING);
    if (is_sandbox) {
        std::fprintf(stderr,
                     "Unmark DEVELOPMENT SANDBOX running as the current user.\n  pipe:  %s\n  state: %s\n"
                     "Connect with: unmark.exe --pipe %s --no-verify-server status\n",
                     str::to_utf8(pipe_name).c_str(), str::to_utf8(state_dir.wstring()).c_str(),
                     str::to_utf8(pipe_name).c_str());
    }
    if (console) std::fprintf(stderr, "Unmark service running in console mode. Press Ctrl+C to stop.\n");
    ::WaitForSingleObject(g_stop.get(), INFINITE);
    // Keep the SCM informed while running work is cancelled and connections drain.
    std::atomic<bool> stopped{false};
    std::thread checkpoints;
    if (!console) {
        checkpoints = std::thread([&] {
            while (!stopped.load()) {
                report(SERVICE_STOP_PENDING, NO_ERROR, 10000);
                for (int i = 0; i < 30 && !stopped.load(); ++i) ::Sleep(100);
            }
        });
    }
    (*host)->stop();
    host->reset();
    stopped.store(true);
    if (checkpoints.joinable()) checkpoints.join();
    diag::shutdown_logging();
    ::CoUninitialize();
    return 0;
}

DWORD WINAPI control_handler(DWORD control, DWORD, LPVOID, LPVOID) {
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_PRESHUTDOWN:
        case SERVICE_CONTROL_SHUTDOWN:
            report(SERVICE_STOP_PENDING, NO_ERROR, 60000);
            ::SetEvent(g_stop.get());
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE: return NO_ERROR;
        default: return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void WINAPI service_main(DWORD, LPWSTR*) {
    g_status_handle = ::RegisterServiceCtrlHandlerExW(k_service_name, control_handler, nullptr);
    if (g_status_handle == nullptr) return;
    report(SERVICE_START_PENDING, NO_ERROR, 60000);
    const int rc = run_host(false);
    report(SERVICE_STOPPED, NO_ERROR, 0, rc == 0 ? 0 : static_cast<DWORD>(rc));
}

BOOL WINAPI console_ctrl(DWORD) {
    ::SetEvent(g_stop.get());
    return TRUE;
}

// ---- installation ----------------------------------------------------------------------------

int install() {
    if (!security::is_process_elevated()) {
        std::fprintf(stderr, "--install requires an elevated (administrator) prompt\n");
        return 5;
    }
    std::wstring image(32768, L'\0');
    image.resize(::GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
    const auto dir = std::wstring(path::parent(path::normalize(image)));
    if (!str::icontains(dir, L"\\Program Files")) {
        std::fprintf(stderr,
                     "warning: the service binary is not under Program Files. Make sure its directory is writable "
                     "by administrators only: a LocalSystem service loaded from a user-writable directory is a "
                     "privilege escalation.\n");
    }
    wil::unique_schandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT));
    if (!scm) {
        std::fprintf(stderr, "OpenSCManager failed: %lu\n", ::GetLastError());
        return 6;
    }
    const std::wstring command = L"\"" + image + L"\"";
    wil::unique_schandle svc(::CreateServiceW(scm.get(), k_service_name, k_service_display_name, SERVICE_ALL_ACCESS,
                                              SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                              command.c_str(), nullptr, nullptr, nullptr, nullptr /* LocalSystem */,
                                              nullptr));
    if (!svc) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_SERVICE_EXISTS) {
            std::fprintf(stderr, "CreateService failed: %lu\n", err);
            return 7;
        }
        svc.reset(::OpenServiceW(scm.get(), k_service_name, SERVICE_ALL_ACCESS));
        if (!svc || !::ChangeServiceConfigW(svc.get(), SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                            SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr, nullptr, nullptr,
                                            nullptr, k_service_display_name)) {
            std::fprintf(stderr, "updating the existing service failed: %lu\n", ::GetLastError());
            return 7;
        }
    }
    std::wstring description =
        L"Tracks software installations and removes them cleanly (quarantine first, 1-click restore).";
    SERVICE_DESCRIPTIONW desc{description.data()};
    ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_DESCRIPTION, &desc);
    // Plain auto start (not delayed): the service owns its pipe name before users log on,
    // which leaves no boot-time window for squatting it.
    SERVICE_DELAYED_AUTO_START_INFO delayed{FALSE};
    ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed);
    SC_ACTION actions[3] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 30000}, {SC_ACTION_RESTART, 120000}};
    SERVICE_FAILURE_ACTIONSW failure{};
    failure.dwResetPeriod = 24 * 3600;
    failure.cActions = 3;
    failure.lpsaActions = actions;
    ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_FAILURE_ACTIONS, &failure);
    SERVICE_FAILURE_ACTIONS_FLAG flag{TRUE};
    ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);
    SERVICE_SID_INFO sid{SERVICE_SID_TYPE_UNRESTRICTED};
    ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_SERVICE_SID_INFO, &sid);
    SERVICE_PRESHUTDOWN_INFO pre{60000};
    ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_PRESHUTDOWN_INFO, &pre);
    // Least privilege: the token keeps only what the service needs (multi-sz list).
    std::wstring privileges;
    for (const auto* p : {SE_TCB_NAME, SE_ASSIGNPRIMARYTOKEN_NAME, SE_INCREASE_QUOTA_NAME, SE_IMPERSONATE_NAME,
                          SE_CHANGE_NOTIFY_NAME, SE_BACKUP_NAME, SE_RESTORE_NAME, SE_SECURITY_NAME,
                          SE_TAKE_OWNERSHIP_NAME, SE_DEBUG_NAME, SE_SYSTEM_PROFILE_NAME, SE_CREATE_GLOBAL_NAME,
                          SE_SHUTDOWN_NAME}) {
        privileges += p;
        privileges.push_back(L'\0');
    }
    privileges.push_back(L'\0');
    SERVICE_REQUIRED_PRIVILEGES_INFOW req{privileges.data()};
    ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &req);

    if (!::StartServiceW(svc.get(), 0, nullptr) && ::GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        std::fprintf(stderr, "installed, but StartService failed: %lu\n", ::GetLastError());
        return 8;
    }
    std::fprintf(stdout, "Unmark service installed and started.\n");
    return 0;
}

int uninstall_service() {
    if (!security::is_process_elevated()) {
        std::fprintf(stderr, "--uninstall requires an elevated (administrator) prompt\n");
        return 5;
    }
    wil::unique_schandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    wil::unique_schandle svc(scm ? ::OpenServiceW(scm.get(), k_service_name, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)
                                 : nullptr);
    if (!svc) {
        std::fprintf(stderr, "the service is not installed (%lu)\n", ::GetLastError());
        return 9;
    }
    SERVICE_STATUS st{};
    if (::ControlService(svc.get(), SERVICE_CONTROL_STOP, &st)) {
        for (int i = 0; i < 120 && st.dwCurrentState != SERVICE_STOPPED; ++i) {
            ::Sleep(500);
            if (!::QueryServiceStatus(svc.get(), &st)) break;
        }
    }
    if (!::DeleteService(svc.get())) {
        std::fprintf(stderr, "DeleteService failed: %lu\n", ::GetLastError());
        return 10;
    }
    std::fprintf(stdout, "Unmark service removed. State in %ls was kept (quarantine, audit log).\n",
                 default_state_directory().c_str());
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    harden_process();
    g_stop.create(wil::EventOptions::ManualReset);
    const std::wstring_view arg = argc > 1 ? std::wstring_view(argv[1]) : std::wstring_view{};
    if (arg == L"--install") return install();
    if (arg == L"--uninstall") return uninstall_service();
    if (arg == L"--version") {
        std::fprintf(stdout, "unmark-service %s (protocol %d)\n", UNMARK_VERSION_STRING, ipc::k_protocol_version);
        return 0;
    }
    if (arg == L"--console" && argc == 2) {
        ::SetConsoleCtrlHandler(console_ctrl, TRUE);
        return run_host(true);
    }
#if defined(UNMARK_DEV_HARNESS)
    if (arg == L"--console") {
        auto options = dev::parse_sandbox_args(std::vector<std::wstring>(argv + 2, argv + argc));
        auto config = options ? dev::sandbox_config(*options) : Result<HostConfig>(std::unexpected(options.error()));
        if (!config) {
            std::fprintf(stderr, "sandbox: %s\n\n%s", config.error().message.c_str(), k_usage);
            return 1;
        }
        ::SetConsoleCtrlHandler(console_ctrl, TRUE);
        return run_host(true, std::move(*config));
    }
#endif
    if (arg == L"--help" || arg == L"-h") {
        std::fputs(k_usage, stdout);
        return 0;
    }
    if (!arg.empty()) {
        std::fputs(k_usage, stderr);
        return 1;
    }
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(k_service_name), service_main}, {nullptr, nullptr}};
    if (!::StartServiceCtrlDispatcherW(table)) {
        if (::GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            std::fprintf(stderr, "unmark-service is a Windows service. Use --install, or --console to run it here.\n");
        }
        return 1;
    }
    return 0;
}
