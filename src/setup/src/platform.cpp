#include "platform.hpp"

#include <windows.h>
#include <objbase.h>
#include <sddl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>

#include <wil/com.h>
#include <wil/resource.h>

#include <format>
#include <thread>

#include "layout.hpp"
#include "log.hpp"
#include "release.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/ipc/pipe_client.hpp"
#include "unmark/ipc/protocol.hpp"

namespace unmark::setup {

namespace {

using namespace std::chrono_literals;

std::string u8(std::wstring_view w) { return str::to_utf8(w); }

constexpr REGSAM k_view = KEY_WOW64_64KEY;

Status set_sz(HKEY key, const wchar_t* name, const std::wstring& value) {
    const LSTATUS rc = ::RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
                                        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<DWORD>(rc), "RegSetValueEx " + u8(name));
    return {};
}

Status set_dword(HKEY key, const wchar_t* name, std::uint32_t value) {
    const DWORD v = value;
    const LSTATUS rc = ::RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&v), sizeof(v));
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<DWORD>(rc), "RegSetValueEx " + u8(name));
    return {};
}

std::optional<std::wstring> get_sz(HKEY key, const wchar_t* name) {
    DWORD size = 0;
    if (::RegGetValueW(key, nullptr, name, RRF_RT_REG_SZ, nullptr, nullptr, &size) != ERROR_SUCCESS || size == 0 ||
        size > 64 * 1024) {
        return std::nullopt;
    }
    std::wstring buf(size / sizeof(wchar_t) + 1, L'\0');
    if (::RegGetValueW(key, nullptr, name, RRF_RT_REG_SZ, nullptr, buf.data(), &size) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    buf.resize(wcsnlen(buf.c_str(), buf.size()));
    return buf;
}

Result<wil::unique_hkey> create_key(HKEY hive, const std::wstring& subkey) {
    HKEY k = nullptr;
    const LSTATUS rc = ::RegCreateKeyExW(hive, subkey.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                                         KEY_SET_VALUE | KEY_QUERY_VALUE | k_view, nullptr, &k, nullptr);
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<DWORD>(rc), "RegCreateKeyEx " + u8(subkey));
    return wil::unique_hkey(k);
}

// Deletes `subkey` and everything below it; a missing key is not an error.
Status delete_tree(HKEY hive, const std::wstring& subkey) {
    const auto slash = subkey.rfind(L'\\');
    const std::wstring parent = slash == std::wstring::npos ? std::wstring() : subkey.substr(0, slash);
    const std::wstring leaf = slash == std::wstring::npos ? subkey : subkey.substr(slash + 1);
    HKEY p = nullptr;
    LSTATUS rc = ::RegOpenKeyExW(hive, parent.empty() ? nullptr : parent.c_str(), 0,
                                 DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_SET_VALUE | k_view, &p);
    if (rc == ERROR_FILE_NOT_FOUND) return {};
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<DWORD>(rc), "RegOpenKeyEx " + u8(parent));
    wil::unique_hkey parent_key(p);
    rc = ::RegDeleteTreeW(parent_key.get(), leaf.c_str());
    if (rc == ERROR_FILE_NOT_FOUND) return {};
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<DWORD>(rc), "RegDeleteTree " + u8(subkey));
    rc = ::RegDeleteKeyExW(parent_key.get(), leaf.c_str(), k_view, 0);
    if (rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND) {
        return fail_win32(static_cast<DWORD>(rc), "RegDeleteKeyEx " + u8(subkey));
    }
    return {};
}

wil::unique_schandle open_scm() { return wil::unique_schandle(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)); }

Result<SERVICE_STATUS_PROCESS> query_status(SC_HANDLE svc) {
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (!::QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&ssp), sizeof(ssp), &needed)) {
        return fail_win32("QueryServiceStatusEx");
    }
    return ssp;
}

std::wstring query_binary_path(SC_HANDLE svc) {
    DWORD needed = 0;
    ::QueryServiceConfigW(svc, nullptr, 0, &needed);
    if (needed == 0 || needed > 64 * 1024) return {};
    std::vector<std::byte> buf(needed);
    auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
    if (!::QueryServiceConfigW(svc, cfg, needed, &needed) || cfg->lpBinaryPathName == nullptr) return {};
    return cfg->lpBinaryPathName;
}

// Stops the service behind `svc` and waits for SERVICE_STOPPED and the process exit.
Status stop_and_wait(SC_HANDLE svc) {
    UM_TRY_ASSIGN(auto st, query_status(svc));
    if (st.dwCurrentState == SERVICE_STOPPED) return {};
    const DWORD pid = st.dwProcessId;
    SERVICE_STATUS ss{};
    if (!::ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_SERVICE_NOT_ACTIVE && err != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
            return fail_win32(err, "ControlService(STOP)");
        }
    }
    const auto deadline = std::chrono::steady_clock::now() + 60s;
    for (;;) {
        UM_TRY_ASSIGN(st, query_status(svc));
        if (st.dwCurrentState == SERVICE_STOPPED) break;
        if (std::chrono::steady_clock::now() > deadline) {
            return fail(Errc::timeout, "the service did not stop within 60 seconds");
        }
        ::Sleep(250);
    }
    if (pid != 0) {
        wil::unique_handle process(::OpenProcess(SYNCHRONIZE, FALSE, pid));
        if (process) ::WaitForSingleObject(process.get(), 15000);
    }
    return {};
}

std::string describe_busy(const ipc::Json& status) {
    const auto count = [&](const char* key) -> std::size_t {
        const auto it = status.find(key);
        return it != status.end() && it->is_array() ? it->size() : 0;
    };
    std::string out;
    if (const auto n = count("activeSessions"); n > 0) out += std::format("{} install(s) being tracked", n);
    if (const auto n = count("activeRuns"); n > 0) {
        if (!out.empty()) out += ", ";
        out += std::format("{} uninstall run(s) in progress", n);
    }
    return out;
}

BusyInfo interpret_status(const ipc::Json& status, std::string_view via) {
    if (!status.is_object() || !status.contains("activeSessions") || !status.contains("activeRuns")) {
        return {BusyInfo::State::unknown, std::string(via) + ": unexpected system.status answer"};
    }
    auto busy = describe_busy(status);
    if (busy.empty()) return {BusyInfo::State::idle, {}};
    return {BusyInfo::State::busy, std::move(busy)};
}

}  // namespace

std::vector<RegValueSpec> uninstall_entry_values(const UninstallEntry& e) {
    const std::wstring setup = L"\"" + e.version_dir + L"\\" + k_setup_exe + L"\"";
    const auto url = str::to_wide(k_project_url);
    return {
        {L"DisplayName", std::wstring(L"Unmark")},
        {L"DisplayVersion", e.version.wtext()},
        {L"Publisher", std::wstring(L"Unmark")},
        {L"DisplayIcon", e.version_dir + L"\\" + k_app_exe + L",0"},
        {L"InstallLocation", e.install_root},
        {L"InstallDate", e.install_date},
        {L"UninstallString", setup + L" uninstall"},
        {L"QuietUninstallString", setup + L" uninstall --quiet"},
        {L"URLInfoAbout", url},
        {L"HelpLink", url},
        {L"NoModify", std::uint32_t{1}},
        {L"NoRepair", std::uint32_t{1}},
        {L"EstimatedSize", e.estimated_size_kb},
        {L"VersionMajor", e.version.major},
        {L"VersionMinor", e.version.minor},
    };
}

SystemPlatform::SystemPlatform(SystemPlatformConfig config) : config_(std::move(config)) {
    if (config_.shortcut_path.empty()) {
        config_.shortcut_path = common_programs_directory() + L"\\" + k_shortcut_name;
    }
}

// ---- registry ----------------------------------------------------------------------------------

Result<std::optional<InstallRecord>> SystemPlatform::read_install_record() {
    HKEY k = nullptr;
    const LSTATUS rc = ::RegOpenKeyExW(config_.hive, config_.install_key.c_str(), 0, KEY_QUERY_VALUE | k_view, &k);
    if (rc == ERROR_FILE_NOT_FOUND) return std::optional<InstallRecord>{};
    if (rc != ERROR_SUCCESS) return fail_win32(static_cast<DWORD>(rc), "RegOpenKeyEx " + u8(config_.install_key));
    wil::unique_hkey key(k);
    const auto root = get_sz(key.get(), L"InstallRoot");
    const auto version = get_sz(key.get(), L"CurrentVersion");
    const auto dir = get_sz(key.get(), L"CurrentDir");
    if (!root && !version && !dir) return std::optional<InstallRecord>{};
    const auto v = version ? parse_version(*version) : std::nullopt;
    if (!root || !v || !dir) return fail(Errc::parse_error, "the install record (Install key) is incomplete");
    InstallRecord r{path::normalize(*root), *v, path::normalize(*dir), {}};
    const auto dir_key = path::key(r.current_dir);
    const bool valid_dir = dir_key == path::key(r.install_root) ||
                           dir_key == path::key(Layout{r.install_root}.legacy_version_dir(r.version));
    if (!path::is_absolute(r.install_root) || !valid_dir) {
        return fail(Errc::parse_error, "the install record (Install key) is inconsistent");
    }
    if (const auto signer = get_sz(key.get(), L"SignerSha256"); signer && !signer->empty()) {
        if (signer->size() != 64 || signer->find_first_not_of(L"0123456789abcdef") != std::wstring::npos) {
            return fail(Errc::parse_error, "the install record has an invalid SignerSha256");
        }
        r.signer_sha256 = str::to_utf8(*signer);
    }
    return std::optional<InstallRecord>(std::move(r));
}

Status SystemPlatform::write_install_record(const InstallRecord& r) {
    UM_TRY_ASSIGN(auto key, create_key(config_.hive, config_.install_key));
    UM_TRY(set_sz(key.get(), L"InstallRoot", r.install_root));
    UM_TRY(set_sz(key.get(), L"CurrentVersion", r.version.wtext()));
    UM_TRY(set_sz(key.get(), L"CurrentDir", r.current_dir));
    if (!r.signer_sha256.empty()) {
        UM_TRY(set_sz(key.get(), L"SignerSha256", str::to_wide(r.signer_sha256)));
    } else {
        ::RegDeleteValueW(key.get(), L"SignerSha256");
    }
    return {};
}

Status SystemPlatform::delete_install_record() { return delete_tree(config_.hive, config_.install_key); }

Status SystemPlatform::write_uninstall_entry(const UninstallEntry& e) {
    // Rewritten from scratch so no value of an older layout survives.
    UM_TRY(delete_tree(config_.hive, config_.uninstall_key));
    UM_TRY_ASSIGN(auto key, create_key(config_.hive, config_.uninstall_key));
    for (const auto& v : uninstall_entry_values(e)) {
        if (const auto* s = std::get_if<std::wstring>(&v.data)) {
            UM_TRY(set_sz(key.get(), v.name.c_str(), *s));
        } else {
            UM_TRY(set_dword(key.get(), v.name.c_str(), std::get<std::uint32_t>(v.data)));
        }
    }
    return {};
}

Status SystemPlatform::delete_uninstall_entry() { return delete_tree(config_.hive, config_.uninstall_key); }

Status SystemPlatform::delete_machine_settings() { return delete_tree(config_.hive, config_.machine_key); }

bool SystemPlatform::update_checks_disabled() {
    const auto policy = config_.machine_key + L"\\" + k_policy_subkey;
    HKEY k = nullptr;
    if (::RegOpenKeyExW(config_.hive, policy.c_str(), 0, KEY_QUERY_VALUE | k_view, &k) != ERROR_SUCCESS) return false;
    wil::unique_hkey key(k);
    DWORD value = 0;
    DWORD size = sizeof(value);
    return ::RegGetValueW(key.get(), nullptr, k_disable_update_check_value, RRF_RT_REG_DWORD, nullptr, &value, &size) ==
               ERROR_SUCCESS &&
           value == 1;
}

// ---- Start Menu --------------------------------------------------------------------------------

Status SystemPlatform::create_shortcut(const std::wstring& target) {
    const HRESULT init = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    auto uninit = wil::scope_exit([&] {
        if (SUCCEEDED(init)) ::CoUninitialize();
    });
    wil::com_ptr_nothrow<IShellLinkW> link;
    HRESULT hr = ::CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link));
    if (FAILED(hr)) return fail_hr(hr, "CoCreateInstance(ShellLink)");
    const std::wstring dir(path::parent(target));
    if (FAILED(hr = link->SetPath(target.c_str())) || FAILED(hr = link->SetWorkingDirectory(dir.c_str())) ||
        FAILED(hr = link->SetIconLocation(target.c_str(), 0)) ||
        FAILED(hr = link->SetDescription(L"Track installations and remove them cleanly"))) {
        return fail_hr(hr, "IShellLink");
    }
    wil::com_ptr_nothrow<IPersistFile> file;
    if (FAILED(hr = link->QueryInterface(IID_PPV_ARGS(&file)))) return fail_hr(hr, "IPersistFile");
    if (FAILED(hr = file->Save(config_.shortcut_path.c_str(), TRUE))) {
        return fail_hr(hr, "save " + u8(config_.shortcut_path));
    }
    return {};
}

Status SystemPlatform::delete_shortcut() {
    if (!::DeleteFileW(path::to_extended(config_.shortcut_path).c_str())) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) return fail_win32(err, "delete shortcut");
    }
    return {};
}

// ---- service -----------------------------------------------------------------------------------

Result<ServiceInfo> SystemPlatform::query_service() {
    auto scm = open_scm();
    if (!scm) return fail_win32("OpenSCManager");
    wil::unique_schandle svc(::OpenServiceW(scm.get(), config_.service_name.c_str(), SERVICE_QUERY_STATUS |
                                                                                         SERVICE_QUERY_CONFIG));
    if (!svc) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) return ServiceInfo{};
        return fail_win32(err, "OpenService");
    }
    UM_TRY_ASSIGN(const auto st, query_status(svc.get()));
    ServiceInfo info;
    info.state = st.dwCurrentState == SERVICE_RUNNING   ? ServiceState::running
                 : st.dwCurrentState == SERVICE_STOPPED ? ServiceState::stopped
                                                        : ServiceState::pending;
    info.pid = st.dwProcessId;
    info.binary_path = query_binary_path(svc.get());
    return info;
}

Status SystemPlatform::stop_service() {
    auto scm = open_scm();
    if (!scm) return fail_win32("OpenSCManager");
    wil::unique_schandle svc(::OpenServiceW(scm.get(), config_.service_name.c_str(),
                                            SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (!svc) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) return {};
        return fail_win32(err, "OpenService");
    }
    return stop_and_wait(svc.get());
}

Status SystemPlatform::install_service(const std::wstring& service_exe) {
    ProcessOptions po;
    po.timeout = 120s;
    UM_TRY_ASSIGN(const auto r, run_process(service_exe, L"--install", po));
    if (r.exit_code != 0) {
        return fail(Errc::internal, std::format("\"{} --install\" failed with exit code {}", u8(service_exe), r.exit_code));
    }
    auto scm = open_scm();
    if (!scm) return fail_win32("OpenSCManager");
    wil::unique_schandle svc(::OpenServiceW(scm.get(), config_.service_name.c_str(), SERVICE_QUERY_STATUS |
                                                                                         SERVICE_QUERY_CONFIG));
    if (!svc) return fail_win32("OpenService");
    if (!str::icontains(query_binary_path(svc.get()), path::normalize(service_exe))) {
        return fail(Errc::conflict, "the service is not configured to run " + u8(service_exe));
    }
    const auto deadline = std::chrono::steady_clock::now() + 60s;
    for (;;) {
        UM_TRY_ASSIGN(const auto st, query_status(svc.get()));
        if (st.dwCurrentState == SERVICE_RUNNING) break;
        if (st.dwCurrentState == SERVICE_STOPPED) {
            return fail(Errc::internal, std::format("the service stopped during start (exit code {}, service code {})",
                                                    st.dwWin32ExitCode, st.dwServiceSpecificExitCode));
        }
        if (std::chrono::steady_clock::now() > deadline) {
            return fail(Errc::timeout, "the service did not reach the running state within 60 seconds");
        }
        ::Sleep(250);
    }
    // A service that dies right after reporting RUNNING is not a successful update.
    ::Sleep(2000);
    UM_TRY_ASSIGN(const auto st, query_status(svc.get()));
    if (st.dwCurrentState != SERVICE_RUNNING) {
        return fail(Errc::internal, std::format("the service stopped right after starting (exit code {}, service code {})",
                                                st.dwWin32ExitCode, st.dwServiceSpecificExitCode));
    }
    return {};
}

Status SystemPlatform::delete_service() {
    auto scm = open_scm();
    if (!scm) return fail_win32("OpenSCManager");
    wil::unique_schandle svc(::OpenServiceW(scm.get(), config_.service_name.c_str(),
                                            SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE));
    if (!svc) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) return {};
        return fail_win32(err, "OpenService");
    }
    UM_TRY(stop_and_wait(svc.get()));
    if (!::DeleteService(svc.get())) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_SERVICE_MARKED_FOR_DELETE) return fail_win32(err, "DeleteService");
    }
    return {};
}

BusyInfo SystemPlatform::query_busy(const std::wstring& installed_cli) {
    const auto svc = query_service();
    if (!svc) return {BusyInfo::State::unknown, "cannot query the service: " + svc.error().message};
    if (svc->state == ServiceState::not_installed || svc->state == ServiceState::stopped) {
        return {BusyInfo::State::not_running, {}};
    }
    if (svc->state == ServiceState::pending) {
        return {BusyInfo::State::unknown, "the service is starting or stopping"};
    }
    // 1. Directly over the pipe (the server must be the registered LocalSystem service).
    std::string reason;
    {
        ipc::ClientOptions o;
        o.pipe_name = ipc::k_pipe_name;
        o.connect_timeout = 5s;
        o.call_timeout = 15s;
        o.verification.service_name = config_.service_name;
        auto client = ipc::PipeClient::connect(std::move(o));
        if (client) {
            auto status = (*client)->call(std::string(ipc::method::system_status), ipc::Json::object(), 15s);
            if (status) return interpret_status(*status, "pipe");
            reason = status.error().message;
        } else {
            reason = client.error().message;
        }
    }
    // 2. Through the installed CLI: the service authenticates clients by location (and, for
    //    signed releases, signer), which a setup started from elsewhere may not satisfy.
    if (!installed_cli.empty() && ::GetFileAttributesW(path::to_extended(installed_cli).c_str()) != INVALID_FILE_ATTRIBUTES) {
        ProcessOptions po;
        po.timeout = 45s;
        po.capture_output = true;
        po.capture_limit = 1024 * 1024;
        if (auto r = run_process(installed_cli, L"--json --timeout 15 status", po); r && r->exit_code == 0) {
            const auto doc = ipc::Json::parse(r->output.begin(), r->output.end(), nullptr, false);
            if (!doc.is_discarded() && doc.is_object() && doc.contains("status")) {
                return interpret_status(doc["status"], "unmark.exe");
            }
            reason += "; unmark.exe status: unexpected output";
        } else {
            reason += "; unmark.exe status: " + (r ? std::format("exit code {}", r->exit_code) : r.error().message);
        }
    }
    return {BusyInfo::State::unknown, "the running service could not be asked (" + reason + ")"};
}

// ---- binaries and processes --------------------------------------------------------------------

Result<Version> SystemPlatform::file_version(const std::wstring& file) { return read_file_version(file); }

crypto::SignatureInfo SystemPlatform::signature(const std::wstring& file) {
    auto h = fs::open_verified(path::normalize(file), GENERIC_READ, FILE_SHARE_READ);
    if (!h) return crypto::SignatureInfo{true, false, {}, {}, "cannot open " + u8(file) + ": " + h.error().message};
    return crypto::verify_authenticode(path::normalize(file), h->get());
}

void SystemPlatform::close_processes_under(const std::wstring& dir, Log& log) {
    wil::unique_hfile snap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    const DWORD self = ::GetCurrentProcessId();
    for (BOOL ok = ::Process32FirstW(snap.get(), &pe); ok; ok = ::Process32NextW(snap.get(), &pe)) {
        if (pe.th32ProcessID == self || pe.th32ProcessID == 0) continue;
        wil::unique_handle process(
            ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID));
        if (!process) continue;
        std::wstring image(32768, L'\0');
        DWORD len = static_cast<DWORD>(image.size());
        if (!::QueryFullProcessImageNameW(process.get(), 0, image.data(), &len)) continue;
        image.resize(len);
        const auto file = path::filename(path::normalize(image));
        // Never this program, and never the service: it is stopped through the SCM only.
        if (!is_inside(image, dir) || str::iequals(file, k_setup_exe) || str::iequals(file, k_service_exe)) continue;
        log.info("Closing {} (process {})", u8(image), pe.th32ProcessID);
        if (::TerminateProcess(process.get(), 1)) ::WaitForSingleObject(process.get(), 5000);
    }
}

// ---- one setup at a time -----------------------------------------------------------------------

std::unique_ptr<SetupLock> SetupLock::acquire() {
    constexpr wchar_t k_namespace[] = L"Unmark.Setup";
    std::unique_ptr<SetupLock> lock(new SetupLock());
    HANDLE boundary = ::CreateBoundaryDescriptorW(k_namespace, 0);
    if (boundary == nullptr) {
        lock->detail_ = "CreateBoundaryDescriptor: " + win32_message(::GetLastError());
        return lock;
    }
    auto free_boundary = wil::scope_exit([&] { ::DeleteBoundaryDescriptor(boundary); });
    BYTE admins[SECURITY_MAX_SID_SIZE]{};
    DWORD admins_size = sizeof(admins);
    if (!::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &admins_size) ||
        !::AddSIDToBoundaryDescriptor(&boundary, admins)) {
        lock->detail_ = "boundary descriptor: " + win32_message(::GetLastError());
        return lock;
    }
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd,
                                                                nullptr)) {
        lock->detail_ = "security descriptor: " + win32_message(::GetLastError());
        return lock;
    }
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    lock->namespace_ = ::CreatePrivateNamespaceW(&sa, boundary, k_namespace);
    if (lock->namespace_ == nullptr && ::GetLastError() == ERROR_ALREADY_EXISTS) {
        lock->namespace_ = ::OpenPrivateNamespaceW(boundary, k_namespace);
    }
    if (lock->namespace_ == nullptr) {
        lock->detail_ = "private namespace: " + win32_message(::GetLastError());
        return lock;
    }
    lock->mutex_ = ::CreateMutexW(&sa, FALSE, L"Unmark.Setup\\Lock");
    const DWORD err = ::GetLastError();
    if (lock->mutex_ == nullptr) {
        lock->detail_ = "lock: " + win32_message(err);
        return lock;
    }
    if (err == ERROR_ALREADY_EXISTS) {
        ::CloseHandle(lock->mutex_);
        lock->mutex_ = nullptr;
        lock->state_ = State::held_elsewhere;
        return lock;
    }
    lock->state_ = State::acquired;
    return lock;
}

SetupLock::~SetupLock() {
    if (mutex_ != nullptr) ::CloseHandle(mutex_);
    if (namespace_ != nullptr) ::ClosePrivateNamespace(namespace_, 0);
}

// ---- processes ---------------------------------------------------------------------------------

std::wstring quote_arg(std::wstring_view arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring_view::npos) return std::wstring(arg);
    std::wstring out = L"\"";
    std::size_t backslashes = 0;
    for (const wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
            continue;
        }
        if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
        } else {
            out.append(backslashes, L'\\');
        }
        backslashes = 0;
        out.push_back(c);
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

Result<ProcessResult> run_process(const std::wstring& raw_exe, const std::wstring& arguments, const ProcessOptions& o) {
    const auto exe = path::normalize(raw_exe);
    if (!path::is_absolute(exe)) return fail(Errc::invalid_argument, "not an absolute path: " + u8(raw_exe));
    std::wstring command = quote_arg(exe);
    if (!arguments.empty()) command += L" " + arguments;
    const auto cwd = system_directory();

    wil::unique_handle read_end;
    wil::unique_handle write_end;
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    std::vector<std::byte> attr_buf;
    HANDLE inherit[1] = {nullptr};
    if (o.capture_output) {
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        if (!::CreatePipe(read_end.put(), write_end.put(), &sa, 0)) return fail_win32("CreatePipe");
        ::SetHandleInformation(read_end.get(), HANDLE_FLAG_INHERIT, 0);
        SIZE_T size = 0;
        ::InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        attr_buf.resize(size);
        si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
        if (!::InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size)) {
            return fail_win32("InitializeProcThreadAttributeList");
        }
        inherit[0] = write_end.get();
        if (!::UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                         sizeof(inherit), nullptr, nullptr)) {
            ::DeleteProcThreadAttributeList(si.lpAttributeList);
            return fail_win32("UpdateProcThreadAttribute");
        }
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdOutput = write_end.get();
        si.StartupInfo.hStdError = write_end.get();
        si.StartupInfo.hStdInput = nullptr;
    }
    PROCESS_INFORMATION pi{};
    const BOOL created = ::CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, o.capture_output ? TRUE : FALSE,
                                          CREATE_UNICODE_ENVIRONMENT | (o.capture_output ? EXTENDED_STARTUPINFO_PRESENT : 0),
                                          nullptr, cwd.c_str(), &si.StartupInfo, &pi);
    const DWORD create_error = ::GetLastError();
    if (si.lpAttributeList != nullptr) ::DeleteProcThreadAttributeList(si.lpAttributeList);
    if (!created) return fail_win32(create_error, "start " + u8(exe));
    wil::unique_handle process(pi.hProcess);
    wil::unique_handle thread(pi.hThread);
    write_end.reset();  // the child holds the only write end: EOF when it exits

    ProcessResult result;
    std::thread reader;
    if (o.capture_output) {
        reader = std::thread([&] {
            char buf[4096];
            DWORD n = 0;
            while (::ReadFile(read_end.get(), buf, sizeof(buf), &n, nullptr) && n > 0) {
                if (result.output.size() < o.capture_limit) result.output.append(buf, n);
            }
        });
    }
    const DWORD wait = ::WaitForSingleObject(process.get(), o.timeout ? static_cast<DWORD>(o.timeout->count()) : INFINITE);
    if (wait != WAIT_OBJECT_0) {
        ::TerminateProcess(process.get(), 1);
        ::WaitForSingleObject(process.get(), 5000);
    }
    if (reader.joinable()) reader.join();
    if (wait != WAIT_OBJECT_0) return fail(Errc::timeout, u8(path::filename(exe)) + " did not finish in time");
    DWORD code = 0;
    ::GetExitCodeProcess(process.get(), &code);
    result.exit_code = code;
    return result;
}

}  // namespace unmark::setup
