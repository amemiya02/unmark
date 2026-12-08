#include "unmark/uninstall/system_ops.hpp"

#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <sddl.h>
#include <oleauto.h>
#include <netfw.h>
#include <taskschd.h>
#include <wbemidl.h>

#include <array>
#include <format>
#include <thread>

#include <wil/com.h>
#include <wil/resource.h>

#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/snapshot/system_collectors.hpp"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

namespace unmark::uninstall {

namespace {

using nlohmann::json;

class ComScope {
public:
    ComScope() : hr_(::CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
    ~ComScope() {
        if (SUCCEEDED(hr_)) ::CoUninitialize();
    }
    [[nodiscard]] bool ok() const noexcept { return SUCCEEDED(hr_) || hr_ == RPC_E_CHANGED_MODE; }
    [[nodiscard]] HRESULT hr() const noexcept { return hr_; }

private:
    HRESULT hr_;
};

wil::unique_bstr bstr(std::wstring_view s) { return wil::unique_bstr(::SysAllocStringLen(s.data(), static_cast<UINT>(s.size()))); }
std::wstring from_bstr(BSTR b) { return b != nullptr ? std::wstring(b, ::SysStringLen(b)) : std::wstring{}; }

// ---- services ----

wil::unique_schandle open_scm(DWORD access) { return wil::unique_schandle(::OpenSCManagerW(nullptr, nullptr, access)); }

DWORD start_type_value(const std::string& s) {
    if (s == "boot") return SERVICE_BOOT_START;
    if (s == "system") return SERVICE_SYSTEM_START;
    if (s == "auto") return SERVICE_AUTO_START;
    if (s == "disabled") return SERVICE_DISABLED;
    return SERVICE_DEMAND_START;
}

Status wait_stopped(SC_HANDLE svc, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD needed = 0;
        if (!::QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
            return fail_win32("QueryServiceStatusEx");
        }
        if (ssp.dwCurrentState == SERVICE_STOPPED) {
            return {};
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            return fail(Errc::timeout, "service did not stop in time");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

// ---- certificates ----

struct CertLocation {
    DWORD flags = 0;
    std::wstring store;
    std::array<BYTE, 20> sha1{};
};

Result<CertLocation> parse_cert_identifier(const std::wstring& id) {
    const auto parts = str::split(id, L'\\');
    if (parts.size() != 3) {
        return fail(Errc::invalid_argument, "malformed certificate identifier");
    }
    CertLocation loc;
    if (parts[0] == L"LocalMachine") {
        loc.flags = CERT_SYSTEM_STORE_LOCAL_MACHINE;
        loc.store = std::wstring(parts[1]);
    } else if (parts[0].starts_with(L"User(") && parts[0].ends_with(L")")) {
        const std::wstring sid(parts[0].substr(5, parts[0].size() - 6));
        if (security::current_user_sid().value_or(L"") == sid) {
            loc.flags = CERT_SYSTEM_STORE_CURRENT_USER;
            loc.store = std::wstring(parts[1]);
        } else {
            loc.flags = CERT_SYSTEM_STORE_USERS;
            loc.store = sid + L"\\" + std::wstring(parts[1]);
        }
    } else {
        return fail(Errc::invalid_argument, "unknown certificate store location");
    }
    const auto hash = str::hex_decode(str::to_utf8(parts[2]));
    if (!hash || hash->size() != 20) {
        return fail(Errc::invalid_argument, "malformed certificate thumbprint");
    }
    std::memcpy(loc.sha1.data(), hash->data(), 20);
    return loc;
}

struct StoreDeleter {
    void operator()(HCERTSTORE s) const noexcept { ::CertCloseStore(s, 0); }
};
using unique_store = std::unique_ptr<void, StoreDeleter>;

Result<unique_store> open_store(const CertLocation& loc, bool writable) {
    HCERTSTORE s = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0,
                                   loc.flags | (writable ? 0 : CERT_STORE_READONLY_FLAG) |
                                       (writable ? 0 : CERT_STORE_OPEN_EXISTING_FLAG),
                                   loc.store.c_str());
    if (s == nullptr) {
        return fail_win32("CertOpenStore " + str::to_utf8(loc.store));
    }
    return unique_store(s);
}

PCCERT_CONTEXT find_cert(HCERTSTORE store, const CertLocation& loc) {
    CRYPT_HASH_BLOB blob{20, const_cast<BYTE*>(loc.sha1.data())};
    return ::CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob,
                                        nullptr);
}

// ---- WMI ----

Result<wil::com_ptr_nothrow<IWbemServices>> connect_subscription_namespace() {
    wil::com_ptr_nothrow<IWbemLocator> locator;
    HRESULT hr = ::CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&locator));
    if (FAILED(hr)) return fail_hr(hr, "CoCreateInstance(WbemLocator)");
    wil::com_ptr_nothrow<IWbemServices> services;
    auto ns = bstr(L"ROOT\\subscription");
    hr = locator->ConnectServer(ns.get(), nullptr, nullptr, nullptr, WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr,
                                &services);
    if (FAILED(hr)) return fail_hr(hr, "ConnectServer(root\\subscription)");
    hr = ::CoSetProxyBlanket(services.get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                             RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hr)) return fail_hr(hr, "CoSetProxyBlanket");
    return services;
}

// ---- firewall ----

Result<wil::com_ptr_nothrow<INetFwRules>> firewall_rules() {
    wil::com_ptr_nothrow<INetFwPolicy2> policy;
    HRESULT hr = ::CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&policy));
    if (FAILED(hr)) return fail_hr(hr, "CoCreateInstance(NetFwPolicy2)");
    wil::com_ptr_nothrow<INetFwRules> rules;
    hr = policy->get_Rules(&rules);
    if (FAILED(hr)) return fail_hr(hr, "INetFwPolicy2::get_Rules");
    return rules;
}

}  // namespace

// ============================== services ==============================

bool service_exists(const std::wstring& name) {
    auto scm = open_scm(SC_MANAGER_CONNECT);
    if (!scm) return false;
    wil::unique_schandle svc(::OpenServiceW(scm.get(), name.c_str(), SERVICE_QUERY_STATUS));
    return static_cast<bool>(svc) || ::GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST;
}

Result<json> export_service(const std::wstring& name) {
    auto scm = open_scm(SC_MANAGER_CONNECT);
    if (!scm) return fail_win32("OpenSCManager");
    wil::unique_schandle svc(::OpenServiceW(scm.get(), name.c_str(), SERVICE_QUERY_CONFIG | READ_CONTROL));
    if (!svc) return fail_win32("OpenService " + str::to_utf8(name));
    DWORD needed = 0;
    ::QueryServiceConfigW(svc.get(), nullptr, 0, &needed);
    std::vector<std::byte> buffer(needed + 16);
    auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
    if (!::QueryServiceConfigW(svc.get(), cfg, static_cast<DWORD>(buffer.size()), &needed)) {
        return fail_win32("QueryServiceConfig " + str::to_utf8(name));
    }
    json deps = json::array();
    if (cfg->lpDependencies != nullptr) {
        for (const wchar_t* d = cfg->lpDependencies; *d != L'\0'; d += wcslen(d) + 1) {
            deps.push_back(str::to_utf8(d));
        }
    }
    json out = {{"name", str::to_utf8(name)},
                {"displayName", str::to_utf8(cfg->lpDisplayName ? cfg->lpDisplayName : L"")},
                {"binaryPath", str::to_utf8(cfg->lpBinaryPathName ? cfg->lpBinaryPathName : L"")},
                {"serviceType", cfg->dwServiceType},
                {"startType", cfg->dwStartType},
                {"errorControl", cfg->dwErrorControl},
                {"loadOrderGroup", str::to_utf8(cfg->lpLoadOrderGroup ? cfg->lpLoadOrderGroup : L"")},
                {"account", str::to_utf8(cfg->lpServiceStartName ? cfg->lpServiceStartName : L"")},
                {"dependencies", deps}};
    needed = 0;
    ::QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_DESCRIPTION, nullptr, 0, &needed);
    if (needed > 0) {
        std::vector<std::byte> d(needed);
        if (::QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_DESCRIPTION, reinterpret_cast<LPBYTE>(d.data()), needed,
                                   &needed)) {
            const auto* desc = reinterpret_cast<SERVICE_DESCRIPTIONW*>(d.data());
            out["description"] = str::to_utf8(desc->lpDescription ? desc->lpDescription : L"");
        }
    }
    SERVICE_DELAYED_AUTO_START_INFO delayed{};
    if (::QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_DELAYED_AUTO_START_INFO, reinterpret_cast<LPBYTE>(&delayed),
                               sizeof(delayed), &needed)) {
        out["delayedAutoStart"] = delayed.fDelayedAutostart != FALSE;
    }
    // Who may start, stop or reconfigure the service.
    needed = 0;
    ::QueryServiceObjectSecurity(svc.get(), DACL_SECURITY_INFORMATION, nullptr, 0, &needed);
    if (needed > 0) {
        std::vector<std::byte> sd(needed);
        LPWSTR text = nullptr;
        if (::QueryServiceObjectSecurity(svc.get(), DACL_SECURITY_INFORMATION, sd.data(), needed, &needed) &&
            ::ConvertSecurityDescriptorToStringSecurityDescriptorW(sd.data(), SDDL_REVISION_1,
                                                                   DACL_SECURITY_INFORMATION, &text, nullptr)) {
            out["sddl"] = str::to_utf8(text);
            ::LocalFree(text);
        }
    }
    auto config2 = [&](DWORD level) -> std::vector<std::byte> {
        DWORD size = 0;
        ::QueryServiceConfig2W(svc.get(), level, nullptr, 0, &size);
        std::vector<std::byte> buffer(size);
        if (size == 0 ||
            !::QueryServiceConfig2W(svc.get(), level, reinterpret_cast<LPBYTE>(buffer.data()), size, &size)) {
            buffer.clear();
        }
        return buffer;
    };
    if (const auto b = config2(SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO); !b.empty()) {
        const auto* rp = reinterpret_cast<const SERVICE_REQUIRED_PRIVILEGES_INFOW*>(b.data());
        json privileges = json::array();
        for (const wchar_t* p = rp->pmszRequiredPrivileges; p != nullptr && *p != L'\0'; p += wcslen(p) + 1) {
            privileges.push_back(str::to_utf8(p));
        }
        out["requiredPrivileges"] = std::move(privileges);
    }
    SERVICE_SID_INFO sid_info{};
    if (::QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_SERVICE_SID_INFO, reinterpret_cast<LPBYTE>(&sid_info),
                               sizeof(sid_info), &needed)) {
        out["sidType"] = sid_info.dwServiceSidType;
    }
    if (const auto b = config2(SERVICE_CONFIG_FAILURE_ACTIONS); !b.empty()) {
        const auto* fa = reinterpret_cast<const SERVICE_FAILURE_ACTIONSW*>(b.data());
        json actions = json::array();
        for (DWORD i = 0; i < fa->cActions && fa->lpsaActions != nullptr; ++i) {
            actions.push_back({{"type", static_cast<int>(fa->lpsaActions[i].Type)}, {"delay", fa->lpsaActions[i].Delay}});
        }
        out["failureActions"] = {{"resetPeriod", fa->dwResetPeriod},
                                 {"rebootMessage", str::to_utf8(fa->lpRebootMsg ? fa->lpRebootMsg : L"")},
                                 {"command", str::to_utf8(fa->lpCommand ? fa->lpCommand : L"")},
                                 {"actions", std::move(actions)}};
    }
    SERVICE_FAILURE_ACTIONS_FLAG fa_flag{};
    if (::QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, reinterpret_cast<LPBYTE>(&fa_flag),
                               sizeof(fa_flag), &needed)) {
        out["failureActionsOnNonCrash"] = fa_flag.fFailureActionsOnNonCrashFailures != FALSE;
    }
    return out;
}

Status stop_service(const std::wstring& name, std::chrono::milliseconds timeout) {
    auto scm = open_scm(SC_MANAGER_CONNECT);
    if (!scm) return fail_win32("OpenSCManager");
    wil::unique_schandle svc(
        ::OpenServiceW(scm.get(), name.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS));
    if (!svc) {
        if (::GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) return {};
        return fail_win32("OpenService " + str::to_utf8(name));
    }
    // Dependents must stop first.
    DWORD needed = 0, count = 0;
    ::EnumDependentServicesW(svc.get(), SERVICE_ACTIVE, nullptr, 0, &needed, &count);
    if (needed > 0) {
        std::vector<std::byte> buffer(needed);
        auto* deps = reinterpret_cast<ENUM_SERVICE_STATUSW*>(buffer.data());
        if (::EnumDependentServicesW(svc.get(), SERVICE_ACTIVE, deps, needed, &needed, &count)) {
            for (DWORD i = 0; i < count; ++i) {
                UM_TRY(stop_service(deps[i].lpServiceName, timeout));
            }
        }
    }
    SERVICE_STATUS status{};
    if (!::ControlService(svc.get(), SERVICE_CONTROL_STOP, &status)) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_SERVICE_NOT_ACTIVE && err != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
            return fail_win32(err, "ControlService(STOP) " + str::to_utf8(name));
        }
        if (err == ERROR_SERVICE_NOT_ACTIVE) return {};
    }
    return wait_stopped(svc.get(), timeout);
}

Status delete_service(const std::wstring& name) {
    auto scm = open_scm(SC_MANAGER_CONNECT);
    if (!scm) return fail_win32("OpenSCManager");
    wil::unique_schandle svc(::OpenServiceW(scm.get(), name.c_str(), DELETE));
    if (!svc) {
        if (::GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) return {};
        return fail_win32("OpenService " + str::to_utf8(name));
    }
    if (!::DeleteService(svc.get()) && ::GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) {
        return fail_win32("DeleteService " + str::to_utf8(name));
    }
    return {};
}

Status recreate_service(const std::wstring& name, const json& c) {
    auto scm = open_scm(SC_MANAGER_CREATE_SERVICE);
    if (!scm) return fail_win32("OpenSCManager");
    std::wstring deps;
    for (const auto& d : c.value("dependencies", json::array())) {
        deps += str::to_wide(d.get<std::string>());
        deps.push_back(L'\0');
    }
    deps.push_back(L'\0');
    const auto display = str::to_wide(c.value("displayName", std::string{}));
    const auto binary = str::to_wide(c.value("binaryPath", std::string{}));
    const auto group = str::to_wide(c.value("loadOrderGroup", std::string{}));
    const auto account = str::to_wide(c.value("account", std::string{}));
    const json start = c.value("startType", json(SERVICE_DEMAND_START));
    DWORD start_type = start.is_string() ? start_type_value(start.get<std::string>()) : start.get<DWORD>();
    const DWORD service_type = c.value("serviceType", DWORD{SERVICE_WIN32_OWN_PROCESS});
    // The service runs as the archived account, never as a broader one. Built-in, virtual
    // (NT SERVICE\x) and managed (name$) accounts need no password; any other account's
    // password is not archived, so the service comes back disabled under that account.
    if ((service_type & SERVICE_WIN32) != 0) {
        const bool builtin = account.empty() || str::iequals(account, L"LocalSystem") ||
                             str::iequals(account, L".\\LocalSystem") || str::istarts_with(account, L"NT AUTHORITY\\") ||
                             str::istarts_with(account, L"NT SERVICE\\");
        const bool managed = account.ends_with(L'$');
        if (!builtin && !managed) {
            start_type = SERVICE_DISABLED;
        }
    }
    wil::unique_schandle svc(::CreateServiceW(scm.get(), name.c_str(), display.empty() ? nullptr : display.c_str(),
                                              SERVICE_ALL_ACCESS, service_type, start_type,
                                              c.value("errorControl", DWORD{SERVICE_ERROR_NORMAL}), binary.c_str(),
                                              group.empty() ? nullptr : group.c_str(), nullptr, deps.c_str(),
                                              account.empty() ? nullptr : account.c_str(), nullptr));
    if (!svc) return fail_win32("CreateService " + str::to_utf8(name) + " as " + str::to_utf8(account));
    if (c.contains("description")) {
        auto desc = str::to_wide(c["description"].get<std::string>());
        SERVICE_DESCRIPTIONW d{desc.data()};
        ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_DESCRIPTION, &d);
    }
    if (c.value("delayedAutoStart", false)) {
        SERVICE_DELAYED_AUTO_START_INFO delayed{TRUE};
        ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed);
    }
    if (c.contains("requiredPrivileges") && c["requiredPrivileges"].is_array()) {
        std::wstring multi;
        for (const auto& p : c["requiredPrivileges"]) {
            multi += str::to_wide(p.get<std::string>());
            multi.push_back(L'\0');
        }
        multi.push_back(L'\0');
        SERVICE_REQUIRED_PRIVILEGES_INFOW rp{multi.data()};
        ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &rp);
    }
    if (c.contains("sidType")) {
        SERVICE_SID_INFO si{c["sidType"].get<DWORD>()};
        ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_SERVICE_SID_INFO, &si);
    }
    if (c.contains("failureActions") && c["failureActions"].is_object()) {
        const auto& f = c["failureActions"];
        std::vector<SC_ACTION> actions;
        for (const auto& a : f.value("actions", json::array())) {
            actions.push_back(SC_ACTION{static_cast<SC_ACTION_TYPE>(a.value("type", 0)), a.value("delay", DWORD{0})});
        }
        auto reboot = str::to_wide(f.value("rebootMessage", std::string{}));
        auto command = str::to_wide(f.value("command", std::string{}));
        SERVICE_FAILURE_ACTIONSW fa{};
        fa.dwResetPeriod = f.value("resetPeriod", DWORD{0});
        fa.lpRebootMsg = reboot.empty() ? nullptr : reboot.data();
        fa.lpCommand = command.empty() ? nullptr : command.data();
        fa.cActions = static_cast<DWORD>(actions.size());
        fa.lpsaActions = actions.empty() ? nullptr : actions.data();
        ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    }
    if (c.contains("failureActionsOnNonCrash")) {
        SERVICE_FAILURE_ACTIONS_FLAG flag{c["failureActionsOnNonCrash"].get<bool>() ? TRUE : FALSE};
        ::ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);
    }
    if (const auto sddl = c.value("sddl", std::string{}); !sddl.empty()) {
        // Without its archived DACL the service would get the default one, which may be
        // broader: undo the creation instead.
        PSECURITY_DESCRIPTOR sd = nullptr;
        const bool ok = ::ConvertStringSecurityDescriptorToSecurityDescriptorW(str::to_wide(sddl).c_str(),
                                                                               SDDL_REVISION_1, &sd, nullptr) &&
                        ::SetServiceObjectSecurity(svc.get(), DACL_SECURITY_INFORMATION, sd);
        const auto e = Error::last_win32("restore the security descriptor of " + str::to_utf8(name));
        if (sd != nullptr) ::LocalFree(sd);
        if (!ok) {
            ::DeleteService(svc.get());
            return std::unexpected(e);
        }
    }
    return {};
}

// ============================== tasks ==============================

namespace {
Result<wil::com_ptr_nothrow<ITaskService>> task_service() {
    wil::com_ptr_nothrow<ITaskService> svc;
    HRESULT hr = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&svc));
    if (FAILED(hr)) return fail_hr(hr, "CoCreateInstance(TaskScheduler)");
    VARIANT empty;
    ::VariantInit(&empty);
    hr = svc->Connect(empty, empty, empty, empty);
    if (FAILED(hr)) return fail_hr(hr, "ITaskService::Connect");
    return svc;
}

std::pair<std::wstring, std::wstring> split_task_path(const std::wstring& p) {
    const auto pos = p.find_last_of(L'\\');
    if (pos == std::wstring::npos || pos == 0) return {L"\\", pos == 0 ? p.substr(1) : p};
    return {p.substr(0, pos), p.substr(pos + 1)};
}
}  // namespace

Result<std::wstring> export_task_xml(const std::wstring& task_path) {
    ComScope com;
    UM_TRY_ASSIGN(auto svc, task_service());
    const auto [folder_path, name] = split_task_path(task_path);
    wil::com_ptr_nothrow<ITaskFolder> folder;
    HRESULT hr = svc->GetFolder(bstr(folder_path).get(), &folder);
    if (FAILED(hr)) return fail_hr(hr, "GetFolder " + str::to_utf8(folder_path));
    wil::com_ptr_nothrow<IRegisteredTask> task;
    hr = folder->GetTask(bstr(name).get(), &task);
    if (FAILED(hr)) return fail_hr(hr, "GetTask " + str::to_utf8(task_path));
    wil::unique_bstr xml;
    hr = task->get_Xml(&xml);
    if (FAILED(hr)) return fail_hr(hr, "get_Xml");
    return from_bstr(xml.get());
}

Status delete_task(const std::wstring& task_path) {
    ComScope com;
    UM_TRY_ASSIGN(auto svc, task_service());
    const auto [folder_path, name] = split_task_path(task_path);
    wil::com_ptr_nothrow<ITaskFolder> folder;
    HRESULT hr = svc->GetFolder(bstr(folder_path).get(), &folder);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)) return {};
    if (FAILED(hr)) return fail_hr(hr, "GetFolder " + str::to_utf8(folder_path));
    hr = folder->DeleteTask(bstr(name).get(), 0);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) return {};
    if (FAILED(hr)) return fail_hr(hr, "DeleteTask " + str::to_utf8(task_path));
    return {};
}

Status register_task_xml(const std::wstring& task_path, const std::wstring& xml) {
    ComScope com;
    UM_TRY_ASSIGN(auto svc, task_service());
    const auto [folder_path, name] = split_task_path(task_path);
    wil::com_ptr_nothrow<ITaskFolder> root;
    HRESULT hr = svc->GetFolder(bstr(L"\\").get(), &root);
    if (FAILED(hr)) return fail_hr(hr, "GetFolder(\\)");
    wil::com_ptr_nothrow<ITaskFolder> folder;
    hr = svc->GetFolder(bstr(folder_path).get(), &folder);
    if (FAILED(hr)) {
        VARIANT sddl;
        ::VariantInit(&sddl);
        hr = root->CreateFolder(bstr(folder_path).get(), sddl, &folder);
        if (FAILED(hr)) return fail_hr(hr, "CreateFolder " + str::to_utf8(folder_path));
    }
    VARIANT empty;
    ::VariantInit(&empty);
    wil::com_ptr_nothrow<IRegisteredTask> task;
    hr = folder->RegisterTask(bstr(name).get(), bstr(xml).get(), TASK_CREATE, empty, empty, TASK_LOGON_NONE, empty,
                              &task);
    if (FAILED(hr)) {
        // The XML may require an interactive or service logon; let the definition decide.
        hr = folder->RegisterTask(bstr(name).get(), bstr(xml).get(), TASK_CREATE, empty, empty,
                                  TASK_LOGON_INTERACTIVE_TOKEN, empty, &task);
    }
    if (FAILED(hr)) return fail_hr(hr, "RegisterTask " + str::to_utf8(task_path));
    return {};
}

// ============================== firewall ==============================

namespace {

std::string bstr_prop(INetFwRule* rule, HRESULT (STDMETHODCALLTYPE INetFwRule::*getter)(BSTR*)) {
    wil::unique_bstr b;
    (rule->*getter)(&b);
    return str::to_utf8(from_bstr(b.get()));
}

// The full live state of a rule: the identifier fields of the collector plus every scoping
// field a restore needs.
json rule_state(INetFwRule* rule) {
    json st;
    st["name"] = bstr_prop(rule, &INetFwRule::get_Name);
    st["description"] = bstr_prop(rule, &INetFwRule::get_Description);
    st["applicationName"] = bstr_prop(rule, &INetFwRule::get_ApplicationName);
    st["serviceName"] = bstr_prop(rule, &INetFwRule::get_ServiceName);
    st["localPorts"] = bstr_prop(rule, &INetFwRule::get_LocalPorts);
    st["remotePorts"] = bstr_prop(rule, &INetFwRule::get_RemotePorts);
    st["localAddresses"] = bstr_prop(rule, &INetFwRule::get_LocalAddresses);
    st["remoteAddresses"] = bstr_prop(rule, &INetFwRule::get_RemoteAddresses);
    st["grouping"] = bstr_prop(rule, &INetFwRule::get_Grouping);
    st["interfaceTypes"] = bstr_prop(rule, &INetFwRule::get_InterfaceTypes);
    st["icmpTypesAndCodes"] = bstr_prop(rule, &INetFwRule::get_IcmpTypesAndCodes);
    LONG protocol = 0, profiles = 0;
    rule->get_Protocol(&protocol);
    rule->get_Profiles(&profiles);
    st["protocol"] = protocol;
    st["profiles"] = profiles;
    NET_FW_RULE_DIRECTION dir = NET_FW_RULE_DIR_IN;
    rule->get_Direction(&dir);
    st["direction"] = dir == NET_FW_RULE_DIR_IN ? "in" : "out";
    NET_FW_ACTION action = NET_FW_ACTION_ALLOW;
    rule->get_Action(&action);
    st["action"] = action == NET_FW_ACTION_ALLOW ? "allow" : "block";
    VARIANT_BOOL edge = VARIANT_FALSE;
    rule->get_EdgeTraversal(&edge);
    st["edgeTraversal"] = edge != VARIANT_FALSE;
    VARIANT_BOOL enabled = VARIANT_FALSE;
    rule->get_Enabled(&enabled);
    st["enabled"] = enabled != VARIANT_FALSE;
    json interfaces = json::array();
    VARIANT v;
    ::VariantInit(&v);
    if (SUCCEEDED(rule->get_Interfaces(&v)) && (v.vt & VT_ARRAY) != 0 && v.parray != nullptr) {
        LONG lo = 0, hi = -1;
        ::SafeArrayGetLBound(v.parray, 1, &lo);
        ::SafeArrayGetUBound(v.parray, 1, &hi);
        for (LONG i = lo; i <= hi; ++i) {
            VARIANT e;
            ::VariantInit(&e);
            if (SUCCEEDED(::SafeArrayGetElement(v.parray, &i, &e)) && e.vt == VT_BSTR) {
                interfaces.push_back(str::to_utf8(from_bstr(e.bstrVal)));
            }
            ::VariantClear(&e);
        }
    }
    ::VariantClear(&v);
    st["interfaces"] = std::move(interfaces);
    wil::com_ptr_nothrow<INetFwRule2> r2;
    if (SUCCEEDED(rule->QueryInterface(IID_PPV_ARGS(&r2))) && r2) {
        LONG options = 0;
        if (SUCCEEDED(r2->get_EdgeTraversalOptions(&options))) st["edgeTraversalOptions"] = options;
    }
    wil::com_ptr_nothrow<INetFwRule3> r3;
    if (SUCCEEDED(rule->QueryInterface(IID_PPV_ARGS(&r3))) && r3) {
        auto prop3 = [&](HRESULT (STDMETHODCALLTYPE INetFwRule3::*getter)(BSTR*)) {
            wil::unique_bstr b;
            (r3.get()->*getter)(&b);
            return str::to_utf8(from_bstr(b.get()));
        };
        st["localAppPackageId"] = prop3(&INetFwRule3::get_LocalAppPackageId);
        st["localUserOwner"] = prop3(&INetFwRule3::get_LocalUserOwner);
        st["localUserAuthorizedList"] = prop3(&INetFwRule3::get_LocalUserAuthorizedList);
        st["remoteUserAuthorizedList"] = prop3(&INetFwRule3::get_RemoteUserAuthorizedList);
        st["remoteMachineAuthorizedList"] = prop3(&INetFwRule3::get_RemoteMachineAuthorizedList);
        LONG secure = 0;
        if (SUCCEEDED(r3->get_SecureFlags(&secure))) st["secureFlags"] = secure;
    }
    return st;
}

// Calls `fn(rule, state)` for the first rule whose collector identifier is `identifier`.
template <class Fn>
Result<bool> with_rule(INetFwRules* rules, const std::wstring& identifier, Fn&& fn) {
    std::wstring base = identifier;
    if (const auto hash = base.rfind(L" #"); hash != std::wstring::npos && base.back() != L'}') {
        base = base.substr(0, hash);
    }
    wil::com_ptr_nothrow<IUnknown> unk;
    HRESULT hr = rules->get__NewEnum(&unk);
    if (FAILED(hr)) return fail_hr(hr, "get__NewEnum");
    auto e = unk.try_query<IEnumVARIANT>();
    if (!e) return fail(Errc::internal, "firewall enumerator unavailable");
    for (;;) {
        VARIANT v;
        ::VariantInit(&v);
        ULONG fetched = 0;
        if (e->Next(1, &v, &fetched) != S_OK || fetched == 0) break;
        wil::com_ptr_nothrow<INetFwRule> rule;
        if (v.vt == VT_DISPATCH && v.pdispVal != nullptr) v.pdispVal->QueryInterface(IID_PPV_ARGS(&rule));
        ::VariantClear(&v);
        if (!rule) continue;
        auto st = rule_state(rule.get());
        if (snapshot::firewall_rule_identifier(st) != base) continue;
        UM_TRY(fn(rule.get(), std::move(st)));
        return true;
    }
    return false;
}

}  // namespace

Status delete_firewall_rule(const std::wstring& identifier) {
    ComScope com;
    UM_TRY_ASSIGN(auto rules, firewall_rules());
    UM_TRY(with_rule(rules.get(), identifier, [&](INetFwRule* rule, json) -> Status {
               // Rule names are not unique: rename the exact rule to a unique name, then remove it.
               const auto unique = L"Unmark-Remove-" + str::to_wide(new_uuid());
               HRESULT hr = rule->put_Name(bstr(unique).get());
               if (FAILED(hr)) return fail_hr(hr, "INetFwRule::put_Name");
               hr = rules->Remove(bstr(unique).get());
               if (FAILED(hr)) return fail_hr(hr, "INetFwRules::Remove");
               return {};
           }).transform([](bool) {}));
    return {};  // removed, or already gone
}

Result<json> export_firewall_rule(const std::wstring& identifier) {
    ComScope com;
    UM_TRY_ASSIGN(auto rules, firewall_rules());
    json out;
    UM_TRY_ASSIGN(const bool found, with_rule(rules.get(), identifier, [&](INetFwRule*, json st) -> Status {
                      out = std::move(st);
                      return {};
                  }));
    if (!found) return fail(Errc::not_found, "firewall rule not found: " + str::to_utf8(identifier));
    return out;
}

Status add_firewall_rule(const json& s) {
    ComScope com;
    UM_TRY_ASSIGN(auto rules, firewall_rules());
    wil::com_ptr_nothrow<INetFwRule> rule;
    HRESULT hr = ::CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rule));
    if (FAILED(hr)) return fail_hr(hr, "CoCreateInstance(NetFwRule)");
    if (s.value("name", std::string{}).empty()) return fail(Errc::invalid_argument, "archived firewall rule has no name");
    // Every field is checked: a rule that silently lost a scoping field would be broader
    // than the archived one.
    auto check = [](HRESULT r, const char* field) -> Status {
        if (FAILED(r)) return fail_hr(r, std::string("restore firewall rule field ") + field);
        return {};
    };
    auto put = [&](HRESULT (STDMETHODCALLTYPE INetFwRule::*setter)(BSTR), const char* key) -> Status {
        const auto v = s.value(key, std::string{});
        if (v.empty()) return {};
        return check((rule.get()->*setter)(bstr(str::to_wide(v)).get()), key);
    };
    UM_TRY(put(&INetFwRule::put_Name, "name"));
    UM_TRY(put(&INetFwRule::put_Description, "description"));
    UM_TRY(put(&INetFwRule::put_ApplicationName, "applicationName"));
    UM_TRY(put(&INetFwRule::put_ServiceName, "serviceName"));
    UM_TRY(put(&INetFwRule::put_Grouping, "grouping"));
    const LONG protocol = s.value("protocol", 256L);
    UM_TRY(check(rule->put_Protocol(protocol), "protocol"));  // before ports and ICMP codes
    UM_TRY(put(&INetFwRule::put_LocalPorts, "localPorts"));
    UM_TRY(put(&INetFwRule::put_RemotePorts, "remotePorts"));
    if (protocol == 1 || protocol == 58) {
        UM_TRY(put(&INetFwRule::put_IcmpTypesAndCodes, "icmpTypesAndCodes"));
    }
    UM_TRY(put(&INetFwRule::put_LocalAddresses, "localAddresses"));
    UM_TRY(put(&INetFwRule::put_RemoteAddresses, "remoteAddresses"));
    UM_TRY(put(&INetFwRule::put_InterfaceTypes, "interfaceTypes"));
    if (const auto ifaces = s.value("interfaces", json::array()); ifaces.is_array() && !ifaces.empty()) {
        SAFEARRAY* array = ::SafeArrayCreateVector(VT_VARIANT, 0, static_cast<ULONG>(ifaces.size()));
        if (array == nullptr) return fail(Errc::internal, "SafeArrayCreateVector");
        VARIANT v;
        ::VariantInit(&v);
        v.vt = VT_ARRAY | VT_VARIANT;
        v.parray = array;
        for (LONG i = 0; i < static_cast<LONG>(ifaces.size()); ++i) {
            VARIANT e;
            ::VariantInit(&e);
            e.vt = VT_BSTR;
            e.bstrVal = ::SysAllocString(str::to_wide(ifaces[static_cast<std::size_t>(i)].get<std::string>()).c_str());
            ::SafeArrayPutElement(array, &i, &e);
            ::VariantClear(&e);
        }
        const HRESULT r = rule->put_Interfaces(v);
        ::VariantClear(&v);
        UM_TRY(check(r, "interfaces"));
    }
    UM_TRY(check(rule->put_Direction(s.value("direction", std::string("in")) == "in" ? NET_FW_RULE_DIR_IN
                                                                                    : NET_FW_RULE_DIR_OUT),
                 "direction"));
    UM_TRY(check(rule->put_Action(s.value("action", std::string("allow")) == "allow" ? NET_FW_ACTION_ALLOW
                                                                                    : NET_FW_ACTION_BLOCK),
                 "action"));
    UM_TRY(check(rule->put_Profiles(s.value("profiles", static_cast<LONG>(NET_FW_PROFILE2_ALL))), "profiles"));
    auto r2 = rule.try_query<INetFwRule2>();
    if (s.contains("edgeTraversalOptions") && r2) {
        UM_TRY(check(r2->put_EdgeTraversalOptions(s["edgeTraversalOptions"].get<LONG>()), "edgeTraversalOptions"));
    } else {
        UM_TRY(check(rule->put_EdgeTraversal(s.value("edgeTraversal", false) ? VARIANT_TRUE : VARIANT_FALSE),
                     "edgeTraversal"));
    }
    if (auto r3 = rule.try_query<INetFwRule3>()) {
        auto put3 = [&](HRESULT (STDMETHODCALLTYPE INetFwRule3::*setter)(BSTR), const char* key) -> Status {
            const auto v = s.value(key, std::string{});
            if (v.empty()) return {};
            return check((r3.get()->*setter)(bstr(str::to_wide(v)).get()), key);
        };
        UM_TRY(put3(&INetFwRule3::put_LocalAppPackageId, "localAppPackageId"));
        UM_TRY(put3(&INetFwRule3::put_LocalUserOwner, "localUserOwner"));
        UM_TRY(put3(&INetFwRule3::put_LocalUserAuthorizedList, "localUserAuthorizedList"));
        UM_TRY(put3(&INetFwRule3::put_RemoteUserAuthorizedList, "remoteUserAuthorizedList"));
        UM_TRY(put3(&INetFwRule3::put_RemoteMachineAuthorizedList, "remoteMachineAuthorizedList"));
        if (s.contains("secureFlags")) {
            UM_TRY(check(r3->put_SecureFlags(s["secureFlags"].get<LONG>()), "secureFlags"));
        }
    }
    // As archived; archives from before "enabled" was recorded restore enabled.
    UM_TRY(check(rule->put_Enabled(s.value("enabled", true) ? VARIANT_TRUE : VARIANT_FALSE), "enabled"));
    hr = rules->Add(rule.get());
    if (FAILED(hr)) return fail_hr(hr, "INetFwRules::Add");
    return {};
}

// ============================== certificates ==============================

Result<std::vector<std::byte>> export_certificate(const std::wstring& identifier) {
    UM_TRY_ASSIGN(const auto loc, parse_cert_identifier(identifier));
    UM_TRY_ASSIGN(auto store, open_store(loc, false));
    PCCERT_CONTEXT cert = find_cert(store.get(), loc);
    if (cert == nullptr) return fail(Errc::not_found, "certificate not found: " + str::to_utf8(identifier));
    auto free_cert = wil::scope_exit([&] { ::CertFreeCertificateContext(cert); });
    // The serialized element keeps the context properties (EKU restrictions, friendly name).
    DWORD size = 0;
    if (!::CertSerializeCertificateStoreElement(cert, 0, nullptr, &size)) {
        return fail_win32("CertSerializeCertificateStoreElement " + str::to_utf8(identifier));
    }
    std::vector<std::byte> out(size);
    if (!::CertSerializeCertificateStoreElement(cert, 0, reinterpret_cast<BYTE*>(out.data()), &size)) {
        return fail_win32("CertSerializeCertificateStoreElement " + str::to_utf8(identifier));
    }
    out.resize(size);
    return out;
}

Status delete_certificate(const std::wstring& identifier) {
    UM_TRY_ASSIGN(const auto loc, parse_cert_identifier(identifier));
    UM_TRY_ASSIGN(auto store, open_store(loc, true));
    PCCERT_CONTEXT cert = find_cert(store.get(), loc);
    if (cert == nullptr) return {};
    // CertDeleteCertificateFromStore frees the context, even on failure.
    if (!::CertDeleteCertificateFromStore(cert)) {
        return fail_win32("CertDeleteCertificateFromStore " + str::to_utf8(identifier));
    }
    return {};
}

Status add_certificate(const std::wstring& identifier, std::span<const std::byte> data) {
    UM_TRY_ASSIGN(const auto loc, parse_cert_identifier(identifier));
    const auto* bytes = reinterpret_cast<const BYTE*>(data.data());
    const auto size = static_cast<DWORD>(data.size());
    PCCERT_CONTEXT cert = nullptr;
    const void* element = nullptr;
    DWORD type = 0;
    // A NULL store yields a context (with its properties) that is not persisted anywhere.
    if (::CertAddSerializedElementToStore(nullptr, bytes, size, CERT_STORE_ADD_ALWAYS, 0,
                                          CERT_STORE_CERTIFICATE_CONTEXT_FLAG, &type, &element) &&
        type == CERT_STORE_CERTIFICATE_CONTEXT) {
        cert = static_cast<PCCERT_CONTEXT>(element);
    } else {
        cert = ::CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, bytes, size);  // older archives
    }
    if (cert == nullptr) return fail(Errc::integrity_violation, "archived certificate cannot be decoded");
    auto free_cert = wil::scope_exit([&] { ::CertFreeCertificateContext(cert); });
    // The thumbprint is computed from the encoded certificate, never taken from a property.
    std::array<BYTE, 20> sha1{};
    DWORD sha1_size = static_cast<DWORD>(sha1.size());
    if (!::CryptHashCertificate2(BCRYPT_SHA1_ALGORITHM, 0, nullptr, cert->pbCertEncoded, cert->cbCertEncoded,
                                 sha1.data(), &sha1_size) ||
        sha1_size != sha1.size() || sha1 != loc.sha1) {
        return fail(Errc::integrity_violation, "archived certificate does not match " + str::to_utf8(identifier));
    }
    UM_TRY_ASSIGN(auto store, open_store(loc, true));
    if (!::CertAddCertificateContextToStore(store.get(), cert, CERT_STORE_ADD_USE_EXISTING, nullptr)) {
        return fail_win32("CertAddCertificateContextToStore " + str::to_utf8(identifier));
    }
    return {};
}

// ============================== WMI ==============================

Result<std::wstring> export_wmi_object(const std::wstring& relpath) {
    ComScope com;
    UM_TRY_ASSIGN(auto services, connect_subscription_namespace());
    wil::com_ptr_nothrow<IWbemClassObject> obj;
    HRESULT hr = services->GetObject(bstr(relpath).get(), 0, nullptr, &obj, nullptr);
    if (FAILED(hr)) return fail_hr(hr, "GetObject " + str::to_utf8(relpath));
    wil::unique_bstr mof;
    hr = obj->GetObjectText(0, &mof);
    if (FAILED(hr)) return fail_hr(hr, "GetObjectText");
    return from_bstr(mof.get());
}

Status delete_wmi_object(const std::wstring& relpath) {
    ComScope com;
    UM_TRY_ASSIGN(auto services, connect_subscription_namespace());
    const HRESULT hr = services->DeleteInstance(bstr(relpath).get(), 0, nullptr, nullptr);
    if (hr == WBEM_E_NOT_FOUND) return {};
    if (FAILED(hr)) return fail_hr(hr, "DeleteInstance " + str::to_utf8(relpath));
    return {};
}

Status compile_wmi_mof(const std::wstring& mof) {
    ComScope com;
    wil::com_ptr_nothrow<IMofCompiler> compiler;
    HRESULT hr = ::CoCreateInstance(CLSID_MofCompiler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&compiler));
    if (FAILED(hr)) return fail_hr(hr, "CoCreateInstance(MofCompiler)");
    // UTF-16LE with BOM, targeting root\subscription.
    std::wstring text = L"\xFEFF#pragma namespace(\"\\\\\\\\.\\\\root\\\\subscription\")\r\n" + mof;
    WBEM_COMPILE_STATUS_INFO info{};
    hr = compiler->CompileBuffer(static_cast<long>(text.size() * sizeof(wchar_t)),
                                 reinterpret_cast<BYTE*>(text.data()), nullptr, nullptr, nullptr, nullptr, 0, 0, 0,
                                 &info);
    if (hr != WBEM_S_NO_ERROR) {
        return fail_hr(info.hRes != 0 ? info.hRes : hr, std::format("MOF compilation failed (line {})", info.FirstLine));
    }
    return {};
}

// ============================== fonts ==============================

Status unregister_font(const std::wstring& font_file) {
    // Not loaded is fine: the registry value and file are removed by their own plan items.
    ::RemoveFontResourceExW(font_file.c_str(), 0, nullptr);
    DWORD_PTR result = 0;
    ::SendMessageTimeoutW(HWND_BROADCAST, WM_FONTCHANGE, 0, 0, SMTO_ABORTIFHUNG, 2000, &result);
    return {};
}

}  // namespace unmark::uninstall
