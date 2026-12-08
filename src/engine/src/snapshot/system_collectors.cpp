#include "unmark/snapshot/system_collectors.hpp"

#include <windows.h>
#include <wincrypt.h>
#include <oleauto.h>
#include <netfw.h>
#include <taskschd.h>
#include <wbemidl.h>

#include <format>
#include <map>
#include <thread>

#include <wil/com.h>
#include <wil/resource.h>

#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/crypto/hash.hpp"

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "wbemuuid.lib")

namespace unmark::snapshot {

namespace {

using nlohmann::json;

// COM apartment for the current thread; tolerates an existing STA (RPC_E_CHANGED_MODE).
class ComScope {
public:
    ComScope() {
        const HRESULT hr = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        owns_ = SUCCEEDED(hr);
        ok_ = SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE;
        hr_ = hr;
    }
    ~ComScope() {
        if (owns_) {
            ::CoUninitialize();
        }
    }
    ComScope(const ComScope&) = delete;
    ComScope& operator=(const ComScope&) = delete;
    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] HRESULT hr() const noexcept { return hr_; }

private:
    bool owns_ = false;
    bool ok_ = false;
    HRESULT hr_ = S_OK;
};

std::string u8(const wchar_t* s) { return s != nullptr ? str::to_utf8(s) : std::string{}; }
// BSTR is a typedef of wchar_t*: a distinct name keeps plain strings from binding to the
// length-prefixed BSTR reader by overload resolution.
std::string u8_bstr(BSTR s) { return s != nullptr ? str::to_utf8(std::wstring_view(s, ::SysStringLen(s))) : std::string{}; }

std::string short_hash(std::string_view text, std::size_t chars = 12) {
    const auto h = crypto::sha256_hex(text);
    return h ? h->substr(0, chars) : std::string(chars, '0');
}

// ---- services ------------------------------------------------------------------------------

std::string_view start_type_name(DWORD t) {
    switch (t) {
        case SERVICE_BOOT_START: return "boot";
        case SERVICE_SYSTEM_START: return "system";
        case SERVICE_AUTO_START: return "auto";
        case SERVICE_DEMAND_START: return "demand";
        case SERVICE_DISABLED: return "disabled";
        default: return "unknown";
    }
}

json service_state(SC_HANDLE scm, const ENUM_SERVICE_STATUS_PROCESSW& e) {
    json st = {{"displayName", u8(e.lpDisplayName)}, {"serviceType", e.ServiceStatusProcess.dwServiceType}};
    wil::unique_schandle svc(::OpenServiceW(scm, e.lpServiceName, SERVICE_QUERY_CONFIG));
    if (!svc) {
        st["configReadable"] = false;
        return st;
    }
    DWORD needed = 0;
    ::QueryServiceConfigW(svc.get(), nullptr, 0, &needed);
    if (needed > 0) {
        std::vector<std::byte> buffer(needed);
        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
        if (::QueryServiceConfigW(svc.get(), cfg, needed, &needed)) {
            st["binaryPath"] = u8(cfg->lpBinaryPathName);
            st["startType"] = start_type_name(cfg->dwStartType);
            st["errorControl"] = cfg->dwErrorControl;
            st["account"] = u8(cfg->lpServiceStartName);
            st["loadOrderGroup"] = u8(cfg->lpLoadOrderGroup);
            json deps = json::array();
            if (cfg->lpDependencies != nullptr) {
                for (const wchar_t* d = cfg->lpDependencies; *d != L'\0'; d += wcslen(d) + 1) {
                    deps.push_back(u8(d));
                }
            }
            st["dependencies"] = std::move(deps);
        }
    }
    SERVICE_DELAYED_AUTO_START_INFO delayed{};
    if (::QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_DELAYED_AUTO_START_INFO, reinterpret_cast<LPBYTE>(&delayed),
                               sizeof(delayed), &needed)) {
        st["delayedAutoStart"] = delayed.fDelayedAutostart != FALSE;
    }
    needed = 0;
    ::QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_DESCRIPTION, nullptr, 0, &needed);
    if (needed > 0) {
        std::vector<std::byte> buffer(needed);
        if (::QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_DESCRIPTION, reinterpret_cast<LPBYTE>(buffer.data()),
                                   needed, &needed)) {
            st["description"] = u8(reinterpret_cast<SERVICE_DESCRIPTIONW*>(buffer.data())->lpDescription);
        }
    }
    return st;
}

}  // namespace

Result<std::vector<SystemObject>> collect_services() {
    wil::unique_schandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE));
    if (!scm) {
        return fail_win32("OpenSCManager");
    }
    std::vector<SystemObject> out;
    std::vector<std::byte> buffer(256 * 1024);
    DWORD resume = 0;
    for (;;) {
        DWORD needed = 0, count = 0;
        const BOOL ok = ::EnumServicesStatusExW(scm.get(), SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER,
                                                SERVICE_STATE_ALL, reinterpret_cast<LPBYTE>(buffer.data()),
                                                static_cast<DWORD>(buffer.size()), &needed, &count, &resume, nullptr);
        const DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
        if (!ok && err != ERROR_MORE_DATA) {
            return fail_win32(err, "EnumServicesStatusEx");
        }
        const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
        for (DWORD i = 0; i < count; ++i) {
            SystemObject o;
            o.type = SystemArtifactType::service;
            o.identifier = entries[i].lpServiceName;
            o.state = service_state(scm.get(), entries[i]);
            out.push_back(std::move(o));
        }
        if (ok) {
            break;
        }
        if (needed > buffer.size()) {
            buffer.resize(needed);
        }
    }
    return out;
}

// ---- scheduled tasks ---------------------------------------------------------------------

namespace {

void collect_task_folder(ITaskFolder* folder, std::vector<SystemObject>& out, int depth, int& errors) {
    if (depth > 64) {
        ++errors;
        return;
    }
    wil::com_ptr_nothrow<IRegisteredTaskCollection> tasks;
    if (FAILED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks)) || !tasks) {
        ++errors;
    } else {
        LONG count = 0;
        tasks->get_Count(&count);
        for (LONG i = 1; i <= count; ++i) {
            VARIANT index;
            ::VariantInit(&index);
            index.vt = VT_I4;
            index.lVal = i;
            wil::com_ptr_nothrow<IRegisteredTask> task;
            if (FAILED(tasks->get_Item(index, &task)) || !task) {
                continue;
            }
            wil::unique_bstr path, xml;
            task->get_Path(&path);
            SystemObject o;
            o.type = SystemArtifactType::scheduled_task;
            o.identifier = path ? std::wstring(path.get()) : std::wstring{};
            if (o.identifier.empty()) {
                continue;
            }
            VARIANT_BOOL enabled = VARIANT_FALSE;
            task->get_Enabled(&enabled);
            o.state["enabled"] = enabled != VARIANT_FALSE;
            if (SUCCEEDED(task->get_Xml(&xml)) && xml) {
                const auto text = u8_bstr(xml.get());
                if (auto h = crypto::sha256_hex(text)) {
                    o.state["xmlSha256"] = *h;
                }
            }
            wil::com_ptr_nothrow<ITaskDefinition> def;
            if (SUCCEEDED(task->get_Definition(&def)) && def) {
                wil::com_ptr_nothrow<IRegistrationInfo> reg;
                if (SUCCEEDED(def->get_RegistrationInfo(&reg)) && reg) {
                    wil::unique_bstr author;
                    if (SUCCEEDED(reg->get_Author(&author)) && author) {
                        o.state["author"] = u8_bstr(author.get());
                    }
                }
                wil::com_ptr_nothrow<IActionCollection> actions;
                json exec = json::array();
                if (SUCCEEDED(def->get_Actions(&actions)) && actions) {
                    LONG n = 0;
                    actions->get_Count(&n);
                    for (LONG a = 1; a <= n; ++a) {
                        wil::com_ptr_nothrow<IAction> action;
                        if (FAILED(actions->get_Item(a, &action)) || !action) {
                            continue;
                        }
                        auto exec_action = action.try_query<IExecAction>();
                        if (!exec_action) {
                            continue;
                        }
                        wil::unique_bstr exe, args;
                        exec_action->get_Path(&exe);
                        exec_action->get_Arguments(&args);
                        exec.push_back({{"path", u8_bstr(exe.get())}, {"arguments", u8_bstr(args.get())}});
                    }
                }
                o.state["actions"] = std::move(exec);
            }
            out.push_back(std::move(o));
        }
    }
    wil::com_ptr_nothrow<ITaskFolderCollection> folders;
    if (FAILED(folder->GetFolders(0, &folders)) || !folders) {
        ++errors;
    } else {
        LONG count = 0;
        folders->get_Count(&count);
        for (LONG i = 1; i <= count; ++i) {
            VARIANT index;
            ::VariantInit(&index);
            index.vt = VT_I4;
            index.lVal = i;
            wil::com_ptr_nothrow<ITaskFolder> sub;
            if (SUCCEEDED(folders->get_Item(index, &sub)) && sub) {
                collect_task_folder(sub.get(), out, depth + 1, errors);
            } else {
                ++errors;
            }
        }
    }
}

}  // namespace

Result<std::vector<SystemObject>> collect_scheduled_tasks() {
    ComScope com;
    if (!com.ok()) {
        return fail_hr(com.hr(), "CoInitializeEx");
    }
    wil::com_ptr_nothrow<ITaskService> service;
    HRESULT hr = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&service));
    if (FAILED(hr)) {
        return fail_hr(hr, "CoCreateInstance(TaskScheduler)");
    }
    VARIANT empty;
    ::VariantInit(&empty);
    hr = service->Connect(empty, empty, empty, empty);
    if (FAILED(hr)) {
        return fail_hr(hr, "ITaskService::Connect");
    }
    wil::com_ptr_nothrow<ITaskFolder> root;
    wil::unique_bstr root_path(::SysAllocString(L"\\"));
    hr = service->GetFolder(root_path.get(), &root);
    if (FAILED(hr)) {
        return fail_hr(hr, "ITaskService::GetFolder");
    }
    std::vector<SystemObject> out;
    int errors = 0;
    collect_task_folder(root.get(), out, 0, errors);
    if (errors != 0) {
        // A partial list would diff as phantom creations/deletions.
        return fail(Errc::access_denied, std::format("{} task folders could not be enumerated", errors));
    }
    return out;
}

// ---- firewall ------------------------------------------------------------------------------

std::wstring firewall_rule_identifier(const json& s) {
    // Everything that distinguishes two rules except the enabled flag (toggling a rule is a
    // modification of the same rule, not a different rule).
    const json key = json::array({s.value("name", ""), s.value("direction", ""), s.value("action", ""),
                                  s.value("applicationName", ""), s.value("serviceName", ""), s.value("protocol", 0),
                                  s.value("localPorts", ""), s.value("remotePorts", ""),
                                  s.value("localAddresses", ""), s.value("remoteAddresses", ""),
                                  s.value("interfaceTypes", ""), s.value("profiles", 0),
                                  s.value("edgeTraversal", false), s.value("grouping", ""),
                                  s.value("description", "")});
    return str::to_wide(std::format("{} {{{}}}", s.value("name", ""),
                                    short_hash(key.dump(-1, ' ', false, json::error_handler_t::replace))));
}

Result<std::vector<SystemObject>> collect_firewall_rules() {
    ComScope com;
    if (!com.ok()) {
        return fail_hr(com.hr(), "CoInitializeEx");
    }
    wil::com_ptr_nothrow<INetFwPolicy2> policy;
    HRESULT hr = ::CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&policy));
    if (FAILED(hr)) {
        return fail_hr(hr, "CoCreateInstance(NetFwPolicy2)");
    }
    wil::com_ptr_nothrow<INetFwRules> rules;
    hr = policy->get_Rules(&rules);
    if (FAILED(hr)) {
        return fail_hr(hr, "INetFwPolicy2::get_Rules");
    }
    wil::com_ptr_nothrow<IUnknown> unk;
    hr = rules->get__NewEnum(&unk);
    if (FAILED(hr)) {
        return fail_hr(hr, "INetFwRules::get__NewEnum");
    }
    auto enumerator = unk.try_query<IEnumVARIANT>();
    if (!enumerator) {
        return fail(Errc::internal, "firewall rule enumerator unavailable");
    }
    std::vector<SystemObject> out;
    for (;;) {
        VARIANT v;
        ::VariantInit(&v);
        ULONG fetched = 0;
        if (enumerator->Next(1, &v, &fetched) != S_OK || fetched == 0) {
            break;
        }
        wil::com_ptr_nothrow<INetFwRule> rule;
        if (v.vt == VT_DISPATCH && v.pdispVal != nullptr) {
            v.pdispVal->QueryInterface(IID_PPV_ARGS(&rule));
        }
        ::VariantClear(&v);
        if (!rule) {
            continue;
        }
        auto bstr_prop = [&](auto getter) {
            wil::unique_bstr b;
            (rule.get()->*getter)(&b);
            return u8_bstr(b.get());
        };
        json st;
        st["name"] = bstr_prop(&INetFwRule::get_Name);
        st["description"] = bstr_prop(&INetFwRule::get_Description);
        st["applicationName"] = bstr_prop(&INetFwRule::get_ApplicationName);
        st["serviceName"] = bstr_prop(&INetFwRule::get_ServiceName);
        st["localPorts"] = bstr_prop(&INetFwRule::get_LocalPorts);
        st["remotePorts"] = bstr_prop(&INetFwRule::get_RemotePorts);
        st["localAddresses"] = bstr_prop(&INetFwRule::get_LocalAddresses);
        st["remoteAddresses"] = bstr_prop(&INetFwRule::get_RemoteAddresses);
        st["grouping"] = bstr_prop(&INetFwRule::get_Grouping);
        st["interfaceTypes"] = bstr_prop(&INetFwRule::get_InterfaceTypes);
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
        VARIANT_BOOL enabled = VARIANT_FALSE, edge = VARIANT_FALSE;
        rule->get_Enabled(&enabled);
        rule->get_EdgeTraversal(&edge);
        st["enabled"] = enabled != VARIANT_FALSE;
        st["edgeTraversal"] = edge != VARIANT_FALSE;

        SystemObject o;
        o.type = SystemArtifactType::firewall_rule;
        o.identifier = firewall_rule_identifier(st);
        o.state = std::move(st);
        out.push_back(std::move(o));
    }
    // Byte-identical rules are legal; number them so the snapshot diff counts them as a
    // multiset (an installer adding a third copy shows up as "#3" created).
    std::map<std::wstring, int> seen;
    for (auto& o : out) {
        const int n = ++seen[str::to_upper(o.identifier)];
        if (n > 1) {
            o.identifier += std::format(L" #{}", n);
        }
    }
    return out;
}

// ---- certificates ------------------------------------------------------------------------

namespace {

struct StoreSpec {
    DWORD location;
    std::wstring name;   // store name passed to CertOpenStore ("ROOT" or "<sid>\ROOT")
    std::wstring label;  // identifier prefix ("LocalMachine\ROOT", "User(<sid>)\ROOT")
};

std::string filetime_iso(const FILETIME& ft) { return to_iso8601(filetime_from_parts(ft.dwLowDateTime, ft.dwHighDateTime)); }

void collect_store(const StoreSpec& spec, std::vector<SystemObject>& out, std::vector<std::string>& errors) {
    // Registry physical store only: logical stores also merge in other locations (e.g. a
    // user's ROOT view includes every machine root), which would blur attribution.
    HCERTSTORE store = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0,
                                       spec.location | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
                                       spec.name.c_str());
    if (store == nullptr) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_FILE_NOT_FOUND) {
            errors.push_back(std::format("open certificate store {} failed: {}", str::to_utf8(spec.label), err));
        }
        return;
    }
    PCCERT_CONTEXT cert = nullptr;
    while ((cert = ::CertEnumCertificatesInStore(store, cert)) != nullptr) {
        BYTE thumb[20];
        DWORD thumb_len = sizeof(thumb);
        if (!::CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, thumb, &thumb_len)) {
            continue;
        }
        wchar_t subject[512] = {};
        wchar_t issuer[512] = {};
        ::CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, subject, 512);
        ::CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, nullptr, issuer, 512);
        const auto encoded = std::span<const std::byte>(reinterpret_cast<const std::byte*>(cert->pbCertEncoded),
                                                        cert->cbCertEncoded);
        const std::string thumbprint = str::hex_encode(std::span<const std::uint8_t>(thumb, thumb_len));
        SystemObject o;
        o.type = SystemArtifactType::root_certificate;
        o.identifier = spec.label + L"\\" + str::to_wide(thumbprint);
        o.state = {
            {"store", str::to_utf8(spec.label)},
            {"thumbprint", thumbprint},
            {"subject", u8(subject)},
            {"issuer", u8(issuer)},
            {"notBefore", filetime_iso(cert->pCertInfo->NotBefore)},
            {"notAfter", filetime_iso(cert->pCertInfo->NotAfter)},
            {"sha256", crypto::sha256(encoded) ? crypto::to_hex(*crypto::sha256(encoded)) : ""},
        };
        out.push_back(std::move(o));
    }
    ::CertCloseStore(store, 0);
}

}  // namespace

Result<std::vector<SystemObject>> collect_certificates(const std::wstring& user_sid) {
    std::vector<StoreSpec> stores;
    for (const wchar_t* name : {L"ROOT", L"CA", L"TrustedPublisher", L"TrustedPeople"}) {
        stores.push_back({CERT_SYSTEM_STORE_LOCAL_MACHINE, name, std::wstring(L"LocalMachine\\") + name});
    }
    if (!user_sid.empty()) {
        // Our own stores are opened as CURRENT_USER (standard users may not open their hive
        // through the USERS location); other users' stores through USERS\<sid> (service).
        const bool self = security::current_user_sid().value_or(L"") == user_sid;
        for (const wchar_t* name : {L"ROOT", L"TrustedPublisher"}) {
            stores.push_back({self ? static_cast<DWORD>(CERT_SYSTEM_STORE_CURRENT_USER)
                                   : static_cast<DWORD>(CERT_SYSTEM_STORE_USERS),
                              self ? std::wstring(name) : user_sid + L"\\" + name,
                              L"User(" + user_sid + L")\\" + name});
        }
    }
    std::vector<SystemObject> out;
    std::vector<std::string> errors;
    for (const auto& s : stores) {
        collect_store(s, out, errors);
    }
    if (!errors.empty()) {
        return fail(Errc::win32, errors.front());
    }
    return out;
}

// ---- WMI ------------------------------------------------------------------------------------

namespace {

std::string variant_text(const VARIANT& v) {
    if (v.vt == VT_BSTR && v.bstrVal != nullptr) {
        return u8_bstr(v.bstrVal);
    }
    return {};
}

}  // namespace

Result<std::vector<SystemObject>> collect_wmi_subscriptions() {
    ComScope com;
    if (!com.ok()) {
        return fail_hr(com.hr(), "CoInitializeEx");
    }
    wil::com_ptr_nothrow<IWbemLocator> locator;
    HRESULT hr = ::CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&locator));
    if (FAILED(hr)) {
        return fail_hr(hr, "CoCreateInstance(WbemLocator)");
    }
    wil::com_ptr_nothrow<IWbemServices> services;
    wil::unique_bstr ns(::SysAllocString(L"ROOT\\subscription"));
    hr = locator->ConnectServer(ns.get(), nullptr, nullptr, nullptr, WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr,
                                &services);
    if (FAILED(hr)) {
        return fail_hr(hr, "IWbemLocator::ConnectServer(root\\subscription)");
    }
    hr = ::CoSetProxyBlanket(services.get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                             RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hr)) {
        return fail_hr(hr, "CoSetProxyBlanket");
    }
    std::vector<SystemObject> out;
    wil::unique_bstr wql(::SysAllocString(L"WQL"));
    for (const wchar_t* cls : {L"__EventFilter", L"__EventConsumer", L"__FilterToConsumerBinding"}) {
        const std::wstring q = std::wstring(L"SELECT * FROM ") + cls;
        wil::unique_bstr query(::SysAllocString(q.c_str()));
        wil::com_ptr_nothrow<IEnumWbemClassObject> e;
        hr = services->ExecQuery(wql.get(), query.get(), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                                 nullptr, &e);
        if (FAILED(hr)) {
            return fail_hr(hr, "ExecQuery " + str::to_utf8(q));
        }
        for (;;) {
            wil::com_ptr_nothrow<IWbemClassObject> obj;
            ULONG returned = 0;
            hr = e->Next(10'000, 1, &obj, &returned);
            if (hr == WBEM_S_TIMEDOUT) {
                return fail(Errc::timeout, "WMI enumeration timed out");
            }
            if (FAILED(hr)) {
                return fail_hr(hr, "IEnumWbemClassObject::Next");
            }
            if (hr != WBEM_S_NO_ERROR || returned == 0) {
                break;
            }
            SystemObject o;
            o.type = SystemArtifactType::wmi_subscription;
            json st;
            for (const wchar_t* prop : {L"__RELPATH", L"__CLASS", L"Name", L"Query", L"QueryLanguage",
                                        L"CommandLineTemplate", L"ExecutablePath", L"ScriptingEngine", L"Filter",
                                        L"Consumer"}) {
                VARIANT v;
                ::VariantInit(&v);
                if (SUCCEEDED(obj->Get(prop, 0, &v, nullptr, nullptr))) {
                    const auto text = variant_text(v);
                    if (!text.empty()) {
                        st[str::to_utf8(prop)] = text;
                    }
                }
                ::VariantClear(&v);
            }
            wil::unique_bstr mof;
            if (SUCCEEDED(obj->GetObjectText(0, &mof)) && mof) {
                const std::wstring wide(mof.get(), ::SysStringLen(mof.get()));
                st["mofSha256"] = crypto::sha256_hex(str::to_utf8(wide)).value_or("");
                // Truncate by characters (never inside a UTF-8 sequence).
                st["mof"] = wide.size() > 4096 ? str::to_utf8(wide.substr(0, 4096)) + "..." : str::to_utf8(wide);
            }
            o.identifier = str::to_wide(st.value("__RELPATH", std::string{}));
            if (o.identifier.empty()) {
                continue;
            }
            o.state = std::move(st);
            out.push_back(std::move(o));
        }
    }
    return out;
}

// ---- snapshot & diff -----------------------------------------------------------------------

Result<SystemSnapshot> take_system_snapshot(const CollectorOptions& options) {
    SystemSnapshot snap;
    snap.taken_at = now_filetime();
    // COM collectors run on a fresh MTA thread so the caller's apartment does not matter.
    std::thread worker([&] {
        ComScope com;
        auto run = [&](bool enabled, SystemArtifactType type, std::string_view name, auto&& collector) {
            if (!enabled) {
                return;
            }
            Result<std::vector<SystemObject>> r = fail(Errc::internal, "collector did not run");
            try {
                r = collector();
            } catch (const std::exception& ex) {
                r = fail(Errc::internal, std::string("collector threw: ") + ex.what());
            }
            if (r) {
                for (auto& o : *r) {
                    snap.objects.push_back(std::move(o));
                }
            } else {
                snap.warnings.push_back(std::format("{} collector failed: {}", name, r.error().describe()));
                snap.failed_types.push_back(type);
            }
        };
        run(options.services, SystemArtifactType::service, "services", [] { return collect_services(); });
        run(options.scheduled_tasks, SystemArtifactType::scheduled_task, "scheduled tasks",
            [] { return collect_scheduled_tasks(); });
        run(options.firewall_rules, SystemArtifactType::firewall_rule, "firewall",
            [] { return collect_firewall_rules(); });
        run(options.certificates, SystemArtifactType::root_certificate, "certificates",
            [&] { return collect_certificates(options.user_sid); });
        run(options.wmi_subscriptions, SystemArtifactType::wmi_subscription, "wmi",
            [] { return collect_wmi_subscriptions(); });
    });
    worker.join();
    return snap;
}

std::vector<SystemChange> diff_system(const SystemSnapshot& before, const SystemSnapshot& after) {
    using Key = std::pair<SystemArtifactType, std::wstring>;
    auto index = [](const SystemSnapshot& s) {
        std::map<Key, const SystemObject*> m;
        for (const auto& o : s.objects) {
            m.emplace(Key{o.type, str::to_upper(o.identifier)}, &o);
        }
        return m;
    };
    auto failed = [&](SystemArtifactType t) {
        auto has = [t](const std::vector<SystemArtifactType>& v) { return std::find(v.begin(), v.end(), t) != v.end(); };
        return has(before.failed_types) || has(after.failed_types);
    };
    const auto b = index(before);
    const auto a = index(after);
    std::vector<SystemChange> out;
    auto change = [](const SystemObject& o, OpType op, const json* before_state, const json* after_state) {
        SystemChange c;
        c.type = o.type;
        c.identifier = o.identifier;
        c.op = op;
        if (before_state != nullptr) c.before.emplace(*before_state);
        if (after_state != nullptr) c.after.emplace(*after_state);
        return c;
    };
    for (const auto& [key, obj] : a) {
        if (failed(key.first)) {
            continue;
        }
        const auto it = b.find(key);
        if (it == b.end()) {
            out.push_back(change(*obj, OpType::created, nullptr, &obj->state));
        } else if (it->second->state != obj->state) {
            out.push_back(change(*obj, OpType::modified, &it->second->state, &obj->state));
        }
    }
    for (const auto& [key, obj] : b) {
        if (failed(key.first)) {
            continue;
        }
        if (!a.contains(key)) {
            out.push_back(change(*obj, OpType::deleted, &obj->state, nullptr));
        }
    }
    return out;
}

}  // namespace unmark::snapshot
