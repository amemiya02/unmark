#include "unmark/uninstall/restart_manager.hpp"

#include <windows.h>
#include <restartmanager.h>

#include <algorithm>
#include <vector>

#include "unmark/core/strings.hpp"

#pragma comment(lib, "rstrtmgr.lib")

namespace unmark::uninstall {

namespace {

AppType map_type(RM_APP_TYPE t) {
    switch (t) {
        case RmMainWindow: return AppType::main_window;
        case RmOtherWindow: return AppType::other_window;
        case RmService: return AppType::service;
        case RmExplorer: return AppType::explorer;
        case RmConsole: return AppType::console;
        case RmCritical: return AppType::critical;
        default: return AppType::unknown;
    }
}

}  // namespace

Result<std::unique_ptr<RestartManagerSession>> RestartManagerSession::create(std::span<const std::wstring> paths) {
    std::unique_ptr<RestartManagerSession> s(new RestartManagerSession());
    DWORD handle = 0;
    WCHAR key[CCH_RM_SESSION_KEY + 1] = {};
    DWORD rc = ::RmStartSession(&handle, 0, key);
    if (rc != ERROR_SUCCESS) {
        return fail_win32(rc, "RmStartSession");
    }
    s->handle_ = handle;
    s->open_ = true;
    std::vector<LPCWSTR> files;
    files.reserve(paths.size());
    for (const auto& p : paths) {
        files.push_back(p.c_str());
    }
    // RmRegisterResources accepts at most a few thousand files per call; register in chunks.
    constexpr std::size_t k_batch = 512;
    for (std::size_t i = 0; i < files.size(); i += k_batch) {
        const auto n = static_cast<UINT>(std::min<std::size_t>(k_batch, files.size() - i));
        rc = ::RmRegisterResources(handle, n, files.data() + i, 0, nullptr, 0, nullptr);
        if (rc != ERROR_SUCCESS) {
            return fail_win32(rc, "RmRegisterResources");
        }
    }
    return s;
}

RestartManagerSession::~RestartManagerSession() {
    if (open_) {
        ::RmEndSession(handle_);
    }
}

Result<LockReport> RestartManagerSession::query() {
    LockReport report;
    UINT needed = 0, count = 0;
    DWORD reasons = 0;
    std::vector<RM_PROCESS_INFO> info;
    for (int attempt = 0; attempt < 5; ++attempt) {
        count = static_cast<UINT>(info.size());
        const DWORD rc = ::RmGetList(handle_, &needed, &count, info.empty() ? nullptr : info.data(), &reasons);
        if (rc == ERROR_SUCCESS) {
            info.resize(count);
            break;
        }
        if (rc != ERROR_MORE_DATA) {
            return fail_win32(rc, "RmGetList");
        }
        info.resize(needed);
    }
    report.reboot_required = (reasons & (RmRebootReasonPermissionDenied | RmRebootReasonSessionMismatch |
                                         RmRebootReasonCriticalProcess | RmRebootReasonCriticalService |
                                         RmRebootReasonDetectedSelf)) != 0;
    for (const auto& p : info) {
        LockingProcess lp;
        lp.pid = p.Process.dwProcessId;
        lp.start_time = filetime_from_parts(p.Process.ProcessStartTime.dwLowDateTime,
                                            p.Process.ProcessStartTime.dwHighDateTime);
        lp.name = p.strAppName;
        lp.service_name = p.strServiceShortName;
        lp.type = map_type(p.ApplicationType);
        lp.restartable = p.bRestartable != FALSE;
        if (lp.type == AppType::critical) {
            report.reboot_required = true;
        }
        report.processes.push_back(std::move(lp));
    }
    return report;
}

Status RestartManagerSession::shutdown(bool force, bool only_restartable) {
    ULONG flags = 0;
    if (force) flags |= RmForceShutdown;
    if (only_restartable) flags |= RmShutdownOnlyRegistered;
    const DWORD rc = ::RmShutdown(handle_, flags, nullptr);
    if (rc != ERROR_SUCCESS) {
        return fail_win32(rc, "RmShutdown");
    }
    return {};
}

Status RestartManagerSession::restart() {
    const DWORD rc = ::RmRestart(handle_, 0, nullptr);
    if (rc != ERROR_SUCCESS) {
        return fail_win32(rc, "RmRestart");
    }
    return {};
}

Result<LockReport> query_locks(std::span<const std::wstring> paths) {
    if (paths.empty()) {
        return LockReport{};
    }
    UM_TRY_ASSIGN(auto session, RestartManagerSession::create(paths));
    return session->query();
}

}  // namespace unmark::uninstall
