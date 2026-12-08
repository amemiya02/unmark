#include "unmark/core/process_info.hpp"

#include <windows.h>
#include <winternl.h>

#include <vector>

#include <wil/resource.h>

#include "unmark/core/path.hpp"

namespace unmark::process {

namespace {

wil::unique_handle open_limited(std::uint32_t pid) {
    return wil::unique_handle(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
}

using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
constexpr ULONG k_process_command_line_information = 60;  // PROCESSINFOCLASS, Windows 8.1+

}  // namespace

Result<std::wstring> image_path(std::uint32_t pid) {
    auto h = open_limited(pid);
    if (!h) {
        return fail_win32("OpenProcess");
    }
    std::wstring buffer(32768, L'\0');
    DWORD size = static_cast<DWORD>(buffer.size());
    if (!::QueryFullProcessImageNameW(h.get(), 0, buffer.data(), &size)) {
        return fail_win32("QueryFullProcessImageName");
    }
    buffer.resize(size);
    return path::normalize(buffer);
}

Result<std::wstring> command_line(std::uint32_t pid) {
    static const auto query = reinterpret_cast<NtQueryInformationProcessFn>(
        ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (query == nullptr) {
        return fail(Errc::unsupported, "NtQueryInformationProcess unavailable");
    }
    auto h = open_limited(pid);
    if (!h) {
        return fail_win32("OpenProcess");
    }
    ULONG needed = 0;
    std::vector<std::byte> buffer(4096);
    for (int attempt = 0; attempt < 3; ++attempt) {
        const NTSTATUS st = query(h.get(), k_process_command_line_information, buffer.data(),
                                  static_cast<ULONG>(buffer.size()), &needed);
        if (st >= 0) {
            const auto* us = reinterpret_cast<const UNICODE_STRING*>(buffer.data());
            return std::wstring(us->Buffer, us->Length / sizeof(wchar_t));
        }
        if (needed <= buffer.size()) {
            return fail_hr(static_cast<std::int32_t>(HRESULT_FROM_NT(st)), "NtQueryInformationProcess");
        }
        buffer.resize(needed);
    }
    return fail(Errc::busy, "command line size kept changing");
}

Result<FileTime> start_time(std::uint32_t pid) {
    auto h = open_limited(pid);
    if (!h) {
        return fail_win32("OpenProcess");
    }
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!::GetProcessTimes(h.get(), &created, &exited, &kernel, &user)) {
        return fail_win32("GetProcessTimes");
    }
    return filetime_from_parts(created.dwLowDateTime, created.dwHighDateTime);
}

}  // namespace unmark::process
