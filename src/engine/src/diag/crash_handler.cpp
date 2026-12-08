#include "unmark/diag/crash_handler.hpp"

#include <windows.h>
#include <dbghelp.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <format>
#include <vector>

#include "unmark/fs/file_info.hpp"

#pragma comment(lib, "dbghelp.lib")

namespace unmark::diag {

namespace {

constexpr DWORD k_terminate_exception_code = 0xE0554D01;  // 'UM' + 1: std::terminate / abort

// Everything the crash path needs is preallocated at install time: the dump thread must not
// allocate (the faulting thread may hold the heap lock) and no std:: containers are touched.
struct CrashState {
    wchar_t prefix[MAX_PATH * 2] = {};       // "<dir>\<app>_"
    bool full_memory = false;

    HANDLE request = nullptr;   // auto-reset: a dump is requested
    HANDLE done = nullptr;      // manual-reset: the dump has been written
    HANDLE thread = nullptr;

    // Request parameters, written by the requesting thread before signalling.
    EXCEPTION_POINTERS* exception = nullptr;
    DWORD thread_id = 0;
    wchar_t last_path[MAX_PATH * 2] = {};
    wchar_t reason[256] = {};                // stored as a CommentStreamW user stream
    std::atomic<bool> writing{false};
    std::atomic<std::uint32_t> sequence{0};
};

CrashState* g_state = nullptr;

void write_dump(CrashState& st) {
    SYSTEMTIME t{};
    ::GetSystemTime(&t);
    const std::uint32_t seq = st.sequence.fetch_add(1);
    wchar_t name[MAX_PATH * 2 + 64] = {};
    _snwprintf_s(name, _TRUNCATE, L"%s%04u%02u%02u-%02u%02u%02u_%lu_%u.dmp", st.prefix, t.wYear, t.wMonth, t.wDay,
                 t.wHour, t.wMinute, t.wSecond, ::GetCurrentProcessId(), seq);
    // CREATE_NEW: never follow or overwrite anything pre-planted at the dump path.
    HANDLE file = ::CreateFileW(name, GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        st.last_path[0] = L'\0';
        return;
    }
    MINIDUMP_EXCEPTION_INFORMATION mei{};
    mei.ThreadId = st.thread_id;
    mei.ExceptionPointers = st.exception;
    mei.ClientPointers = FALSE;

    auto type = static_cast<MINIDUMP_TYPE>(MiniDumpWithIndirectlyReferencedMemory | MiniDumpWithDataSegs |
                                           MiniDumpWithHandleData | MiniDumpWithThreadInfo |
                                           MiniDumpWithUnloadedModules | MiniDumpWithProcessThreadData);
    if (st.full_memory) {
        type = static_cast<MINIDUMP_TYPE>(type | MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo);
    }
    MINIDUMP_USER_STREAM comment{};
    MINIDUMP_USER_STREAM_INFORMATION user_streams{};
    if (st.reason[0] != L'\0') {
        comment.Type = CommentStreamW;
        comment.BufferSize = static_cast<ULONG>((wcslen(st.reason) + 1) * sizeof(wchar_t));
        comment.Buffer = st.reason;
        user_streams.UserStreamCount = 1;
        user_streams.UserStreamArray = &comment;
    }
    ::MiniDumpWriteDump(::GetCurrentProcess(), ::GetCurrentProcessId(), file, type,
                        st.exception != nullptr ? &mei : nullptr,
                        user_streams.UserStreamCount != 0 ? &user_streams : nullptr, nullptr);
    ::FlushFileBuffers(file);
    ::CloseHandle(file);
    wcsncpy_s(st.last_path, name, _TRUNCATE);
}

DWORD WINAPI dump_thread_proc(void* param) {
    auto* st = static_cast<CrashState*>(param);
    for (;;) {
        if (::WaitForSingleObject(st->request, INFINITE) != WAIT_OBJECT_0) {
            return 1;
        }
        write_dump(*st);
        ::SetEvent(st->done);
    }
}

// Signals the dump thread and waits. Returns false on timeout.
bool run_dump(CrashState& st, EXCEPTION_POINTERS* ep, const wchar_t* reason, DWORD timeout_ms) {
    st.exception = ep;
    st.thread_id = ::GetCurrentThreadId();
    wcsncpy_s(st.reason, reason, _TRUNCATE);
    ::ResetEvent(st.done);  // a previous timed-out request must not satisfy this wait
    ::SetEvent(st.request);
    return ::WaitForSingleObject(st.done, timeout_ms) == WAIT_OBJECT_0;
}

// Runs on the faulting thread: do as little as possible (the stack may be exhausted).
void request_dump(EXCEPTION_POINTERS* ep) {
    CrashState* st = g_state;
    if (st == nullptr) {
        return;
    }
    bool expected = false;
    if (!st->writing.compare_exchange_strong(expected, true)) {
        // Another thread is already dumping: wait for it, then let the process die.
        ::WaitForSingleObject(st->done, 60'000);
        return;
    }
    run_dump(*st, ep, L"unhandled exception", 120'000);
    st->writing.store(false);
}

LONG WINAPI unhandled_filter(EXCEPTION_POINTERS* ep) {
    request_dump(ep);
    return EXCEPTION_EXECUTE_HANDLER;
}

[[noreturn]] void crash_with_context(DWORD code) {
    // Build exception pointers for the current context so the dump shows the caller stack.
    CONTEXT ctx{};
    ::RtlCaptureContext(&ctx);
    EXCEPTION_RECORD rec{};
    rec.ExceptionCode = code;
    rec.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
#if defined(_M_X64)
    rec.ExceptionAddress = reinterpret_cast<void*>(ctx.Rip);
#elif defined(_M_ARM64)
    rec.ExceptionAddress = reinterpret_cast<void*>(ctx.Pc);
#endif
    EXCEPTION_POINTERS ep{&rec, &ctx};
    request_dump(&ep);
    ::TerminateProcess(::GetCurrentProcess(), code);
    std::abort();
}

void on_terminate() { crash_with_context(k_terminate_exception_code); }
void on_purecall() { crash_with_context(k_terminate_exception_code); }
void on_invalid_parameter(const wchar_t*, const wchar_t*, const wchar_t*, unsigned int, uintptr_t) {
    crash_with_context(STATUS_INVALID_CRUNTIME_PARAMETER);
}
void on_sigabrt(int) { crash_with_context(k_terminate_exception_code); }

void prune(const std::filesystem::path& dir, std::size_t keep) {
    std::error_code ec;
    std::vector<std::filesystem::directory_entry> dumps;
    for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
        if (e.is_regular_file(ec) && e.path().extension() == L".dmp") {
            dumps.push_back(e);
        }
    }
    if (dumps.size() <= keep) {
        return;
    }
    std::sort(dumps.begin(), dumps.end(), [](const auto& a, const auto& b) {
        std::error_code e1, e2;
        return a.last_write_time(e1) < b.last_write_time(e2);
    });
    for (std::size_t i = 0; i + keep < dumps.size(); ++i) {
        std::filesystem::remove(dumps[i].path(), ec);
    }
}

}  // namespace

void prepare_thread_for_crash_reporting() noexcept {
    ULONG guarantee = 64 * 1024;
    ::SetThreadStackGuarantee(&guarantee);
}

Status install_crash_handler(const CrashHandlerConfig& config) {
    if (g_state != nullptr) {
        return {};
    }
    UM_TRY(fs::ensure_directory(config.dump_directory.wstring(),
                                config.restrict_directory_acl ? fs::k_sddl_system_admins_only : nullptr));
    prune(config.dump_directory, config.max_dumps > 0 ? config.max_dumps - 1 : 0);

    auto* st = new CrashState();  // intentionally leaked: must outlive every other object
    const auto prefix = std::format(L"{}\\{}_", config.dump_directory.wstring(), config.application_name);
    if (prefix.size() >= std::size(st->prefix)) {
        delete st;
        return fail(Errc::invalid_argument, "dump directory path is too long");
    }
    wcsncpy_s(st->prefix, prefix.c_str(), _TRUNCATE);
    st->full_memory = config.include_full_memory;
    st->request = ::CreateEventW(nullptr, FALSE, FALSE, nullptr);
    st->done = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (st->request == nullptr || st->done == nullptr) {
        return fail_win32("CreateEvent for crash handler");
    }
    // Generous stack: dbghelp needs it, and this thread must never be the faulting one.
    st->thread = ::CreateThread(nullptr, 256 * 1024, dump_thread_proc, st, 0, nullptr);
    if (st->thread == nullptr) {
        return fail_win32("CreateThread for crash handler");
    }
    g_state = st;

    ::SetUnhandledExceptionFilter(unhandled_filter);
    std::set_terminate(on_terminate);
    _set_purecall_handler(on_purecall);
    _set_invalid_parameter_handler(on_invalid_parameter);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    std::signal(SIGABRT, on_sigabrt);
    prepare_thread_for_crash_reporting();
    return {};
}

Result<std::filesystem::path> write_dump_now(std::wstring_view reason) {
    CrashState* st = g_state;
    if (st == nullptr) {
        return fail(Errc::precondition_failed, "crash handler is not installed");
    }
    bool expected = false;
    if (!st->writing.compare_exchange_strong(expected, true)) {
        return fail(Errc::busy, "a dump is already being written");
    }
    const std::wstring reason_text(reason.substr(0, 255));
    const bool ok = run_dump(*st, nullptr, reason_text.c_str(), 120'000);
    st->writing.store(false);
    if (!ok) {
        return fail(Errc::timeout, "timed out writing dump");
    }
    if (st->last_path[0] == L'\0') {
        return fail(Errc::win32, "dump file could not be created");
    }
    return std::filesystem::path(st->last_path);
}

}  // namespace unmark::diag
