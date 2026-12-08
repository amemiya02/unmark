#pragma once
// Process-wide crash reporting: unhandled SEH exceptions, std::terminate, pure virtual calls,
// CRT invalid parameters and abort() produce a local minidump (MiniDumpWriteDump) written by
// a dedicated pre-started thread, so dumps are captured even on stack overflow.

#include <cstddef>
#include <filesystem>
#include <string>

#include "unmark/core/error.hpp"

namespace unmark::diag {

struct CrashHandlerConfig {
    std::filesystem::path dump_directory;
    std::wstring application_name = L"unmark";
    std::size_t max_dumps = 10;              // oldest dumps are pruned
    bool include_full_memory = false;        // never by default: memory may hold user data
    // Apply a SYSTEM/Administrators-only DACL to the dump directory. Required for the
    // service: dumps of a SYSTEM process contain key material.
    bool restrict_directory_acl = false;
};

[[nodiscard]] Status install_crash_handler(const CrashHandlerConfig& config);

// SetThreadStackGuarantee applies per thread: call at the start of every long-lived thread
// so the unhandled-exception filter can still run after a stack overflow on it.
void prepare_thread_for_crash_reporting() noexcept;

// Writes a dump of the current process on demand (diagnostics command). Returns the path.
[[nodiscard]] Result<std::filesystem::path> write_dump_now(std::wstring_view reason);

}  // namespace unmark::diag
