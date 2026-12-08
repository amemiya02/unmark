#pragma once
// Queries about live processes (image path, command line, start time).

#include <cstdint>
#include <string>

#include "unmark/core/error.hpp"
#include "unmark/core/time.hpp"

namespace unmark::process {

[[nodiscard]] Result<std::wstring> image_path(std::uint32_t pid);
// Command line via NtQueryInformationProcess(ProcessCommandLineInformation). Requires
// PROCESS_QUERY_LIMITED_INFORMATION; protected processes may refuse.
[[nodiscard]] Result<std::wstring> command_line(std::uint32_t pid);
[[nodiscard]] Result<FileTime> start_time(std::uint32_t pid);

}  // namespace unmark::process
