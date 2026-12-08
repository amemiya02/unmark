#pragma once
// DEVELOPMENT ONLY (compiled when the CMake option UNMARK_DEV_HARNESS is ON; the x64-debug
// preset turns it on, release presets never do).
//
//   unmark-service.exe --console --sandbox <dir> [--pipe-name unmark-dev-<suffix>]
//       [--trust-client-dir <dir>]... [--scan-root <dir>]... [--registry-root <HKCU\...>]...
//       [--leftover-root <dir>]...
//
// Runs the real ServiceHost as the current, non-elevated user for development, live UI tests
// and screenshots, isolated from any installed service:
//   * state in <dir>\state (ordinary user ACLs), never %ProgramData%\Unmark;
//   * pipe \\.\pipe\unmark-dev-v1 (or unmark-dev-<suffix>), never the production pipe, with
//     the production SDDL shape for the current user as server;
//   * audit anchor below HKCU\Software\Unmark\DevSandbox\State (one subkey per sandbox);
//   * no client signature requirement; trusted client directories: the service's own
//     directory plus every --trust-client-dir;
//   * tracking without USN journal / ETW unless the process is elevated;
//   * optional scan, registry (HKCU only) and leftover roots instead of the defaults.
// The privilege policy stays "administrators": a UAC-filtered administrator may call
// privileged methods, a standard user is read-only.

#if defined(UNMARK_DEV_HARNESS)

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "service_host.hpp"

namespace unmark::service::dev {

inline constexpr wchar_t k_pipe_prefix[] = L"\\\\.\\pipe\\unmark-dev-";
inline constexpr wchar_t k_default_pipe[] = L"\\\\.\\pipe\\unmark-dev-v1";
inline constexpr wchar_t k_anchor_root[] = L"HKCU\\Software\\Unmark\\DevSandbox\\State";

struct SandboxOptions {
    std::wstring dir;
    std::wstring pipe_name;  // "unmark-dev-<suffix>" or "\\.\pipe\unmark-dev-<suffix>"; empty: default
    std::vector<std::wstring> trusted_client_dirs;
    std::vector<std::wstring> scan_roots;
    std::vector<std::wstring> registry_roots;  // HKCU\...
    std::vector<std::wstring> leftover_roots;
};

// Parses the arguments that follow "--console" (they must start with "--sandbox <dir>" or
// contain it). Errc::invalid_argument on anything unknown.
[[nodiscard]] Result<SandboxOptions> parse_sandbox_args(const std::vector<std::wstring>& args);

// "\\.\pipe\unmark-dev-<suffix>" with suffix [A-Za-z0-9._-]{1,64}; anything else is refused.
[[nodiscard]] Result<std::wstring> sandbox_pipe_name(std::wstring_view requested);

// Builds the host configuration. Refuses a sandbox directory that is (or is inside, or
// contains) the production state directory.
[[nodiscard]] Result<HostConfig> sandbox_config(const SandboxOptions& options);

// The anchor key the configuration uses for `dir` (tests clean it up).
[[nodiscard]] std::wstring sandbox_anchor_key(const std::wstring& dir);

}  // namespace unmark::service::dev

#endif  // UNMARK_DEV_HARNESS
