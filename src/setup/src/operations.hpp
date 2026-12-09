#pragma once
// install / update / uninstall / check flows of unmark-setup, written against the Platform
// seam so they run against a temp directory in the tests. Elevation, relocation of the
// uninstaller, prompts and launching the UI live in main.cpp.

#include <expected>
#include <optional>
#include <string>

#include "layout.hpp"
#include "platform.hpp"
#include "release.hpp"
#include "version.hpp"

namespace unmark::setup {

class Log;

// Process exit codes: a contract with the UI. Keep them stable.
namespace exit_code {
inline constexpr int ok = 0;
inline constexpr int usage = 1;
inline constexpr int not_elevated = 2;
inline constexpr int network = 3;         // network or download failure
inline constexpr int integrity = 4;       // checksum, package content, version or signer mismatch
inline constexpr int busy = 5;            // tracking session or uninstall run active, or another setup running
inline constexpr int rolled_back = 6;     // the new service failed to start; the previous version runs again
inline constexpr int io = 7;              // install I/O failure (files, registry, service registration)
inline constexpr int up_to_date = 8;      // already at that version, or downgrade refused
// The new version is in place and its service runs, but a late registration step (Start Menu
// shortcut, Apps & features entry, install record) failed.
inline constexpr int installed_with_warnings = 9;
inline constexpr int update_available = 10;  // check
// HKLM\SOFTWARE\Unmark\Policy DisableUpdateCheck = 1: check, and update without --version.
inline constexpr int disabled_by_policy = 11;
}  // namespace exit_code

[[nodiscard]] const char* describe_exit_code(int code) noexcept;

struct Failure {
    int exit_code = exit_code::io;
    std::string message;
};
template <class T>
using Outcome = std::expected<T, Failure>;
using OutcomeStatus = std::expected<void, Failure>;

struct Context {
    Platform& platform;
    Log& log;
    Layout layout;
    bool enforce_acl = true;  // verify / create the install root as admin-only (false: tests)
    bool force = false;       // proceed when the service's busy state cannot be determined
};

// The signer every new binary must carry: the signer of the installed service, else of the
// running setup. Empty for unsigned installations (the SHA-256 over HTTPS is then the only
// integrity anchor of an update).
struct SignerPolicy {
    std::string sha256;
    std::string subject;
};
[[nodiscard]] SignerPolicy signer_policy(Platform& platform, const std::optional<InstallRecord>& installed,
                                         const std::wstring& own_image);

// Fails with exit_code::disabled_by_policy when the machine policy disables update checks: the
// latest release is then never looked up (check, update without --version). Installing a given
// release (update --version X.Y.Z, by an administrator) stays possible.
[[nodiscard]] OutcomeStatus ensure_update_checks_allowed(Platform& platform);

// Refuses (busy) while the running service tracks an install or runs an uninstall; an
// unanswerable running service refuses too unless Context::force.
[[nodiscard]] OutcomeStatus ensure_not_busy(Context& ctx, const std::optional<InstallRecord>& installed);

// Validates a staged package: no reparse points, required files, unmark-service.exe FILEVERSION
// equal to `v`, signer continuity.
[[nodiscard]] Outcome<TreeStats> validate_staged(Context& ctx, const std::wstring& dir, const Version& v,
                                                 const SignerPolicy& signer);

struct Activation {
    Version version;
    std::wstring version_dir;  // the active installation directory (Layout::install_dir)
    std::optional<Version> previous;
    std::uint64_t removed_versions = 0;  // legacy 0.1.x version folders removed after switching
};

// Makes <root>\.staging-<v> the active installation directly in <root>: validate, stop the
// service and close processes under <root>, move existing top-level package entries into a
// temporary .backup-<hex>, move staged entries into <root>, run "unmark-service.exe --install",
// roll back from .backup-<hex> (or the legacy 0.1.x service) when the new service does not run
// (rolled_back), then update shortcut, Add/Remove Programs entry, Install key, and delete the
// backup plus any legacy versioned or temporary folders. A failure of one of those late
// registration steps fails with installed_with_warnings: the new version runs regardless.
[[nodiscard]] Outcome<Activation> activate_staged(Context& ctx, const Version& v,
                                                  const std::optional<InstallRecord>& previous,
                                                  const SignerPolicy& signer,
                                                  const std::wstring& trash_dir = {});

struct InstallOptions {
    std::wstring package_dir;  // the directory unmark-setup.exe runs from
    Version version;           // the package version (this setup's own)
    bool allow_downgrade = false;
    std::wstring trash_dir;    // same-volume admin-only directory for in-use backup images (optional)
    SignerPolicy signer;
};
[[nodiscard]] Outcome<Activation> install_package(Context& ctx, const InstallOptions& options);

struct UpdateOptions {
    std::optional<Version> requested;  // nullopt: the latest release (refused when disabled by policy)
    bool allow_downgrade = false;
    std::wstring staging_parent;       // admin-only download directory is created below it
    std::wstring trash_dir;            // same-volume admin-only directory for in-use backup images (optional)
    SignerPolicy signer;
};
[[nodiscard]] Outcome<Activation> update(Context& ctx, const UpdateOptions& options);

struct UninstallOptions {
    bool purge_data = false;
    std::wstring data_dir;   // %ProgramData%\Unmark
    std::wstring trash_dir;  // same-volume admin-only directory for files in use (may be empty)
};
struct UninstallResult {
    RemoveReport files;
    bool data_purged = false;
};
[[nodiscard]] Outcome<UninstallResult> uninstall(Context& ctx, const UninstallOptions& options);

struct UpdateCheck {
    std::optional<Version> installed;
    Version reference;  // installed, else this setup's version
    std::optional<ReleaseInfo> latest;  // nullopt: nothing published
    bool update_available = false;
};
// Fails with disabled_by_policy (before any network access) when update checks are disabled.
[[nodiscard]] Outcome<UpdateCheck> check_for_update(Platform& platform);

}  // namespace unmark::setup
