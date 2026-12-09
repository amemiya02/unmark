// unmark-setup.exe: installs, updates and uninstalls Unmark (see --help).
//
// Process model of the administrative verbs (install, update, uninstall):
//   P  the process the user (or the UI) started, normally not elevated. It relaunches itself
//      elevated through ShellExecuteEx("runas") with the same arguments plus
//      --elevated-child, waits, and returns the child's exit code. Only P ever launches the
//      UI, so the UI never runs elevated.
//   E  the elevated process. It does the work, except for an update or uninstall started from
//      inside the install tree: E then copies itself into a fresh admin-only directory below
//      %SystemRoot%\Temp, runs the copy (C, with --relocated) and waits for it, so the tree
//      can be replaced or deleted while P and E still run.

#include <windows.h>
#include <objbase.h>
#include <sddl.h>
#include <shellapi.h>

#include <wil/resource.h>

#include <nlohmann/json.hpp>

#include <cstdio>
#include <expected>
#include <iostream>
#include <string>
#include <vector>

#include "layout.hpp"
#include "log.hpp"
#include "operations.hpp"
#include "platform.hpp"
#include "release.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/fs/trust.hpp"
#include "version.hpp"

using namespace unmark;
using namespace unmark::setup;

namespace {

const char* const k_usage = R"(usage: unmark-setup [<verb>] [options]

verbs
  install      install the package this program belongs to (default, e.g. when double-clicked)
  update       download and install a release from GitHub (default: the latest one)
  uninstall    remove Unmark
  check        compare the installed version with the latest release (no elevation needed)

options
  --version                print the version of unmark-setup (without a value)
  --help                   this text
  --quiet                  no progress output, no prompts, no "Press Enter" pause
  --no-pause               never wait for Enter before exiting
  --no-elevate             fail with exit code 2 instead of asking for administrator rights
  --force                  continue when the running service cannot be asked whether it is busy
  install:   --no-launch   do not start Unmark afterwards
             --allow-downgrade
  update:    --version <X.Y.Z>    install this release instead of the latest one (also allowed
                                  when update checks are disabled by policy)
             --allow-downgrade    allow reinstalling the same or an older version
             --launch             start Unmark (unelevated) after updating
  uninstall: --purge-data  also delete %ProgramData%\Unmark (quarantine vault, audit log,
                           database) and HKLM\SOFTWARE\Unmark (policy, audit anchor) after a
                           typed confirmation (no confirmation with --quiet)
  check:     --json        machine-readable output

install, update and uninstall need administrator rights and ask for them (UAC) unless
--no-elevate is given. The UI is always started without elevation.

Installed layout: %ProgramFiles%\Unmark\ (fixed directory; updates swap atomically with a
temporary backup and rollback), service UnmarkSvc, Start Menu shortcut, an Apps & features
entry and HKLM\SOFTWARE\Unmark\Install (InstallRoot, CurrentVersion, CurrentDir). Without
--purge-data, uninstall keeps %ProgramData%\Unmark and HKLM\SOFTWARE\Unmark\Policy and \State.

Policy: HKLM\SOFTWARE\Unmark\Policy DWORD DisableUpdateCheck = 1 disables update checks: check
and update without --version then exit with code 11 without contacting GitHub.

Update integrity: releases come from https://github.com/amemiya02/unmark over HTTPS only
(redirects must stay on https and on github.com or *.githubusercontent.com). Every server
certificate must chain to a root in the local machine's Trusted Root store; a root that only a
user's own store trusts is not accepted. The package must match its entry in the release's
SHA256SUMS.txt, contain no links, and its unmark-service.exe must carry the requested version. When the installed version is Authenticode-signed, every
new executable must be signed by the same certificate. Unsigned releases (such as 0.1.x) have
no signature to check: the SHA-256 checksum fetched over HTTPS from the same release is then
the only integrity anchor, so it protects against corruption, not against a compromised
release.

exit codes
  0  success                          5  Unmark is busy (tracking or uninstalling), or another
  1  usage error or cancelled            setup is running
  2  not elevated / UAC declined      6  the new service failed to start; rolled back
  3  network or download failure      7  install I/O failure
  4  integrity check failed           8  already up to date, or downgrade refused
                                      9  installed and running, but a late registration step
                                         (Start Menu shortcut, Apps & features entry or install
                                         record) failed
                                      10 check: an update is available
                                      11 update checks are disabled by policy (check, and update
                                         without --version)
)";

enum class Verb { install, uninstall, update, check };

struct Options {
    Verb verb = Verb::install;
    bool verb_given = false;
    bool help = false;
    bool print_version = false;
    bool quiet = false;
    bool no_pause = false;
    bool no_elevate = false;
    bool no_launch = false;
    bool launch = false;
    bool force = false;
    bool purge_data = false;
    bool allow_downgrade = false;
    bool json = false;
    std::optional<Version> target;
    bool elevated_child = false;  // internal: started by the non-elevated instance
    bool relocated = false;       // internal: the relocated uninstaller copy
    std::vector<std::wstring> raw;
};

std::string u8(std::wstring_view w) { return str::to_utf8(w); }

std::optional<Verb> parse_verb(std::wstring_view s) {
    if (s == L"install") return Verb::install;
    if (s == L"uninstall") return Verb::uninstall;
    if (s == L"update") return Verb::update;
    if (s == L"check") return Verb::check;
    return std::nullopt;
}

const char* verb_name(Verb v) {
    switch (v) {
        case Verb::install: return "install";
        case Verb::uninstall: return "uninstall";
        case Verb::update: return "update";
        case Verb::check: return "check";
    }
    return "?";
}

std::string shown(std::wstring_view arg) { return u8(arg.substr(0, 80)); }

std::expected<Options, std::string> parse(int argc, wchar_t** argv) {
    Options o;
    for (int i = 1; i < argc; ++i) o.raw.emplace_back(argv[i]);
    for (std::size_t i = 0; i < o.raw.size(); ++i) {
        const std::wstring_view a = o.raw[i];
        if (a == L"--help" || a == L"-h" || a == L"/?") {
            o.help = true;
        } else if (a == L"--version") {
            if (i + 1 < o.raw.size() && !o.raw[i + 1].starts_with(L"-") && !parse_verb(o.raw[i + 1])) {
                const auto v = parse_version_arg(std::wstring_view(o.raw[++i]));
                if (!v) {
                    return std::unexpected("invalid version '" + shown(o.raw[i]) +
                                           "': expected MAJOR.MINOR.PATCH[-PRERELEASE]");
                }
                o.target = *v;
            } else {
                o.print_version = true;
            }
        } else if (a == L"--quiet") {
            o.quiet = true;
        } else if (a == L"--no-pause") {
            o.no_pause = true;
        } else if (a == L"--no-elevate") {
            o.no_elevate = true;
        } else if (a == L"--no-launch") {
            o.no_launch = true;
        } else if (a == L"--launch") {
            o.launch = true;
        } else if (a == L"--force") {
            o.force = true;
        } else if (a == L"--purge-data") {
            o.purge_data = true;
        } else if (a == L"--allow-downgrade") {
            o.allow_downgrade = true;
        } else if (a == L"--json") {
            o.json = true;
        } else if (a == L"--elevated-child") {
            o.elevated_child = true;
        } else if (a == L"--relocated") {
            o.relocated = true;
        } else if (const auto verb = parse_verb(a); verb && !o.verb_given) {
            o.verb = *verb;
            o.verb_given = true;
        } else {
            return std::unexpected("unexpected argument '" + shown(a) + "'");
        }
    }
    if (o.help || o.print_version) return o;
    if (o.target && o.verb != Verb::update) return std::unexpected("--version <X.Y.Z> applies to update only");
    if (o.purge_data && o.verb != Verb::uninstall) return std::unexpected("--purge-data applies to uninstall only");
    if (o.no_launch && o.verb != Verb::install) return std::unexpected("--no-launch applies to install only");
    if (o.launch && o.verb != Verb::update) return std::unexpected("--launch applies to update only");
    if (o.allow_downgrade && o.verb != Verb::install && o.verb != Verb::update) {
        return std::unexpected("--allow-downgrade applies to install and update only");
    }
    if (o.json && o.verb != Verb::check) return std::unexpected("--json applies to check only");
    if (o.force && o.verb == Verb::check) return std::unexpected("--force does not apply to check");
    if (o.relocated && o.verb != Verb::uninstall && o.verb != Verb::update) {
        return std::unexpected("--relocated is internal to update and uninstall");
    }
    return o;
}

// ---- process hardening -------------------------------------------------------------------------

void harden_process() {
    ::HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
    // This program may run from a Downloads folder: never load a DLL from there.
    ::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    ::SetDllDirectoryW(L"");
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img{};
    img.NoRemoteImages = 1;
    img.NoLowMandatoryLabelImages = 1;
    img.PreferSystem32Images = 1;
    ::SetProcessMitigationPolicy(ProcessImageLoadPolicy, &img, sizeof(img));
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extension{};
    extension.DisableExtensionPoints = 1;
    ::SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &extension, sizeof(extension));
}

// Elevated only: never follow a junction a non-administrator created (Windows 10 2004+).
bool enforce_redirection_trust() {
    PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY redirection{};
    redirection.EnforceRedirectionTrust = 1;
    return ::SetProcessMitigationPolicy(ProcessRedirectionTrustPolicy, &redirection, sizeof(redirection)) != FALSE;
}

// ---- console -----------------------------------------------------------------------------------

bool stdin_is_console() {
    DWORD mode = 0;
    return ::GetConsoleMode(::GetStdHandle(STD_INPUT_HANDLE), &mode) != FALSE;
}

// True when this process is alone in a visible console (started from Explorer or by UAC),
// so the window would vanish with the output when it exits. A console created with
// CREATE_NO_WINDOW has no window and never pauses.
bool owns_console() {
    DWORD list[4]{};
    return ::GetConsoleProcessList(list, 4) == 1 && ::GetConsoleWindow() != nullptr && stdin_is_console();
}

std::string read_line() {
    std::string line;
    std::getline(std::cin, line);
    return std::string(str::trim(std::string_view(line)));
}

void pause_before_exit() {
    std::fputs("\nPress Enter to close.", stdout);
    std::fflush(stdout);
    (void)read_line();
}

// ---- elevation ---------------------------------------------------------------------------------

std::wstring join_args(const std::vector<std::wstring>& args) {
    std::wstring out;
    for (const auto& a : args) {
        if (!out.empty()) out.push_back(L' ');
        out += quote_arg(a);
    }
    return out;
}

int relaunch_elevated(const Options& o, Log& log) {
    std::vector<std::wstring> args;
    if (!o.verb_given) args.emplace_back(L"install");
    args.insert(args.end(), o.raw.begin(), o.raw.end());
    args.emplace_back(L"--elevated-child");
    // The elevated process always gets a console window of its own (UAC creates it). It waits
    // for Enter after a failure only when a person can see this process's console; a caller
    // without a console window (e.g. the UI starting this with CREATE_NO_WINDOW) only gets
    // the exit code.
    if (::GetConsoleWindow() == nullptr || !stdin_is_console()) args.emplace_back(L"--no-pause");
    const auto params = join_args(args);
    const auto self = own_image_path();
    const auto dir = system_directory();

    const HRESULT init = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    auto uninit = wil::scope_exit([&] {
        if (SUCCEEDED(init)) ::CoUninitialize();
    });
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI | SEE_MASK_UNICODE;
    // Without an owner window UAC treats the request as coming from the background and only
    // flashes a taskbar button. Use the console window when visible (including ConPTY / Windows
    // Terminal), or fall back to the current foreground window when launched headlessly by the UI.
    HWND owner = ::GetConsoleWindow();
    const bool headless = owner == nullptr;
    if (headless) owner = ::GetForegroundWindow();
    sei.hwnd = owner;
    sei.lpVerb = L"runas";
    sei.lpFile = self.c_str();
    sei.lpParameters = params.c_str();
    sei.lpDirectory = dir.c_str();
    sei.nShow = headless ? SW_HIDE : SW_SHOWNORMAL;
    log.info("Requesting administrator rights: confirm the Windows prompt. If none appears, look for the flashing "
             "shield icon in the taskbar.");
    if (!::ShellExecuteExW(&sei)) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_CANCELLED) {
            log.error("administrator rights were not granted");
        } else {
            log.error("cannot start the elevated setup: {}", win32_message(err));
        }
        return exit_code::not_elevated;
    }
    wil::unique_handle process(sei.hProcess);
    if (!process) {
        log.error("the elevated setup could not be tracked");
        return exit_code::io;
    }
    ::WaitForSingleObject(process.get(), INFINITE);
    DWORD code = exit_code::io;
    ::GetExitCodeProcess(process.get(), &code);
    return static_cast<int>(code);
}

// Starts the installed UI from this (non-elevated) process.
void launch_ui(Log& log) {
    SystemPlatform platform;
    const auto record = platform.read_install_record();
    if (!record || !*record || !is_inside((*record)->current_dir, default_install_root(), true)) {
        log.warn("the installed Unmark app was not found; start it from the Start menu");
        return;
    }
    const auto exe = (*record)->current_dir + L"\\" + k_app_exe;
    const std::wstring dir(path::parent(exe));
    std::wstring command = quote_arg(exe);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!::CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, dir.c_str(), &si, &pi)) {
        log.warn("cannot start {}: {}", u8(exe), win32_message(::GetLastError()));
        return;
    }
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    log.info("Started Unmark.");
}

// ---- elevated work -----------------------------------------------------------------------------

// %ProgramData%\Unmark\logs\setup.log, only when that tree is admin-controlled (created here
// with the service's protected DACL when it does not exist yet).
void attach_log_file(Log& log) {
    for (const auto& dir : {default_data_dir(), default_data_dir() + L"\\logs"}) {
        const DWORD attrs = ::GetFileAttributesW(path::to_extended(dir).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            if (!create_directory_with_sddl(dir, fs::k_sddl_system_admins_only)) return;
        } else if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 || !fs::object_is_admin_controlled(dir).value_or(false)) {
            log.warn("not writing setup.log: {} is not writable by administrators only", u8(dir));
            return;
        }
    }
    log.attach_file(default_data_dir() + L"\\logs\\setup.log");
}

int relocate_and_run(const Options& o, Log& log, const std::wstring& self) {
    auto dir = create_private_directory(windows_temp_directory(), L"unmark-setup-", k_sddl_private_dir);
    if (!dir) {
        log.error("cannot create a private working directory: {}", dir.error().message);
        return exit_code::io;
    }
    const auto copy = *dir + L"\\" + k_setup_exe;
    int rc = exit_code::io;
    if (auto st = copy_file_no_follow(self, copy); !st) {
        log.error("cannot copy the uninstaller: {}", st.error().message);
    } else {
        std::vector<std::wstring> args = o.raw;
        args.emplace_back(L"--relocated");
        args.emplace_back(L"--no-pause");
        auto r = run_process(copy, join_args(args));
        if (r) {
            rc = static_cast<int>(r->exit_code);
        } else {
            log.error("cannot run the relocated uninstaller: {}", r.error().message);
        }
    }
    // The copy has exited. What is still in use (this program's own image, which the copy
    // moved here) is deleted at the next restart; the directory is admin-only meanwhile.
    (void)remove_tree(*dir, RemoveOptions{{}, true});
    return rc;
}

void report_activation(const Activation& a, Log& log, const char* what) {
    log.info("Unmark {} {} in {}.", a.version.text(), what, u8(a.version_dir));
    if (a.removed_versions > 0) {
        log.info("Removed {} legacy version folder(s).", a.removed_versions);
    }
}

int fail_exit(const Failure& f, Log& log) {
    if (f.exit_code == exit_code::installed_with_warnings) {
        log.warn("{}", f.message);
    } else {
        log.error("{}", f.message);
    }
    return f.exit_code;
}

int run_admin_verb(const Options& o, Log& log) {
    const bool redirection_trust = enforce_redirection_trust();
    const auto self = own_image_path();
    const auto root = default_install_root();
    if ((o.verb == Verb::uninstall || o.verb == Verb::update) && !o.relocated && is_inside(self, root)) {
        return relocate_and_run(o, log, self);
    }
    const auto lock = SetupLock::acquire();
    if (lock->state() == SetupLock::State::held_elsewhere) {
        log.error("another unmark-setup is already running");
        return exit_code::busy;
    }
    attach_log_file(log);
    if (lock->state() == SetupLock::State::unavailable) {
        log.warn("cannot take the setup lock ({}); make sure no other unmark-setup runs", lock->detail());
    }
    if (!redirection_trust) {
        log.detail("redirection trust mitigation unavailable (Windows 10 2004+ needed); links are still never followed");
    }
    {
        std::wstring cmdline = ::GetCommandLineW();
        log.detail("unmark-setup " UNMARK_VERSION_STRING ": " + u8(cmdline));
    }
    SystemPlatform platform;
    Context ctx{platform, log, Layout{root}, true, o.force};
    std::optional<InstallRecord> installed;
    if (auto r = platform.read_install_record(); r) installed = *r;

    switch (o.verb) {
        case Verb::install: {
            InstallOptions io;
            io.package_dir = std::wstring(path::parent(self));
            io.version = own_version();
            io.allow_downgrade = o.allow_downgrade;
            io.signer = signer_policy(platform, installed, self);
            log.info("Installing Unmark {}", io.version.text());
            auto r = install_package(ctx, io);
            if (!r) return fail_exit(r.error(), log);
            report_activation(*r, log, "is installed");
            return exit_code::ok;
        }
        case Verb::update: {
            UpdateOptions uo;
            uo.requested = o.target;
            uo.allow_downgrade = o.allow_downgrade;
            uo.staging_parent = windows_temp_directory();
            if (o.relocated) {
                const std::wstring own_dir(path::parent(self));
                if (fs::object_is_admin_controlled(own_dir).value_or(false)) uo.trash_dir = own_dir;
            }
            uo.signer = signer_policy(platform, installed, self);
            if (uo.signer.sha256.empty()) {
                log.info("The installed version is not code-signed: the release checksum (HTTPS) is the integrity anchor.");
            } else {
                log.info("New binaries must be signed by '{}'.", uo.signer.subject);
            }
            auto r = update(ctx, uo);
            if (!r) return fail_exit(r.error(), log);
            report_activation(*r, log, "is now installed");
            return exit_code::ok;
        }
        case Verb::uninstall: {
            UninstallOptions uo;
            uo.purge_data = o.purge_data;
            uo.data_dir = default_data_dir();
            if (o.relocated) {
                const std::wstring own_dir(path::parent(self));
                if (fs::object_is_admin_controlled(own_dir).value_or(false)) uo.trash_dir = own_dir;
            }
            if (o.purge_data && !o.quiet) {
                if (!stdin_is_console()) {
                    log.error("--purge-data needs a typed confirmation; pass --quiet to confirm non-interactively");
                    return exit_code::usage;
                }
                std::printf("\n--purge-data permanently deletes, in addition to the program:\n"
                            "  %s  quarantine vault (removed apps can no longer be restored), audit log, database\n"
                            "  HKLM\\%s  policy and audit anchor\n\n"
                            "Type PURGE to delete them, or press Enter to cancel: ",
                            u8(uo.data_dir).c_str(), u8(k_machine_key).c_str());
                std::fflush(stdout);
                if (read_line() != "PURGE") {
                    log.info("Cancelled. Nothing was changed.");
                    return exit_code::usage;
                }
                log.detail("--purge-data confirmed interactively");
            }
            log.info("Uninstalling Unmark");
            auto r = uninstall(ctx, uo);
            if (!r) return fail_exit(r.error(), log);
            if (r->files.scheduled > 0) {
                log.info("{} file(s) still in use will be deleted at the next restart.", r->files.scheduled);
            }
            log.info(r->data_purged ? "Unmark and its data were removed." : "Unmark was removed.");
            return exit_code::ok;
        }
        case Verb::check: break;
    }
    return exit_code::usage;
}

int run_check(const Options& o, Log& log) {
    SystemPlatform platform;
    auto c = check_for_update(platform);
    if (!c) {
        if (o.json) {
            std::printf("%s\n", nlohmann::json{{"error", c.error().message}}.dump().c_str());
        } else {
            log.error("{}", c.error().message);
        }
        return c.error().exit_code;
    }
    if (o.json) {
        nlohmann::json j{{"installedVersion", nullptr},
                         {"currentVersion", c->reference.text()},
                         {"latestVersion", nullptr},
                         {"releaseUrl", nullptr},
                         {"updateAvailable", c->update_available}};
        if (c->installed) j["installedVersion"] = c->installed->text();
        if (c->latest) {
            j["latestVersion"] = c->latest->version.text();
            if (!c->latest->html_url.empty()) j["releaseUrl"] = c->latest->html_url;
        }
        std::printf("%s\n", j.dump().c_str());
    } else {
        if (c->installed) {
            std::printf("Installed version: %s\n", c->installed->text().c_str());
        } else {
            std::printf("Unmark is not installed (this setup is version %s).\n", own_version().text().c_str());
        }
        if (!c->latest) {
            std::printf("Latest release:    none published yet\n");
        } else {
            std::printf("Latest release:    %s%s%s\n", c->latest->version.text().c_str(),
                        c->latest->html_url.empty() ? "" : "  ", c->latest->html_url.c_str());
        }
        std::fputs(c->update_available ? "An update is available: run 'unmark-setup update'.\n" : "Up to date.\n",
                   stdout);
    }
    return c->update_available ? exit_code::update_available : exit_code::ok;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    harden_process();
    ::SetConsoleOutputCP(CP_UTF8);

    auto parsed = parse(argc, argv);
    if (!parsed) {
        std::fprintf(stderr, "unmark-setup: %s\n\n%s", parsed.error().c_str(), k_usage);
        return exit_code::usage;
    }
    const Options& o = *parsed;
    if (o.help) {
        std::fputs(k_usage, stdout);
        return exit_code::ok;
    }
    if (o.print_version) {
        std::printf("unmark-setup %s\n", UNMARK_VERSION_STRING);
        return exit_code::ok;
    }
    Log log(o.quiet);
    const bool interactive = owns_console() && !o.quiet && !o.no_pause;

    if (o.verb == Verb::check) {
        const int rc = run_check(o, log);
        if (interactive) pause_before_exit();
        return rc;
    }

    // Refused before asking for administrator rights: nothing to elevate for.
    if (o.verb == Verb::update && !o.target) {
        SystemPlatform platform;
        if (auto st = ensure_update_checks_allowed(platform); !st) {
            const int rc = fail_exit(st.error(), log);
            if (interactive) pause_before_exit();
            return rc;
        }
    }

    if (!security::is_process_elevated()) {
        if (o.no_elevate || o.elevated_child) {
            log.error("unmark-setup {} requires administrator rights; run it from an elevated prompt", verb_name(o.verb));
            if (interactive) pause_before_exit();
            return exit_code::not_elevated;
        }
        const int rc = relaunch_elevated(o, log);
        if (rc == exit_code::ok || rc == exit_code::installed_with_warnings) {
            if (rc == exit_code::ok) {
                log.info("unmark-setup {}: done.", verb_name(o.verb));
            } else {
                log.warn("unmark-setup {} finished with warnings (exit code {}): {}. Details: {}\\logs\\setup.log",
                         verb_name(o.verb), rc, describe_exit_code(rc), u8(default_data_dir()));
            }
            if (o.verb == Verb::install && !o.no_launch) launch_ui(log);
            if (o.verb == Verb::update && o.launch) launch_ui(log);
        } else if (rc == exit_code::rolled_back) {
            log.error("unmark-setup {} failed with exit code {}: {}. Details: {}\\logs\\setup.log", verb_name(o.verb), rc,
                      describe_exit_code(rc), u8(default_data_dir()));
            if (o.verb == Verb::update && o.launch) launch_ui(log);
        } else if (rc != exit_code::not_elevated) {
            log.error("unmark-setup {} failed with exit code {}: {}. Details: {}\\logs\\setup.log", verb_name(o.verb), rc,
                      describe_exit_code(rc), u8(default_data_dir()));
        }
        if (interactive) pause_before_exit();
        return rc;
    }

    // Elevated (the relaunched child, an elevated prompt, or UAC disabled).
    const int rc = run_admin_verb(o, log);
    if ((rc == exit_code::ok || rc == exit_code::installed_with_warnings) && o.verb == Verb::install && !o.no_launch &&
        !o.elevated_child) {
        log.info("Start Unmark from the Start menu (it is not started from an elevated setup).");
    }
    if ((rc == exit_code::ok || rc == exit_code::installed_with_warnings || rc == exit_code::rolled_back) &&
        o.verb == Verb::update && o.launch && !o.elevated_child && !o.relocated) {
        launch_ui(log);
    }
    if (interactive && (rc != exit_code::ok || !o.elevated_child)) pause_before_exit();
    return rc;
}
