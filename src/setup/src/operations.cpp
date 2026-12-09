#include "operations.hpp"

#include <windows.h>

#include <wil/resource.h>

#include <algorithm>
#include <format>

#include "http.hpp"
#include "log.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/fs/trust.hpp"

namespace unmark::setup {

namespace {

std::string u8(std::wstring_view w) { return str::to_utf8(w); }
std::wstring ext(const std::wstring& p) { return path::to_extended(path::normalize(p)); }

std::unexpected<Failure> fail_with(int code, std::string message) {
    return std::unexpected(Failure{code, std::move(message)});
}

std::string reason(const Error& e) {
    std::string r = e.message;
    if (e.hr != 0) {
        if (const auto sys = win32_message(static_cast<std::uint32_t>(e.hr)); !sys.empty()) r += " (" + sys + ")";
    }
    return r;
}

std::string win32_reason(DWORD err) { return std::format("{} (error {})", win32_message(err), err); }

bool exists(const std::wstring& p) { return ::GetFileAttributesW(ext(p).c_str()) != INVALID_FILE_ATTRIBUTES; }

std::wstring random_suffix() {
    std::wstring s;
    for (const char c : new_uuid()) {
        if (c != '-') s.push_back(static_cast<wchar_t>(c));
    }
    return s;
}

std::wstring today() {
    SYSTEMTIME t{};
    ::GetLocalTime(&t);
    return std::format(L"{:04}{:02}{:02}", t.wYear, t.wMonth, t.wDay);
}

std::vector<std::wstring> root_children(const std::wstring& root) {
    std::vector<std::wstring> out;
    WIN32_FIND_DATAW fd{};
    wil::unique_hfind find(::FindFirstFileExW(ext(root + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch,
                                              nullptr, 0));
    if (!find) return out;
    do {
        const std::wstring_view name = fd.cFileName;
        if (name != L"." && name != L"..") out.emplace_back(name);
    } while (::FindNextFileW(find.get(), &fd));
    return out;
}

// Everything below the root that belongs to a legacy 0.1.x versioned install or a previous
// interrupted update (.staging-*, .backup-*, .failed-*, *.partial, *.retired-*). Unrelated
// entries and the active fixed-layout files (EntryKind::other) are never touched.
std::uint64_t remove_old_versions(Context& ctx, const RemoveOptions& clean_opts) {
    std::uint64_t removed = 0;
    for (const auto& name : root_children(ctx.layout.root)) {
        const auto entry = classify_root_entry(name);
        if (entry.kind == EntryKind::other) continue;
        const auto dir = ctx.layout.root + L"\\" + name;
        const auto report = remove_tree(dir, clean_opts);
        if (report.failed.empty()) {
            if (entry.kind == EntryKind::version) ++removed;
            ctx.log.detail("removed " + u8(dir));
        } else {
            ctx.log.detail(std::format("could not remove {} completely ({} items in use)", u8(dir), report.failed.size()));
        }
    }
    return removed;
}

std::vector<std::wstring> existing_package_entries(const std::wstring& dir) {
    std::vector<std::wstring> out;
    for (const wchar_t* name : k_package_entries) {
        if (exists(dir + L"\\" + name)) out.emplace_back(name);
    }
    return out;
}

// The data directory under ProgramData, which any user may have created before Unmark was
// installed. Only a tree that is provably admin-controlled is walked (a non-admin could
// otherwise redirect the deletes through a junction); anything else is renamed aside, never
// entered. Files in use go to a same-volume admin-only trash; nothing is scheduled for
// deletion under its own name.
RemoveReport purge_data_directory(Context& ctx, const std::wstring& raw, std::vector<std::string>& problems) {
    const auto dir = path::normalize(raw);
    RemoveReport report;
    const DWORD attrs = ::GetFileAttributesW(ext(dir).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return report;
    const bool trusted = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                         (!ctx.enforce_acl || fs::object_is_admin_controlled(dir).value_or(false));
    if (!trusted) {
        const auto aside = dir + L".untrusted-" + random_suffix();
        if (::MoveFileExW(ext(dir).c_str(), ext(aside).c_str(), 0)) {
            problems.push_back(std::format("{} was not writable by administrators only; it was moved to {} and NOT deleted",
                                           u8(dir), u8(aside)));
        } else {
            problems.push_back(u8(dir) + " was not writable by administrators only and was NOT deleted");
        }
        report.failed.push_back(dir);
        return report;
    }
    std::wstring trash;
    if (auto t = create_private_directory(std::wstring(path::parent(dir)), L"Unmark.remove-",
                                          ctx.enforce_acl ? k_sddl_private_dir : nullptr)) {
        trash = *t;
    }
    report = remove_tree(dir, RemoveOptions{trash, true, false});
    if (!trash.empty()) {
        const auto t = remove_tree(trash, RemoveOptions{{}, true, true});
        report.scheduled += t.scheduled;
    }
    if (!report.failed.empty()) {
        problems.push_back(std::format("{} data item(s) could not be removed, e.g. {}", report.failed.size(),
                                       u8(report.failed.front())));
    }
    return report;
}

Result<ReleaseInfo> fetch_latest_release() {
    HttpRequest req;
    req.url = latest_release_url();
    req.accept = "application/vnd.github+json";
    req.github_api = true;
    req.max_bytes = k_max_release_json_bytes;
    UM_TRY_ASSIGN(const auto body, http_get_text(req));
    return parse_latest_release(body);
}

}  // namespace

const char* describe_exit_code(int code) noexcept {
    switch (code) {
        case exit_code::ok: return "success";
        case exit_code::usage: return "invalid command line or cancelled";
        case exit_code::not_elevated: return "administrator rights are required";
        case exit_code::network: return "network or download failure";
        case exit_code::integrity: return "package integrity check failed";
        case exit_code::busy: return "Unmark is busy (tracking or uninstalling), or another setup is running";
        case exit_code::rolled_back: return "the new service failed to start; the previous version was restored";
        case exit_code::io: return "installation failed (files, registry or service)";
        case exit_code::up_to_date: return "already up to date, or downgrade refused";
        case exit_code::installed_with_warnings:
            return "installed, but a late registration step (Start menu shortcut, Apps & features entry or install "
                   "record) failed";
        case exit_code::update_available: return "an update is available";
        case exit_code::disabled_by_policy: return "update checks are disabled by policy";
        default: return "unexpected failure";
    }
}

SignerPolicy signer_policy(Platform& platform, const std::optional<InstallRecord>& installed, const std::wstring& own_image) {
    if (installed && !installed->signer_sha256.empty()) {
        // Recorded when that version was activated: required even if the installed binary
        // cannot be verified right now (missing, or held open by someone), so the check
        // fails closed instead of falling back to this setup's own (possibly absent) signature.
        std::string subject = "the signer recorded at installation";
        if (const auto sig = platform.signature(installed->current_dir + L"\\" + k_service_exe);
            sig.trusted && str::iequals_ascii(sig.signer_sha256, installed->signer_sha256)) {
            subject = sig.signer_subject;
        }
        return {installed->signer_sha256, subject};
    }
    if (installed) {
        const auto service = installed->current_dir + L"\\" + k_service_exe;
        if (exists(service)) {
            if (const auto sig = platform.signature(service); sig.trusted) return {sig.signer_sha256, sig.signer_subject};
        }
    }
    if (const auto sig = platform.signature(own_image); sig.trusted) return {sig.signer_sha256, sig.signer_subject};
    return {};
}

OutcomeStatus ensure_update_checks_allowed(Platform& platform) {
    if (!platform.update_checks_disabled()) return {};
    return fail_with(exit_code::disabled_by_policy,
                     std::format("update checks are disabled by policy (HKLM\\{}\\{} {} = 1); GitHub was not contacted. "
                                 "An administrator can still install a given release with 'unmark-setup update "
                                 "--version X.Y.Z'.",
                                 u8(k_machine_key), u8(k_policy_subkey), u8(k_disable_update_check_value)));
}

OutcomeStatus ensure_not_busy(Context& ctx, const std::optional<InstallRecord>& installed) {
    const auto cli = installed && is_inside(installed->current_dir, ctx.layout.root, true)
                         ? installed->current_dir + L"\\" + k_cli_exe
                         : std::wstring{};
    const auto busy = ctx.platform.query_busy(cli);
    switch (busy.state) {
        case BusyInfo::State::not_running:
        case BusyInfo::State::idle: return {};
        case BusyInfo::State::busy:
            return fail_with(exit_code::busy, "the Unmark service is busy: " + busy.detail +
                                                  ". Finish or cancel it in Unmark, then retry.");
        case BusyInfo::State::unknown:
            if (ctx.force) {
                ctx.log.warn("{}; continuing because of --force", busy.detail);
                return {};
            }
            return fail_with(exit_code::busy, busy.detail + ". Retry later, or pass --force to continue anyway.");
    }
    return {};
}

Outcome<TreeStats> validate_staged(Context& ctx, const std::wstring& dir, const Version& v, const SignerPolicy& signer) {
    auto stats = validate_package(dir);
    if (!stats) return fail_with(exit_code::integrity, "the package failed validation: " + reason(stats.error()));
    const auto service = dir + L"\\" + k_service_exe;
    const auto fv = ctx.platform.file_version(service);
    if (!fv) return fail_with(exit_code::integrity, "cannot read the version of unmark-service.exe: " + reason(fv.error()));
    if (!fv->same_core(v)) {
        return fail_with(exit_code::integrity,
                         std::format("the package contains unmark-service.exe {} instead of {}", fv->text(), v.text()));
    }
    if (!signer.sha256.empty()) {
        for (const wchar_t* rel : k_required_files) {
            const auto sig = ctx.platform.signature(dir + L"\\" + rel);
            if (!sig.trusted) {
                return fail_with(exit_code::integrity,
                                 std::format("{} is not validly signed ({}); the installed version is signed by '{}'",
                                             u8(rel), sig.status, signer.subject));
            }
            if (!str::iequals_ascii(sig.signer_sha256, signer.sha256)) {
                return fail_with(exit_code::integrity, std::format("{} is signed by '{}', not by the installed signer '{}'",
                                                                   u8(rel), sig.signer_subject, signer.subject));
            }
        }
    }
    return *stats;
}

Outcome<Activation> activate_staged(Context& ctx, const Version& v, const std::optional<InstallRecord>& previous,
                                    const SignerPolicy& signer, const std::wstring& trash_dir) {
    auto& log = ctx.log;
    auto& pf = ctx.platform;
    const auto staging = ctx.layout.staging_dir(v);
    const auto target = ctx.layout.install_dir();

    auto stats = validate_staged(ctx, staging, v, signer);
    if (!stats) {
        (void)remove_tree(staging);
        return std::unexpected(stats.error());
    }
    // Checked again right before the service stops: a session may have begun since.
    if (auto st = ensure_not_busy(ctx, previous); !st) {
        (void)remove_tree(staging);
        return std::unexpected(st.error());
    }

    // A Ctrl+C from here on could leave the machine without a running service.
    ::SetConsoleCtrlHandler(nullptr, TRUE);
    auto restore_ctrl_c = wil::scope_exit([] { ::SetConsoleCtrlHandler(nullptr, FALSE); });

    const auto new_service = target + L"\\" + k_service_exe;
    const bool had_fixed_service = exists(new_service);

    // When migrating from a legacy 0.1.x versioned folder (<root>\<ver>\), the rollback target
    // is the legacy service binary (never touched until the new service runs). Only a binary
    // inside the install root is ever trusted for rollback.
    const auto usable_legacy_rollback = [&](const std::wstring& exe) {
        return is_inside(exe, ctx.layout.root) && exists(exe) &&
               path::normalized_key(exe) != path::normalized_key(new_service);
    };
    std::optional<std::wstring> legacy_rollback_exe;
    std::string rollback_label = previous ? ("version " + previous->version.text()) : "the previous version";
    if (!had_fixed_service) {
        if (previous && usable_legacy_rollback(previous->current_dir + L"\\" + k_service_exe)) {
            legacy_rollback_exe = previous->current_dir + L"\\" + k_service_exe;
        } else if (const auto svc = pf.query_service(); svc && !svc->binary_path.empty()) {
            std::wstring bin = svc->binary_path;
            if (bin.starts_with(L'"')) {
                bin = bin.substr(1, bin.find(L'"', 1) == std::wstring::npos ? std::wstring::npos : bin.find(L'"', 1) - 1);
            }
            if (usable_legacy_rollback(bin)) {
                legacy_rollback_exe = path::normalize(bin);
                rollback_label = u8(*legacy_rollback_exe);
            }
        }
    }
    const auto restart_previous = [&]() -> bool {
        if (had_fixed_service && exists(new_service)) {
            log.info("Restarting the previous Unmark service ({})", rollback_label);
            auto st = pf.install_service(new_service);
            if (!st) log.error("restarting the previous service failed: {}", reason(st.error()));
            return static_cast<bool>(st);
        }
        if (legacy_rollback_exe) {
            log.info("Restarting the previous Unmark service ({})", rollback_label);
            auto st = pf.install_service(*legacy_rollback_exe);
            if (!st) log.error("restarting the previous service failed: {}", reason(st.error()));
            return static_cast<bool>(st);
        }
        return false;
    };

    log.info("Stopping the Unmark service");
    if (auto st = pf.stop_service(); !st) {
        (void)remove_tree(staging);
        return fail_with(exit_code::io, "cannot stop the Unmark service: " + reason(st.error()));
    }
    // Release files inside the fixed install tree (UI, CLI) before swapping directories;
    // close_processes_under skips unmark-setup.exe and unmark-service.exe.
    pf.close_processes_under(ctx.layout.root, log);

    RemoveOptions clean_opts;
    if (!trash_dir.empty() && same_volume(trash_dir, ctx.layout.root)) {
        clean_opts.trash_dir = trash_dir;
    }
    clean_opts.reboot_fallback = ctx.enforce_acl;
    clean_opts.reboot_directories = true;

    std::optional<std::wstring> backup;
    std::vector<std::wstring> backed_up;
    const auto restore_backup_files = [&] {
        if (!backup) return;
        for (const auto& entry : backed_up) {
            (void)::MoveFileExW(ext(*backup + L"\\" + entry).c_str(), ext(target + L"\\" + entry).c_str(), 0);
        }
        (void)remove_tree(*backup, clean_opts);
        backup.reset();
        backed_up.clear();
    };

    const auto existing = existing_package_entries(target);
    if (!existing.empty()) {
        auto b = create_private_directory(target, L".backup-", ctx.enforce_acl ? k_sddl_install_root : nullptr);
        if (!b) {
            (void)remove_tree(staging);
            restart_previous();
            return fail_with(exit_code::io, "cannot create a backup directory: " + reason(b.error()));
        }
        backup = std::move(*b);
        for (const auto& entry : existing) {
            const auto from = target + L"\\" + entry;
            const auto to = *backup + L"\\" + entry;
            if (!::MoveFileExW(ext(from).c_str(), ext(to).c_str(), 0)) {
                const DWORD err = ::GetLastError();
                restore_backup_files();
                (void)remove_tree(staging);
                restart_previous();
                return fail_with(exit_code::io, std::format("{} is in use ({}); close Unmark and retry", u8(from),
                                                            win32_reason(err)));
            }
            backed_up.push_back(entry);
        }
    }

    std::vector<std::wstring> placed;
    for (const auto& entry : root_children(staging)) {
        const auto from = staging + L"\\" + entry;
        const auto to = target + L"\\" + entry;
        if (!::MoveFileExW(ext(from).c_str(), ext(to).c_str(), 0)) {
            const DWORD err = ::GetLastError();
            for (const auto& p : placed) {
                (void)::MoveFileExW(ext(target + L"\\" + p).c_str(), ext(staging + L"\\" + p).c_str(), 0);
            }
            restore_backup_files();
            (void)remove_tree(staging);
            restart_previous();
            return fail_with(exit_code::io, std::format("cannot move the new version into place: {}", win32_reason(err)));
        }
        placed.push_back(entry);
    }
    (void)remove_tree(staging);

    log.info("Registering and starting the Unmark service {}", v.text());
    if (auto st = pf.install_service(new_service); !st) {
        log.error("the Unmark service {} did not start: {}", v.text(), reason(st.error()));
        (void)pf.stop_service();
        pf.close_processes_under(ctx.layout.root, log);
        if (auto failed = create_private_directory(target, L".failed-", ctx.enforce_acl ? k_sddl_install_root : nullptr)) {
            for (const auto& p : placed) {
                if (!::MoveFileExW(ext(target + L"\\" + p).c_str(), ext(*failed + L"\\" + p).c_str(), 0)) {
                    (void)remove_tree(target + L"\\" + p, clean_opts);
                }
            }
            (void)remove_tree(*failed, clean_opts);
        } else {
            for (const auto& p : placed) (void)remove_tree(target + L"\\" + p, clean_opts);
        }

        const bool had_previous = had_fixed_service || legacy_rollback_exe.has_value();
        restore_backup_files();
        if (had_previous) {
            if (restart_previous()) {
                return fail_with(exit_code::rolled_back,
                                 std::format("the new Unmark service {} did not start ({}); {} was restored", v.text(),
                                             reason(st.error()), rollback_label));
            }
            return fail_with(exit_code::io, "the Unmark service did not start and could not be restored");
        }
        return fail_with(exit_code::io, "the Unmark service did not start: " + reason(st.error()));
    }

    Activation result;
    result.version = v;
    result.version_dir = target;
    if (previous) result.previous = previous->version;

    std::vector<std::string> problems;
    if (auto st = pf.create_shortcut(target + L"\\" + k_app_exe); !st) problems.push_back("Start Menu shortcut: " + reason(st.error()));
    UninstallEntry entry;
    entry.version = v;
    entry.install_root = ctx.layout.root;
    entry.version_dir = target;
    entry.estimated_size_kb = static_cast<std::uint32_t>(std::min<std::uint64_t>(stats->bytes / 1024, 0xFFFFFFFFu));
    entry.install_date = today();
    if (auto st = pf.write_uninstall_entry(entry); !st) problems.push_back("Apps & features entry: " + reason(st.error()));
    // The signer of what now runs becomes the required signer of every later update.
    InstallRecord record{ctx.layout.root, v, target, {}};
    if (const auto sig = pf.signature(new_service); sig.trusted) record.signer_sha256 = str::to_lower_ascii(sig.signer_sha256);
    if (auto st = pf.write_install_record(record); !st) {
        problems.push_back("install record: " + reason(st.error()));
    }
    if (backup) (void)remove_tree(*backup, clean_opts);
    result.removed_versions = remove_old_versions(ctx, clean_opts);
    if (!problems.empty()) {
        std::string joined;
        for (const auto& p : problems) joined += (joined.empty() ? "" : "; ") + p;
        return fail_with(exit_code::installed_with_warnings,
                         "Unmark " + v.text() + " is installed and runs, but registering it failed: " + joined);
    }
    return result;
}

Outcome<Activation> install_package(Context& ctx, const InstallOptions& o) {
    auto& log = ctx.log;
    const auto source = path::normalize(o.package_dir);
    const auto& v = o.version;
    if (auto st = validate_package(source); !st) {
        return fail_with(exit_code::integrity, "this package cannot be installed: " + reason(st.error()));
    }
    std::optional<InstallRecord> previous;
    if (auto r = ctx.platform.read_install_record(); r) {
        previous = *r;
    } else {
        log.warn("ignoring the existing install record: {}", reason(r.error()));
    }
    if (previous && previous->version > v && !o.allow_downgrade) {
        return fail_with(exit_code::up_to_date,
                         std::format("Unmark {} is installed, which is newer than this package ({}). Pass "
                                     "--allow-downgrade to install {} anyway.",
                                     previous->version.text(), v.text(), v.text()));
    }
    std::wstring aside;
    if (auto st = secure_install_root(ctx.layout.root, ctx.enforce_acl, &aside); !st) {
        return fail_with(exit_code::io, "cannot prepare " + u8(ctx.layout.root) + ": " + reason(st.error()));
    }
    if (!aside.empty()) {
        log.warn("{} was writable by non-administrators; it was moved to {} and recreated", u8(ctx.layout.root), u8(aside));
    }
    if (is_inside(source, ctx.layout.root, true)) {
        return fail_with(exit_code::usage, "run the installer from its package, not from " + u8(source));
    }
    const auto staging = ctx.layout.staging_dir(v);
    if (const auto stale = remove_tree(staging); !stale.failed.empty()) {
        return fail_with(exit_code::io, "cannot remove the stale " + u8(staging));
    }
    log.info("Copying Unmark {} to {}", v.text(), u8(ctx.layout.install_dir()));
    // Created with the install root DACL itself: inheritance from a misconfigured root cannot
    // make the staged binaries writable for anyone else.
    if (auto c = copy_tree(source, staging, ctx.enforce_acl ? k_sddl_install_root : nullptr); !c) {
        (void)remove_tree(staging);
        const int code = c.error().code == Errc::precondition_failed ? exit_code::integrity : exit_code::io;
        return fail_with(code, "copying the package failed: " + reason(c.error()));
    }
    return activate_staged(ctx, v, previous, o.signer, o.trash_dir);
}

Outcome<Activation> update(Context& ctx, const UpdateOptions& o) {
    auto& log = ctx.log;
    if (!o.requested) {
        if (auto st = ensure_update_checks_allowed(ctx.platform); !st) return std::unexpected(st.error());
    }
    auto record = ctx.platform.read_install_record();
    if (!record) return fail_with(exit_code::io, "the install record is unreadable: " + reason(record.error()));
    if (!*record) return fail_with(exit_code::io, "Unmark is not installed; run 'unmark-setup install' first");
    const InstallRecord installed = **record;
    if (path::key(installed.install_root) != path::key(ctx.layout.root)) {
        log.warn("the install record names {} as install root; using {}", u8(installed.install_root), u8(ctx.layout.root));
    }

    Version target;
    if (o.requested) {
        target = *o.requested;
    } else {
        log.info("Looking up the latest release of {}", k_repository);
        auto latest = fetch_latest_release();
        if (!latest) {
            if (latest.error().code == Errc::not_found) {
                return fail_with(exit_code::up_to_date, "no release is published yet (" + latest.error().message + ")");
            }
            return fail_with(exit_code::network, "cannot determine the latest release: " + reason(latest.error()));
        }
        target = latest->version;
    }
    if (target == installed.version && !o.allow_downgrade) {
        return fail_with(exit_code::up_to_date, "Unmark " + target.text() + " is already installed");
    }
    if (target < installed.version && !o.allow_downgrade) {
        return fail_with(exit_code::up_to_date, std::format("refusing to downgrade from {} to {} (pass --allow-downgrade)",
                                                            installed.version.text(), target.text()));
    }
    if (auto st = ensure_not_busy(ctx, installed); !st) return std::unexpected(st.error());
    std::wstring aside;
    if (auto st = secure_install_root(ctx.layout.root, ctx.enforce_acl, &aside); !st) {
        return fail_with(exit_code::io, "cannot prepare " + u8(ctx.layout.root) + ": " + reason(st.error()));
    }
    if (!aside.empty()) {
        return fail_with(exit_code::io, std::format("{} was writable by non-administrators and was moved to {}; reinstall "
                                                    "Unmark with unmark-setup install",
                                                    u8(ctx.layout.root), u8(aside)));
    }

    // Downloads go to a fresh admin-only directory; nothing below it can be planted or swapped.
    auto download_dir = create_private_directory(o.staging_parent, L"unmark-update-",
                                                 ctx.enforce_acl ? k_sddl_private_dir : nullptr);
    if (!download_dir) return fail_with(exit_code::io, "cannot create a download directory: " + reason(download_dir.error()));
    auto remove_downloads = wil::scope_exit([&] { (void)remove_tree(*download_dir); });

    const auto zip_name = package_asset_name(target);
    log.info("Downloading {} {}", k_checksums_asset, target.text());
    HttpRequest sums_req;
    sums_req.url = asset_url(target, k_checksums_asset);
    sums_req.max_bytes = k_max_checksums_bytes;
    auto sums_text = http_get_text(sums_req);
    if (!sums_text) {
        if (sums_text.error().code == Errc::not_found) {
            return fail_with(exit_code::network, std::format("release v{} or its {} was not found", target.text(), k_checksums_asset));
        }
        return fail_with(exit_code::network, "downloading the checksums failed: " + reason(sums_text.error()));
    }
    auto sums = parse_sha256sums(*sums_text);
    if (!sums) return fail_with(exit_code::integrity, reason(sums.error()));
    auto expected = checksum_for(*sums, zip_name);
    if (!expected) return fail_with(exit_code::integrity, reason(expected.error()));

    const auto zip_path = *download_dir + L"\\" + str::to_wide(zip_name);
    {
        log.info("Downloading {}", zip_name);
        wil::unique_hfile out(::CreateFileW(ext(zip_path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                            FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!out) return fail_with(exit_code::io, "cannot create " + u8(zip_path) + ": " + win32_reason(::GetLastError()));
        auto hasher = crypto::Sha256::create();
        if (!hasher) return fail_with(exit_code::io, reason(hasher.error()));
        bool sink_failed = false;
        HttpRequest zip_req;
        zip_req.url = asset_url(target, zip_name);
        zip_req.max_bytes = k_max_package_bytes;
        auto got = http_get(zip_req, [&](std::span<const std::byte> chunk) -> Status {
            DWORD written = 0;
            if (!hasher->update(chunk) || !::WriteFile(out.get(), chunk.data(), static_cast<DWORD>(chunk.size()), &written,
                                                       nullptr) ||
                written != chunk.size()) {
                sink_failed = true;
                return fail_win32("write " + u8(zip_path));
            }
            return {};
        });
        if (!got) {
            return fail_with(sink_failed ? exit_code::io : exit_code::network,
                             "downloading " + zip_name + " failed: " + reason(got.error()));
        }
        auto digest = hasher->finish();
        if (!digest) return fail_with(exit_code::io, reason(digest.error()));
        if (crypto::to_hex(*digest) != *expected) {
            return fail_with(exit_code::integrity, std::format("SHA-256 mismatch for {}: expected {}, got {}", zip_name,
                                                               *expected, crypto::to_hex(*digest)));
        }
        log.info("SHA-256 verified ({} bytes)", got->bytes);
    }

    // %SystemRoot%\System32\tar.exe (bsdtar) refuses ".." and absolute member names and will
    // not extract through links unless -P is given, which it never is here.
    const auto staging = ctx.layout.staging_dir(target);
    if (const auto stale = remove_tree(staging); !stale.failed.empty()) {
        return fail_with(exit_code::io, "cannot remove the stale " + u8(staging));
    }
    if (auto st = create_directory_with_sddl(staging, ctx.enforce_acl ? k_sddl_install_root : nullptr); !st) {
        return fail_with(exit_code::io, "cannot create " + u8(staging) + ": " + reason(st.error()));
    }
    log.info("Extracting to {}", u8(staging));
    ProcessOptions po;
    po.timeout = std::chrono::minutes(10);
    po.capture_output = true;
    po.capture_limit = 64 * 1024;
    const auto tar = system_directory() + L"\\tar.exe";
    auto extracted = run_process(tar, L"-x -f " + quote_arg(zip_path) + L" -C " + quote_arg(staging), po);
    if (!extracted || extracted->exit_code != 0) {
        (void)remove_tree(staging);
        return fail_with(exit_code::io, "extracting the package failed: " +
                                            (extracted ? std::format("tar exit code {}: {}", extracted->exit_code,
                                                                     str::trim(std::string_view(extracted->output)))
                                                       : reason(extracted.error())));
    }
    return activate_staged(ctx, target, installed, o.signer, o.trash_dir);
}

Outcome<UninstallResult> uninstall(Context& ctx, const UninstallOptions& o) {
    auto& log = ctx.log;
    auto& pf = ctx.platform;
    std::optional<InstallRecord> record;
    if (auto r = pf.read_install_record(); r) record = *r;
    if (auto st = ensure_not_busy(ctx, record); !st) return std::unexpected(st.error());

    const auto& root = ctx.layout.root;
    std::vector<std::string> problems;
    log.info("Stopping and removing the Unmark service");
    if (auto st = pf.delete_service(); !st) problems.push_back("service: " + reason(st.error()));
    // After the graceful service stop: the UI and CLI instances still running from the tree.
    pf.close_processes_under(root, log);
    if (auto st = pf.delete_shortcut(); !st) problems.push_back("Start Menu shortcut: " + reason(st.error()));
    if (auto st = pf.delete_uninstall_entry(); !st) problems.push_back("Apps & features entry: " + reason(st.error()));
    if (auto st = pf.delete_install_record(); !st) problems.push_back("install record: " + reason(st.error()));

    // Files in use (this very program, a running UI) are renamed into a same-volume
    // admin-only directory and deleted at the next restart, never scheduled under their own
    // names: a reinstall before that restart would otherwise lose its files.
    std::wstring trash = o.trash_dir;
    std::wstring own_trash;
    if (trash.empty() || !same_volume(trash, root)) {
        trash.clear();
        if (exists(root)) {
            if (auto t = create_private_directory(std::wstring(path::parent(path::normalize(root))), L"Unmark.remove-",
                                                  ctx.enforce_acl ? k_sddl_private_dir : nullptr)) {
                trash = *t;
                own_trash = *t;
            }
        }
    }
    log.info("Removing {}", u8(root));
    UninstallResult result;
    result.files = remove_tree(root, RemoveOptions{trash, true, true});
    if (!own_trash.empty()) {
        const auto t = remove_tree(own_trash, RemoveOptions{{}, true});
        result.files.scheduled += t.scheduled;
        result.files.failed.insert(result.files.failed.end(), t.failed.begin(), t.failed.end());
    }
    if (!result.files.failed.empty()) {
        problems.push_back(std::format("{} item(s) could not be removed, e.g. {}", result.files.failed.size(),
                                       u8(result.files.failed.front())));
    }

    if (o.purge_data) {
        log.info("Purging {} and HKLM\\{}", u8(o.data_dir), u8(k_machine_key));
        log.detach_file();  // setup.log lives below the data directory
        const auto settings = pf.delete_machine_settings();
        if (!settings) problems.push_back("machine settings: " + reason(settings.error()));
        const auto data = purge_data_directory(ctx, o.data_dir, problems);
        result.files.scheduled += data.scheduled;
        result.data_purged = data.failed.empty() && settings.has_value();
    } else {
        log.info("Kept {} (quarantine vault, audit log, database) and HKLM\\{}\\Policy, \\State. Run "
                 "'unmark-setup uninstall --purge-data' to delete them.",
                 u8(o.data_dir), u8(k_machine_key));
    }
    if (!problems.empty()) {
        std::string joined;
        for (const auto& p : problems) joined += (joined.empty() ? "" : "; ") + p;
        return fail_with(exit_code::io, "Unmark was only partly removed: " + joined);
    }
    return result;
}

Outcome<UpdateCheck> check_for_update(Platform& platform) {
    if (auto st = ensure_update_checks_allowed(platform); !st) return std::unexpected(st.error());
    UpdateCheck c;
    if (auto r = platform.read_install_record(); r && *r) c.installed = (*r)->version;
    c.reference = c.installed.value_or(own_version());
    auto latest = fetch_latest_release();
    if (!latest) {
        if (latest.error().code == Errc::not_found) return c;  // 404: nothing published (or only drafts)
        return fail_with(exit_code::network, "cannot determine the latest release: " + reason(latest.error()));
    }
    c.update_available = latest->version > c.reference;
    c.latest = std::move(*latest);
    return c;
}

}  // namespace unmark::setup
