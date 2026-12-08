#include "dev_sandbox.hpp"

#if defined(UNMARK_DEV_HARNESS)

#include <windows.h>

#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/ipc/protocol.hpp"

namespace unmark::service::dev {

namespace {

std::string u8(std::wstring_view w) { return str::to_utf8(w); }

Result<std::wstring> absolute_dir(const std::wstring& raw, std::string_view what) {
    const auto p = path::normalize(raw);
    if (!path::is_absolute(p)) return fail(Errc::invalid_argument, std::string(what) + " must be an absolute path: " + u8(raw));
    return p;
}

std::wstring own_directory() {
    std::wstring buf(32768, L'\0');
    buf.resize(::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size())));
    return std::wstring(path::parent(path::normalize(buf)));
}

}  // namespace

Result<SandboxOptions> parse_sandbox_args(const std::vector<std::wstring>& args) {
    SandboxOptions o;
    bool have_dir = false;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto& a = args[i];
        const auto value = [&]() -> Result<std::wstring> {
            if (i + 1 >= args.size() || args[i + 1].empty()) return fail(Errc::invalid_argument, u8(a) + " needs a value");
            return args[++i];
        };
        if (a == L"--sandbox") {
            UM_TRY_ASSIGN(o.dir, value());
            have_dir = true;
        } else if (a == L"--pipe-name") {
            UM_TRY_ASSIGN(o.pipe_name, value());
        } else if (a == L"--trust-client-dir") {
            UM_TRY_ASSIGN(auto v, value());
            o.trusted_client_dirs.push_back(std::move(v));
        } else if (a == L"--scan-root") {
            UM_TRY_ASSIGN(auto v, value());
            o.scan_roots.push_back(std::move(v));
        } else if (a == L"--registry-root") {
            UM_TRY_ASSIGN(auto v, value());
            o.registry_roots.push_back(std::move(v));
        } else if (a == L"--leftover-root") {
            UM_TRY_ASSIGN(auto v, value());
            o.leftover_roots.push_back(std::move(v));
        } else {
            return fail(Errc::invalid_argument, "unknown sandbox option " + u8(a));
        }
    }
    if (!have_dir) return fail(Errc::invalid_argument, "--sandbox <dir> is required");
    return o;
}

Result<std::wstring> sandbox_pipe_name(std::wstring_view requested) {
    if (requested.empty()) return std::wstring(k_default_pipe);
    std::wstring_view name = requested;
    constexpr std::wstring_view device = L"\\\\.\\pipe\\";
    if (str::istarts_with(name, device)) name.remove_prefix(device.size());
    constexpr std::wstring_view prefix = L"unmark-dev-";
    if (!name.starts_with(prefix)) {
        return fail(Errc::invalid_argument, "the sandbox pipe name must start with unmark-dev-");
    }
    const auto suffix = name.substr(prefix.size());
    if (suffix.empty() || suffix.size() > 64) return fail(Errc::invalid_argument, "invalid sandbox pipe name suffix");
    for (const wchar_t c : suffix) {
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'.' ||
                        c == L'_' || c == L'-';
        if (!ok) return fail(Errc::invalid_argument, "invalid character in the sandbox pipe name");
    }
    std::wstring full = std::wstring(device) + std::wstring(name);
    if (str::iequals(full, ipc::k_pipe_name)) return fail(Errc::invalid_argument, "the production pipe name is reserved");
    return full;
}

std::wstring sandbox_anchor_key(const std::wstring& dir) {
    const auto id = crypto::sha256_hex(u8(path::normalized_key(dir))).value_or(std::string(64, '0'));
    return std::wstring(k_anchor_root) + L"\\" + str::to_wide(id.substr(0, 16));
}

Result<HostConfig> sandbox_config(const SandboxOptions& o) {
    UM_TRY_ASSIGN(const auto dir, absolute_dir(o.dir, "--sandbox"));
    const auto production = path::normalize(default_state_directory().wstring());
    const auto dir_key = path::key(dir);
    const auto prod_key = path::key(production);
    if (path::is_under(dir_key, prod_key, true) || path::is_under(prod_key, dir_key, true)) {
        return fail(Errc::invalid_argument, "the sandbox directory must not overlap the production state directory " +
                                                u8(production));
    }
    UM_TRY_ASSIGN(const auto sid, security::current_user_sid());

    HostConfig c;
    c.core.state_dir = dir + L"\\state";
    c.core.restrict_acl = false;
    c.core.key_scope = crypto::DpapiScope::current_user;
    c.core.audit_anchor_key = sandbox_anchor_key(dir);
    c.core.service_version = UNMARK_VERSION_STRING;
    c.core.privileged_policy = PrivilegePolicy::administrators;
    if (!security::is_process_elevated()) {
        c.core.tracking.use_usn = false;
        c.core.tracking.capture_etw = false;
    }
    for (const auto& r : o.scan_roots) {
        UM_TRY_ASSIGN(auto p, absolute_dir(r, "--scan-root"));
        c.core.tracking.scan_roots.push_back(std::move(p));
    }
    for (const auto& r : o.registry_roots) {
        const auto normalized = regpath::normalize(r);
        const auto split = regpath::split_root(normalized);
        if (split.root != L"HKCU" || split.subkey.empty()) {
            return fail(Errc::invalid_argument, "--registry-root must be a key below HKCU: " + u8(r));
        }
        // Opened through HKCU, identified by its logical HKU\<sid>\... path (what the engine
        // records for the per-user hive).
        c.core.tracking.registry_roots.push_back({normalized, regpath::resolve_user_aliases(normalized, sid)});
    }
    for (const auto& r : o.leftover_roots) {
        UM_TRY_ASSIGN(auto p, absolute_dir(r, "--leftover-root"));
        c.core.leftover_file_roots.push_back(std::move(p));
    }

    UM_TRY_ASSIGN(c.pipe.pipe_name, sandbox_pipe_name(o.pipe_name));
    c.pipe.sddl = service_pipe_sddl_for(sid);

    c.clients.require_signature = false;
    c.clients.trusted_directories.push_back(own_directory());
    for (const auto& d : o.trusted_client_dirs) {
        UM_TRY_ASSIGN(auto p, absolute_dir(d, "--trust-client-dir"));
        c.clients.trusted_directories.push_back(std::move(p));
    }
    return c;
}

}  // namespace unmark::service::dev

#endif  // UNMARK_DEV_HARNESS
