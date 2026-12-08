#include "unmark/uninstall/official_uninstaller.hpp"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <userenv.h>
#include <wtsapi32.h>

#include <algorithm>
#include <array>
#include <format>
#include <optional>
#include <span>
#include <vector>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/reconcile/attribution.hpp"
#include "unmark/uninstall/safe_delete.hpp"

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace unmark::uninstall {

namespace {

constexpr std::uint32_t k_success_reboot_required = 3010;
constexpr std::uint32_t k_success_reboot_initiated = 1641;
constexpr std::uint32_t k_unknown_product = 1605;
constexpr std::uint32_t k_product_uninstalled = 1614;

std::wstring quote(const std::wstring& s) {
    if (s.find_first_of(L" \t\"") == std::wstring::npos) return s;
    return L"\"" + s + L"\"";
}

std::wstring msiexec_path() {
    wchar_t sys[MAX_PATH] = {};
    ::GetSystemDirectoryW(sys, MAX_PATH);
    return std::wstring(sys) + L"\\msiexec.exe";
}

// A primary token of `user_sid` (empty: whoever is at the console) from an active
// interactive session: the console session first, then remote sessions.
Result<wil::unique_handle> interactive_user_token(const std::wstring& user_sid) {
    std::vector<DWORD> sessions;
    const DWORD console = ::WTSGetActiveConsoleSessionId();
    if (console != 0xFFFFFFFF) sessions.push_back(console);
    PWTS_SESSION_INFOW info = nullptr;
    DWORD count = 0;
    if (::WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &info, &count)) {
        for (DWORD i = 0; i < count; ++i) {
            if (info[i].State == WTSActive && info[i].SessionId != console) sessions.push_back(info[i].SessionId);
        }
        ::WTSFreeMemory(info);
    }
    for (const DWORD session : sessions) {
        wil::unique_handle token;
        if (!::WTSQueryUserToken(session, &token)) continue;
        if (!user_sid.empty()) {
            const auto sid = security::token_user_sid(token.get());
            if (!sid || !str::iequals(*sid, user_sid)) continue;
        }
        wil::unique_handle primary;
        if (!::DuplicateTokenEx(token.get(), TOKEN_ALL_ACCESS, nullptr, SecurityIdentification, TokenPrimary,
                                &primary)) {
            return fail_win32("DuplicateTokenEx");
        }
        return primary;
    }
    return fail(Errc::not_found, user_sid.empty()
                                     ? "no interactive user is logged on"
                                     : "the installing user is not logged on, and this uninstaller must not run as "
                                       "SYSTEM (it is per-user or interactive, or it runs or loads files a standard "
                                       "user can modify); it was not started");
}

bool trusted_principal(PSID sid) {
    if (sid == nullptr || !::IsValidSid(sid)) return false;
    for (const auto type : {WinLocalSystemSid, WinBuiltinAdministratorsSid, WinCreatorOwnerSid, WinCreatorOwnerRightsSid}) {
        if (::IsWellKnownSid(sid, type)) return true;
    }
    // NT SERVICE\TrustedInstaller
    const auto text = security::sid_to_string(sid);
    return text && *text == L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
}

// True when an untrusted principal owns the object or is granted any of `rights` by an ACE
// that applies to the object itself. Unusual ACE types count as granting (fail safe).
bool untrusted_can(HANDLE h, DWORD rights) {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (::GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                          nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS) {
        return true;
    }
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    if (!trusted_principal(owner) || dacl == nullptr) {
        return true;  // an owner can always rewrite the DACL; a NULL DACL grants everyone everything
    }
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* ace = nullptr;
        if (!::GetAce(dacl, i, &ace)) return true;
        const auto* header = static_cast<const ACE_HEADER*>(ace);
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0) continue;
        switch (header->AceType) {
            case ACCESS_ALLOWED_ACE_TYPE:
            case ACCESS_ALLOWED_CALLBACK_ACE_TYPE: {
                const auto* allowed = static_cast<const ACCESS_ALLOWED_ACE*>(ace);
                ACCESS_MASK mask = allowed->Mask;
                if ((mask & GENERIC_ALL) != 0) mask |= FILE_ALL_ACCESS;
                if ((mask & GENERIC_WRITE) != 0) mask |= FILE_GENERIC_WRITE;
                if ((mask & rights) != 0 && !trusted_principal(const_cast<DWORD*>(&allowed->SidStart))) return true;
                break;
            }
            case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
            case ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE:
            case ACCESS_ALLOWED_COMPOUND_ACE_TYPE:
                return true;
            default:
                break;  // deny, audit and label ACEs never grant
        }
    }
    return false;
}

// Environment for an uninstaller running as SYSTEM: this process's environment with TEMP and
// TMP pointing at `temp`, and PATH / PSModulePath reduced to system folders. A machine PATH
// entry a user can write to (common with developer tools) would otherwise let a DLL or
// program lookup of the SYSTEM child load that user's code.
std::wstring environment_with_temp(const std::wstring& temp) {
    std::wstring block;
    if (wchar_t* env = ::GetEnvironmentStringsW(); env != nullptr) {
        for (const wchar_t* p = env; *p != L'\0'; p += wcslen(p) + 1) {
            const std::wstring_view entry(p);
            const auto eq = entry.find(L'=', 1);  // "=C:=C:\x" entries start with '='
            const auto name = entry.substr(0, eq);
            if (str::iequals(name, L"TEMP") || str::iequals(name, L"TMP") || str::iequals(name, L"PATH") ||
                str::iequals(name, L"PSModulePath")) {
                continue;
            }
            block.append(entry);
            block.push_back(L'\0');
        }
        ::FreeEnvironmentStringsW(env);
    }
    for (const wchar_t* name : {L"TEMP=", L"TMP="}) {
        block.append(name);
        block.append(temp);
        block.push_back(L'\0');
    }
    wchar_t win[MAX_PATH] = {};
    std::wstring windows = ::GetSystemWindowsDirectoryW(win, MAX_PATH) == 0 ? L"C:\\Windows" : std::wstring(win);
    block += L"PATH=" + windows + L"\\System32;" + windows + L";" + windows + L"\\System32\\Wbem;" + windows +
             L"\\System32\\WindowsPowerShell\\v1.0\\";
    block.push_back(L'\0');
    block += L"PSModulePath=" + windows + L"\\System32\\WindowsPowerShell\\v1.0\\Modules";
    block.push_back(L'\0');
    block.push_back(L'\0');
    return block;
}

// Per-run TEMP for an uninstaller running as SYSTEM: the shared Windows\Temp lets standard
// users pre-plant files and DLLs that a SYSTEM process would pick up.
Result<std::wstring> create_private_temp() {
    wchar_t windows[MAX_PATH] = {};
    if (::GetSystemWindowsDirectoryW(windows, MAX_PATH) == 0) return fail_win32("GetSystemWindowsDirectory");
    const auto dir = path::normalize(std::wstring(windows) + L"\\Temp\\Unmark-" + str::to_wide(new_uuid()));
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(fs::k_sddl_system_admins_only, SDDL_REVISION_1, &sd,
                                                                nullptr)) {
        return fail_win32("ConvertStringSecurityDescriptorToSecurityDescriptor");
    }
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    // A fresh random name: CreateDirectory fails rather than adopt a pre-created directory.
    if (!::CreateDirectoryW(path::to_extended(dir).c_str(), &sa)) {
        return fail_win32("create private temp directory " + str::to_utf8(dir));
    }
    return dir;
}

}  // namespace

std::wstring UninstallCommand::command_line() const {
    return arguments.empty() ? quote(executable) : quote(executable) + L" " + arguments;
}

bool is_user_writable_path(const std::wstring& raw) {
    const auto exe = path::normalize(raw);
    if (!path::is_absolute(exe) || exe.starts_with(L"\\\\")) {
        return true;  // relative or network locations are never trusted
    }
    constexpr DWORD k_file_rights = FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER | DELETE;
    // Its directory: planting a DLL / "<exe>.local" folder next to it, or replacing it.
    constexpr DWORD k_dir_rights =
        FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | DELETE;
    // Higher ancestors: only replacing a path component matters (C:\ itself lets every user
    // create folders, which does not let them replace existing ones).
    constexpr DWORD k_ancestor_rights = FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | DELETE;
    std::wstring current = exe;
    for (int level = 0;; ++level) {
        auto h = fs::open_verified(current, READ_CONTROL | FILE_READ_ATTRIBUTES,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        if (!h) return true;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!::GetFileInformationByHandleEx(h->get(), FileAttributeTagInfo, &tag, sizeof(tag)) ||
            (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return true;
        }
        const DWORD rights = level == 0 ? k_file_rights : level == 1 ? k_dir_rights : k_ancestor_rights;
        if (untrusted_can(h->get(), rights)) return true;
        if (path::is_drive_root(current)) return false;
        const auto parent = path::parent(current);
        if (parent.empty() || parent.size() >= current.size()) return true;
        current = std::wstring(parent);
    }
}

namespace {

constexpr int k_max_command_depth = 4;

bool ascii_alnum(wchar_t c) noexcept {
    return (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}
bool ascii_letter(wchar_t c) noexcept { return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z'); }

// "X:\" or "X:/" at `i`, not inside a longer word.
bool drive_at(std::wstring_view s, std::size_t i) noexcept {
    return i + 2 < s.size() && ascii_letter(s[i]) && s[i + 1] == L':' && (s[i + 2] == L'\\' || s[i + 2] == L'/') &&
           (i == 0 || !ascii_alnum(s[i - 1]));
}

// Present, or present but not inspectable (is_user_writable_path then fails safe).
bool exists_on_disk(const std::wstring& p) {
    if (::GetFileAttributesW(path::to_extended(p).c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    const DWORD err = ::GetLastError();
    return err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND && err != ERROR_INVALID_NAME &&
           err != ERROR_BAD_PATHNAME && err != ERROR_DIRECTORY && err != ERROR_BAD_NETPATH;
}

std::wstring system_directory() {
    wchar_t sys[MAX_PATH] = {};
    return ::GetSystemDirectoryW(sys, MAX_PATH) == 0 ? std::wstring{} : std::wstring(sys);
}
std::wstring windows_directory() {
    wchar_t win[MAX_PATH] = {};
    return ::GetSystemWindowsDirectoryW(win, MAX_PATH) == 0 ? std::wstring{} : std::wstring(win);
}

// The arguments as the C runtime of the started program sees them (CommandLineToArgvW
// rules). nullopt when they cannot be parsed.
std::optional<std::vector<std::wstring>> split_arguments(const std::wstring& arguments) {
    std::vector<std::wstring> out;
    if (str::trim(arguments).empty()) return out;
    // The first token is parsed as a program name (no quote/backslash rules): give it one.
    const std::wstring line = L"x " + arguments;
    int argc = 0;
    LPWSTR* argv = ::CommandLineToArgvW(line.c_str(), &argc);
    if (argv == nullptr) return std::nullopt;
    for (int i = 1; i < argc; ++i) out.emplace_back(argv[i]);
    ::LocalFree(argv);
    return out;
}

// `text` starts with an absolute path that ends at a delimiter, or later when the command
// line did not quote a path containing spaces. The longest prefix that exists is judged;
// when none exists, the deepest existing folder above the longest one is (whoever can
// create the missing file there controls what the command reads or loads).
bool path_reference_writable(std::wstring_view text) {
    std::vector<std::size_t> cuts;
    for (std::size_t i = 3; i < text.size(); ++i) {
        if (std::wstring_view(L" \t\",;|&<>").find(text[i]) != std::wstring_view::npos) cuts.push_back(i);
    }
    cuts.push_back(text.size());
    for (auto it = cuts.rbegin(); it != cuts.rend(); ++it) {
        const auto candidate = path::normalize(str::trim(text.substr(0, *it)));
        if (path::is_absolute(candidate) && exists_on_disk(candidate)) return is_user_writable_path(candidate);
    }
    std::wstring current = path::normalize(str::trim(text));
    for (;;) {
        const auto parent = path::parent(current);
        if (parent.empty() || parent.size() >= current.size()) return true;
        current = std::wstring(parent);
        if (exists_on_disk(current)) return is_user_writable_path(current);
    }
}

// Every existing file a relative name resolves to from the folders the started program
// searches before PATH (its working directory, the program's own folder, System32,
// Windows), optionally with the extensions cmd.exe tries. Absolute names stand for
// themselves.
std::vector<std::wstring> resolve_name(std::wstring_view raw, const std::wstring& exe, const std::wstring& cwd,
                                       bool try_extensions) {
    const std::wstring name(str::trim(raw));
    std::vector<std::wstring> out;
    if (name.empty() || name.starts_with(L"\\\\")) return out;  // network and device paths are never trusted
    if (path::is_absolute(name)) {
        const auto p = path::normalize(name);
        if (exists_on_disk(p)) out.push_back(p);
        return out;
    }
    if (name.front() == L'\\' || name.front() == L'/' || (name.size() >= 2 && name[1] == L':')) {
        return out;  // rooted or drive-relative: depends on the current drive / directory
    }
    std::vector<std::wstring> bases{cwd, std::wstring(path::parent(path::normalize(exe))), system_directory(),
                                    windows_directory()};
    const bool has_extension = !path::extension(path::filename(path::normalize(name))).empty();
    std::vector<std::wstring_view> extensions{L""};
    if (try_extensions && !has_extension) extensions.insert(extensions.end(), {L".exe", L".com", L".bat", L".cmd"});
    for (const auto& base : bases) {
        if (base.empty()) continue;
        for (const auto ext : extensions) {
            auto p = path::normalize(path::join(base, name + std::wstring(ext)));
            if (exists_on_disk(p) && std::find(out.begin(), out.end(), p) == out.end()) out.push_back(std::move(p));
        }
    }
    return out;
}

// A host's script or DLL must resolve, and every file it resolves to must be admin-only.
bool target_unsafe(std::wstring_view name, const std::wstring& exe, const std::wstring& cwd,
                   bool try_extensions = false) {
    const auto found = resolve_name(name, exe, cwd, try_extensions);
    return found.empty() || std::any_of(found.begin(), found.end(), [](const std::wstring& p) {
               return is_user_writable_path(p);
           });
}

// Forms whose target cannot be judged from the file system: URLs and file: URIs (opened
// through the shell), URL-encoded path characters, shortcuts, forward-slash UNC paths and
// parent-directory escapes from the (checked) working directory.
bool argument_unjudgeable(std::wstring_view a) {
    const auto lower = str::to_lower(a);
    if (lower.find(L"file:") != std::wstring::npos || lower.find(L"%3a") != std::wstring::npos ||
        lower.find(L"%5c") != std::wstring::npos || lower.find(L"%2f") != std::wstring::npos ||
        lower.find(L".lnk") != std::wstring::npos || lower.find(L".url") != std::wstring::npos) {
        return true;
    }
    for (std::size_t p = lower.find(L"//"); p != std::wstring::npos; p = lower.find(L"//", p + 2)) {
        if (p > 0 && lower[p - 1] == L':') continue;  // "scheme://" (URLs are judged by the hosts)
        // "//server/share" (a further separator follows); "//B" is a wscript option.
        if (lower.find_first_of(L"/\\", p + 2) != std::wstring::npos) return true;
    }
    // ".." as a path segment.
    for (std::size_t p = lower.find(L".."); p != std::wstring::npos; p = lower.find(L"..", p + 1)) {
        const bool start = p == 0 || std::wstring_view(L"\\/=:\"").find(lower[p - 1]) != std::wstring_view::npos;
        const bool end = p + 2 == lower.size() || lower[p + 2] == L'\\' || lower[p + 2] == L'/';
        if (start && end) return true;
    }
    return false;
}

// Every absolute path an argument is or contains ("C:\x", "KEY=C:\x", "/opt:C:\x",
// "-f1C:\x.iss", "C:\x.dll,Entry", "\\server\share\x"), and every relative "name.dll,Entry".
// A drive path is recognized anywhere inside an argument, even glued to an option name.
bool arguments_reference_writable(std::span<const std::wstring> args, const std::wstring& exe,
                                  const std::wstring& cwd) {
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::wstring& a = args[i];
        if (argument_unjudgeable(a)) return true;
        // The following arguments, for paths with spaces the command line did not quote.
        std::wstring tail;
        for (std::size_t j = i + 1; j < args.size(); ++j) tail.append(L" ").append(args[j]);
        bool absolute = false;
        for (std::size_t p = 0; p < a.size(); ++p) {
            if (p + 2 < a.size() && ascii_letter(a[p]) && a[p + 1] == L':' && (a[p + 2] == L'\\' || a[p + 2] == L'/')) {
                absolute = true;
                if (path_reference_writable(a.substr(p) + tail)) return true;
                continue;
            }
            const bool unc_start = a[p] == L'\\' && p + 1 < a.size() && a[p + 1] == L'\\' &&
                                   (p == 0 || a[p - 1] == L'=' || a[p - 1] == L'"' || a[p - 1] == L'@' ||
                                    (a[p - 1] == L':' && !(p >= 2 && drive_at(a, p - 2))));
            if (unc_start) {
                // "\\?\C:\..." is judged through its drive path; network and device paths
                // ("\\server\share", "\\.\pipe", "\\?\UNC\...") never are trusted.
                const std::wstring_view rest = std::wstring_view(a).substr(p);
                if (!(rest.starts_with(L"\\\\?\\") && drive_at(rest, 4))) return true;
            }
        }
        if (!absolute) {
            const auto upper = str::to_upper(a);
            if (const auto pos = upper.find(L".DLL,"); pos != std::wstring::npos && pos > 0 &&
                                                       target_unsafe(std::wstring_view(a).substr(0, pos + 4), exe, cwd)) {
                return true;
            }
        }
    }
    return false;
}

std::wstring option_name(std::wstring_view token) {
    while (!token.empty() && (token.front() == L'-' || token.front() == L'/')) token.remove_prefix(1);
    return str::to_lower(token);
}
bool is_option(std::wstring_view token) noexcept {
    return !token.empty() && (token.front() == L'-' || token.front() == L'/');
}
bool is_guid(std::wstring_view s) noexcept {
    s = str::trim(s);
    return s.size() == 38 && s.front() == L'{' && s.back() == L'}';
}

bool powershell_unsafe(std::span<const std::wstring> args, bool pwsh, const std::wstring& exe,
                       const std::wstring& cwd) {
    constexpr std::array<std::wstring_view, 11> k_value_params{
        L"executionpolicy",   L"windowstyle",      L"version",      L"psconsolefile",
        L"outputformat",      L"inputformat",      L"configurationname", L"workingdirectory",
        L"settingsfile",      L"custompipename",   L"configurationfile"};
    constexpr std::array<std::wstring_view, 8> k_value_aliases{L"ep", L"ex", L"w", L"v", L"o", L"of", L"if", L"wd"};
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (!is_option(args[i])) {
            // Positional: Windows PowerShell runs it as a command, pwsh as a script file.
            return !pwsh || target_unsafe(args[i], exe, cwd);
        }
        const auto name = option_name(args[i]);
        if (name.empty()) return true;  // "-": commands from standard input
        if (std::wstring_view(L"file").starts_with(name)) {
            return i + 1 >= args.size() || target_unsafe(args[i + 1], exe, cwd);
        }
        if (std::wstring_view(L"command").starts_with(name) || name == L"e" || name == L"ec" ||
            (name.size() >= 2 && std::wstring_view(L"encodedcommand").starts_with(name))) {
            return true;  // inline code cannot be judged
        }
        const bool takes_value =
            std::find(k_value_aliases.begin(), k_value_aliases.end(), name) != k_value_aliases.end() ||
            (name.size() >= 2 && std::any_of(k_value_params.begin(), k_value_params.end(),
                                             [&](std::wstring_view p) { return p.starts_with(name); }));
        if (takes_value) ++i;
    }
    return true;  // no script: an interactive shell
}

bool msiexec_unsafe(std::span<const std::wstring> args, const std::wstring& exe, const std::wstring& cwd) {
    auto package_unsafe = [&](std::wstring_view value) {
        for (const auto part : str::split(value, L';')) {
            if (str::trim(part).empty() || is_guid(part)) continue;  // a product code names no file
            if (target_unsafe(part, exe, cwd)) return true;
        }
        return false;
    };
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (!is_option(args[i])) continue;
        const auto body = str::to_lower(std::wstring_view(args[i]).substr(1));
        const bool repair = body.starts_with(L'f') && body.find_first_not_of(L"fpocedamusv") == std::wstring::npos;
        const bool takes_package = repair || body == L"i" || body == L"package" || body == L"a" || body == L"p" ||
                                   body == L"update" || body == L"x" || body == L"uninstall" || body == L"j" ||
                                   body == L"jm" || body == L"ju";
        if (takes_package) {
            if (i + 1 < args.size() && package_unsafe(args[i + 1])) return true;
            ++i;
            continue;
        }
        // Attached forms: "/x{GUID}", "/iC:\pkg.msi".
        if (body.size() > 1 && (body[0] == L'i' || body[0] == L'x' || body[0] == L'a') &&
            (body[1] == L'{' || body[1] == L'\\' || (body.size() > 3 && ascii_letter(body[1]) && body[2] == L':'))) {
            if (package_unsafe(std::wstring_view(args[i]).substr(2))) return true;
        }
    }
    return false;
}

// True when `exe` is a script host or loader whose script / DLL does not resolve to
// existing admin-only files. cmd.exe and conhost.exe are judged again for the program they
// start.
bool host_unsafe(const std::wstring& exe, std::span<const std::wstring> args, const std::wstring& cwd, int depth) {
    if (depth > k_max_command_depth) return true;
    auto name = str::to_lower(path::filename(path::normalize(exe)));
    if (name.ends_with(L".exe")) name.resize(name.size() - 4);

    auto run_program = [&](std::span<const std::wstring> rest) {
        if (rest.empty()) return true;
        const auto found = resolve_name(rest.front(), exe, cwd, /*try_extensions=*/true);
        if (found.empty()) return true;
        for (const auto& program : found) {
            if (is_user_writable_path(program) || host_unsafe(program, rest.subspan(1), cwd, depth + 1)) return true;
        }
        return false;
    };

    if (name == L"rundll32") {
        if (args.empty()) return true;
        // "dll,Entry": the longest comma-delimited prefix that resolves is the DLL.
        const std::wstring_view spec = args.front();
        // Entry points that hand their argument to the shell (open a URL, file or shortcut):
        // the real target is whatever that resolves to, which cannot be judged.
        const auto lower_spec = str::to_lower(spec);
        for (const std::wstring_view shell_entry :
             {L"fileprotocolhandler", L"openurl", L"shellexec_rundll", L"routethecall", L"openas_rundll"}) {
            if (lower_spec.find(shell_entry) != std::wstring::npos) return true;
        }
        std::vector<std::size_t> cuts{spec.size()};
        for (std::size_t i = spec.size(); i-- > 1;) {
            if (spec[i] == L',') cuts.push_back(i);
        }
        for (const auto cut : cuts) {
            if (!resolve_name(spec.substr(0, cut), exe, cwd, false).empty()) {
                return target_unsafe(spec.substr(0, cut), exe, cwd);
            }
        }
        return true;
    }
    if (name == L"regsvr32") {
        bool any = false;
        for (const auto& a : args) {
            if (is_option(a)) continue;  // "/i:cmdline" paths are judged as arguments
            any = true;
            if (target_unsafe(a, exe, cwd)) return true;
        }
        return !any;
    }
    if (name == L"cmd") {
        for (std::size_t i = 0; i < args.size(); ++i) {
            const auto opt = str::to_lower(args[i]);
            if (!opt.starts_with(L"/c") && !opt.starts_with(L"/k")) continue;
            std::vector<std::wstring> rest;
            if (opt.size() > 2) rest.push_back(args[i].substr(2));  // "/cprogram"
            rest.insert(rest.end(), args.begin() + static_cast<std::ptrdiff_t>(i) + 1, args.end());
            // Chained, piped or redirected commands, cmd's own escapes and its variable
            // expansions (%V:~0%, !V! - environment variables were expanded before judging,
            // so any remaining % or ! is cmd syntax) cannot be judged.
            for (const auto& r : rest) {
                if (r.find_first_of(L"&|<>^()%!") != std::wstring::npos) return true;
            }
            return run_program(rest);
        }
        return true;  // an interactive shell
    }
    if (name == L"powershell" || name == L"pwsh") {
        return powershell_unsafe(args, name == L"pwsh", exe, cwd);
    }
    if (name == L"wscript" || name == L"cscript") {
        for (const auto& a : args) {
            if (!a.starts_with(L"//")) return target_unsafe(a, exe, cwd);
        }
        return true;
    }
    if (name == L"mshta") {
        if (args.empty()) return true;
        const auto t = str::to_lower(args.front());
        if (t.find(L"://") != std::wstring::npos || t.find(L"script:") != std::wstring::npos ||
            t.starts_with(L"about:") || t.starts_with(L"mk:")) {
            return true;  // a URL or inline script
        }
        return target_unsafe(args.front(), exe, cwd);
    }
    if (name == L"msiexec") {
        return msiexec_unsafe(args, exe, cwd);
    }
    if (name == L"conhost") {
        std::size_t i = 0;
        while (i < args.size() && args[i].starts_with(L"--")) {
            const auto opt = str::to_lower(std::wstring_view(args[i]).substr(2));
            const bool takes_value = opt == L"width" || opt == L"height" || opt == L"signal" || opt == L"server" ||
                                     opt == L"vtmode" || opt == L"feature";
            i += takes_value ? 2 : 1;
        }
        return run_program(args.subspan(std::min(i, args.size())));
    }
    if (name == L"wmic") {
        return true;  // runs arbitrary WMI methods
    }
    if (name == L"java" || name == L"javaw") {
        for (std::size_t i = 0; i + 1 < args.size(); ++i) {
            if (str::iequals(args[i], L"-jar")) return target_unsafe(args[i + 1], exe, cwd);
        }
        return true;  // classes from a class path
    }
    if (name == L"py" || name == L"pyw" || name.starts_with(L"python")) {
        for (std::size_t i = 0; i < args.size(); ++i) {
            const auto& a = args[i];
            if (a == L"-") return true;  // standard input
            if (a.starts_with(L"--")) continue;
            if (a.starts_with(L"-")) {
                if (a.find_first_of(L"cm", 1) != std::wstring::npos) return true;  // -c code, -m module
                if (a == L"-X" || a == L"-W") ++i;
                continue;
            }
            return target_unsafe(a, exe, cwd);
        }
        return true;  // interactive
    }
    return false;
}

}  // namespace

bool command_targets_user_writable(const UninstallCommand& c) {
    if (is_user_writable_path(c.executable)) return true;
    const auto args = split_arguments(c.arguments);
    if (!args) return true;
    // run_uninstaller starts the command in the executable's folder.
    const std::wstring cwd(path::parent(path::normalize(c.executable)));
    return arguments_reference_writable(*args, c.executable, cwd) || host_unsafe(c.executable, *args, cwd, 0);
}

bool is_success_exit_code(std::uint32_t code, bool& reboot_required) noexcept {
    reboot_required = code == k_success_reboot_required || code == k_success_reboot_initiated;
    return code == 0 || reboot_required || code == k_unknown_product || code == k_product_uninstalled;
}

Result<UninstallCommand> build_uninstall_command(const InstallSession& s, bool prefer_quiet) {
    UninstallCommand c;
    if (!s.msi_product_code.empty()) {
        c.executable = msiexec_path();
        c.is_msi = true;
        c.quiet = prefer_quiet;
        c.arguments = L"/x " + s.msi_product_code + (prefer_quiet ? L" /qn /norestart" : L" /passive /norestart");
        return c;
    }
    std::wstring raw;
    if (prefer_quiet && !s.quiet_uninstall_string.empty()) {
        raw = s.quiet_uninstall_string;
        c.quiet = true;
    } else {
        raw = s.uninstall_string;
    }
    if (raw.empty()) {
        return fail(Errc::not_found, "the product registered no uninstall command");
    }
    raw = path::expand_environment(raw);
    auto exe = reconcile::executable_from_command(raw);
    const std::wstring_view rest_view = [&]() -> std::wstring_view {
        std::wstring_view r = str::trim(raw);
        if (!r.empty() && r.front() == L'"') {
            const auto close = r.find(L'"', 1);
            return close == std::wstring_view::npos ? std::wstring_view{} : r.substr(close + 1);
        }
        return r.size() > exe.size() ? r.substr(exe.size()) : std::wstring_view{};
    }();
    c.arguments = std::wstring(str::trim(rest_view));
    if (str::iequals(path::filename(exe), L"msiexec.exe") || str::iequals(path::filename(exe), L"msiexec")) {
        // "MsiExec.exe /I{GUID}" registrations mean "modify": turn them into an uninstall.
        c.is_msi = true;
        c.executable = msiexec_path();
        const auto upper = str::to_upper(c.arguments);
        if (const auto pos = upper.find(L"/I"); pos != std::wstring::npos) {
            c.arguments[pos + 1] = L'x';
        }
        if (prefer_quiet && upper.find(L"/Q") == std::wstring::npos) {
            c.arguments += L" /qn /norestart";
            c.quiet = true;
        }
        return c;
    }
    if (!path::is_absolute(exe)) {
        return fail(Errc::precondition_failed, "uninstall command is not an absolute path: " + str::to_utf8(raw));
    }
    c.executable = path::normalize(exe);
    if (::GetFileAttributesW(path::to_extended(c.executable).c_str()) == INVALID_FILE_ATTRIBUTES) {
        return fail(Errc::not_found, "uninstaller not found: " + str::to_utf8(c.executable));
    }
    return c;
}

RunAs choose_run_as(const InstallSession& s, const UninstallCommand& c) {
    return choose_run_as(s, c, security::is_local_system());
}

RunAs choose_run_as(const InstallSession& s, const UninstallCommand& c, bool as_system) {
    if (!as_system) {
        return RunAs::current_context;  // already the user (CLI local mode)
    }
    if (str::istarts_with(s.uninstall_key_path, L"HKU\\") || !c.quiet) {
        return RunAs::interactive_user;
    }
    // Judged from the file system, not from whoever happens to be logged on: when anything
    // the command runs or loads (the executable, a path in its arguments, a host's script or
    // DLL) is user-writable, it never runs as SYSTEM (run_uninstaller then refuses if the
    // installing user has no session). msiexec.exe is checked too.
    return command_targets_user_writable(c) ? RunAs::interactive_user : RunAs::current_context;
}

Result<UninstallerResult> run_uninstaller(const UninstallCommand& c, RunAs run_as, std::chrono::seconds timeout,
                                          const std::atomic<bool>* cancel) {
    const bool as_user = run_as == RunAs::interactive_user && security::is_local_system();
    // Declared before the job so that it is removed after the job (and its tree) is gone.
    std::wstring private_temp;
    auto remove_temp = wil::scope_exit([&] {
        if (!private_temp.empty()) (void)delete_tree(private_temp);
    });
    if (!as_user && security::is_local_system()) {
        UM_TRY_ASSIGN(private_temp, create_private_temp());
    }
    wil::unique_handle job(::CreateJobObjectW(nullptr, nullptr));
    if (!job) return fail_win32("CreateJobObject");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!::SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        return fail_win32("SetInformationJobObject(limits)");
    }
    wil::unique_handle port(::CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1));
    if (!port) return fail_win32("CreateIoCompletionPort");
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT assoc{job.get(), port.get()};
    if (!::SetInformationJobObject(job.get(), JobObjectAssociateCompletionPortInformation, &assoc, sizeof(assoc))) {
        return fail_win32("SetInformationJobObject(completion port)");
    }

    std::wstring cmd = c.command_line();
    std::wstring dir(path::parent(c.executable));
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    const DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP;
    if (as_user) {
        UM_TRY_ASSIGN(auto token, interactive_user_token(c.user_sid));
        void* env = nullptr;
        if (!::CreateEnvironmentBlock(&env, token.get(), FALSE)) return fail_win32("CreateEnvironmentBlock");
        auto free_env = wil::scope_exit([&] { ::DestroyEnvironmentBlock(env); });
        wchar_t desktop[] = L"winsta0\\default";
        si.lpDesktop = desktop;
        if (!::CreateProcessAsUserW(token.get(), c.executable.c_str(), cmd.data(), nullptr, nullptr, FALSE, flags, env,
                                    dir.empty() ? nullptr : dir.c_str(), &si, &pi)) {
            return fail_win32("CreateProcessAsUser " + str::to_utf8(c.executable));
        }
    } else {
        std::wstring env = private_temp.empty() ? std::wstring{} : environment_with_temp(private_temp);
        if (!::CreateProcessW(c.executable.c_str(), cmd.data(), nullptr, nullptr, FALSE, flags,
                              env.empty() ? nullptr : env.data(), dir.empty() ? nullptr : dir.c_str(), &si, &pi)) {
            return fail_win32("CreateProcess " + str::to_utf8(c.executable));
        }
    }
    wil::unique_handle process(pi.hProcess);
    wil::unique_handle thread(pi.hThread);
    if (!::AssignProcessToJobObject(job.get(), process.get())) {
        ::TerminateProcess(process.get(), 1);
        return fail_win32("AssignProcessToJobObject");
    }
    ::ResumeThread(thread.get());

    UninstallerResult r;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        DWORD code = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = nullptr;
        if (::GetQueuedCompletionStatus(port.get(), &code, &key, &ov, 1000) &&
            code == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) {
            break;  // the whole tree has exited
        }
        if (cancel != nullptr && cancel->load()) {
            ::TerminateJobObject(job.get(), ERROR_CANCELLED);
            r.cancelled = true;
            r.message = "cancelled";
            return r;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            ::TerminateJobObject(job.get(), static_cast<UINT>(ERROR_TIMEOUT));
            r.timed_out = true;
            r.message = std::format("uninstaller did not finish within {} s", timeout.count());
            return r;
        }
    }
    DWORD exit_code = 0;
    ::GetExitCodeProcess(process.get(), &exit_code);
    r.exit_code = exit_code;
    r.success = is_success_exit_code(exit_code, r.reboot_required);
    r.message = r.success ? "official uninstaller completed"
                          : std::format("official uninstaller failed with exit code {}", exit_code);
    return r;
}

}  // namespace unmark::uninstall
