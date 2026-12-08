#include "unmark/core/security.hpp"

#include <windows.h>
#include <sddl.h>

#include <vector>

#include <wil/resource.h>

#include "unmark/core/strings.hpp"

#pragma comment(lib, "advapi32.lib")

namespace unmark::security {

namespace {

Result<std::vector<std::byte>> token_info(HANDLE token, TOKEN_INFORMATION_CLASS cls) {
    DWORD size = 0;
    ::GetTokenInformation(token, cls, nullptr, 0, &size);
    if (size == 0) {
        return fail_win32("GetTokenInformation(size)");
    }
    std::vector<std::byte> buffer(size);
    if (!::GetTokenInformation(token, cls, buffer.data(), size, &size)) {
        return fail_win32("GetTokenInformation");
    }
    return buffer;
}

bool token_has_sid(HANDLE token, WELL_KNOWN_SID_TYPE type) {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD sid_size = sizeof(sid);
    if (!::CreateWellKnownSid(type, nullptr, sid, &sid_size)) {
        return false;
    }
    // CheckTokenMembership needs an impersonation token. Use one as it is: the service keeps
    // client tokens as TOKEN_QUERY-only identification copies, which cannot be duplicated (that
    // used to make every full administrator token, e.g. with UAC off, look like a non-admin).
    // Only a primary token is duplicated, which needs TOKEN_DUPLICATE.
    TOKEN_TYPE token_type{};
    DWORD size = 0;
    if (!::GetTokenInformation(token, TokenType, &token_type, sizeof(token_type), &size)) {
        return false;
    }
    HANDLE check = token;
    wil::unique_handle dup;
    if (token_type != TokenImpersonation) {
        if (!::DuplicateToken(token, SecurityIdentification, &dup)) {
            return false;
        }
        check = dup.get();
    }
    BOOL member = FALSE;
    if (!::CheckTokenMembership(check, sid, &member)) {
        return false;
    }
    return member != FALSE;
}

}  // namespace

bool is_process_elevated() noexcept {
    wil::unique_handle token;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    return ::GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &size) &&
           elevation.TokenIsElevated != 0;
}

bool is_local_system() noexcept {
    const auto sid = current_user_sid();
    return sid && *sid == L"S-1-5-18";
}

Result<std::wstring> sid_to_string(const void* sid) {
    wil::unique_hlocal_string text;
    if (!::ConvertSidToStringSidW(const_cast<PSID>(sid), &text)) {
        return fail_win32("ConvertSidToStringSid");
    }
    return std::wstring(text.get());
}

Result<std::wstring> token_user_sid(void* token) {
    UM_TRY_ASSIGN(const auto buffer, token_info(static_cast<HANDLE>(token), TokenUser));
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
    return sid_to_string(user->User.Sid);
}

Result<std::wstring> current_user_sid() {
    wil::unique_handle token;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return fail_win32("OpenProcessToken");
    }
    return token_user_sid(token.get());
}

Result<bool> token_is_admin_capable(void* token_handle) {
    const auto token = static_cast<HANDLE>(token_handle);
    if (token_has_sid(token, WinBuiltinAdministratorsSid)) {
        return true;
    }
    // UAC: a filtered token has the Administrators group as deny-only; inspect the linked
    // (elevated) token instead.
    TOKEN_ELEVATION_TYPE type{};
    DWORD size = 0;
    if (::GetTokenInformation(token, TokenElevationType, &type, sizeof(type), &size) &&
        type == TokenElevationTypeLimited) {
        TOKEN_LINKED_TOKEN linked{};
        if (::GetTokenInformation(token, TokenLinkedToken, &linked, sizeof(linked), &size)) {
            wil::unique_handle elevated(linked.LinkedToken);
            return token_has_sid(elevated.get(), WinBuiltinAdministratorsSid);
        }
    }
    return false;
}

Status enable_privilege(std::wstring_view privilege_name) {
    wil::unique_handle token;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return fail_win32("OpenProcessToken");
    }
    LUID luid{};
    const std::wstring name(privilege_name);
    if (!::LookupPrivilegeValueW(nullptr, name.c_str(), &luid)) {
        return fail_win32("LookupPrivilegeValue " + str::to_utf8(name));
    }
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!::AdjustTokenPrivileges(token.get(), FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        return fail_win32("AdjustTokenPrivileges");
    }
    if (::GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
        return fail(Errc::access_denied, "privilege not held: " + str::to_utf8(name));
    }
    return {};
}

}  // namespace unmark::security
