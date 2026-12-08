#include "unmark/fs/trust.hpp"

#include <windows.h>
#include <aclapi.h>

#include <wil/resource.h>

#include <algorithm>

#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"

namespace unmark::fs {

bool is_trusted_owner(void* owner_sid, const std::vector<std::wstring>& extra) {
    const PSID owner = static_cast<PSID>(owner_sid);
    if (owner == nullptr || !::IsValidSid(owner)) return false;
    if (::IsWellKnownSid(owner, WinLocalSystemSid) || ::IsWellKnownSid(owner, WinBuiltinAdministratorsSid)) return true;
    const auto s = security::sid_to_string(owner);
    if (!s) return false;
    if (*s == k_trusted_installer_sid) return true;
    return std::any_of(extra.begin(), extra.end(), [&](const std::wstring& x) { return str::iequals(x, *s); });
}

bool dacl_grants_untrusted_write(void* acl, const std::vector<std::wstring>& extra) {
    const PACL dacl = static_cast<PACL>(acl);
    if (dacl == nullptr) return true;  // NULL DACL: everyone has full control
    ACL_SIZE_INFORMATION info{};
    if (!::GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation)) return true;
    constexpr ACCESS_MASK k_write = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                                    FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    for (DWORD i = 0; i < info.AceCount; ++i) {
        void* ace = nullptr;
        if (!::GetAce(dacl, i, &ace)) return true;
        const auto* header = static_cast<const ACE_HEADER*>(ace);
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0) continue;
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return true;
        const auto* allowed = static_cast<const ACCESS_ALLOWED_ACE*>(ace);
        if ((allowed->Mask & k_write) == 0) continue;
        if (!is_trusted_owner(const_cast<DWORD*>(&allowed->SidStart), extra)) return true;
    }
    return false;
}

Result<bool> object_is_admin_controlled(const std::wstring& path, const std::vector<std::wstring>& extra) {
    wil::unique_hfile h(::CreateFileW(path::to_extended(path).c_str(), READ_CONTROL,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT |
                                          SECURITY_IDENTIFICATION,
                                      nullptr));
    if (!h) return fail_win32("open " + str::to_utf8(path));
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD rc = ::GetSecurityInfo(h.get(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                       &owner, nullptr, &dacl, nullptr, &sd);
    if (rc != ERROR_SUCCESS) return fail_win32(rc, "GetSecurityInfo " + str::to_utf8(path));
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    return is_trusted_owner(owner, extra) && !dacl_grants_untrusted_write(dacl, extra);
}

}  // namespace unmark::fs
