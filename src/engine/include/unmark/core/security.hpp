#pragma once
// Process token, SID and privilege helpers.

#include <cstdint>
#include <string>
#include <string_view>

#include "unmark/core/error.hpp"

namespace unmark::security {

[[nodiscard]] bool is_process_elevated() noexcept;
[[nodiscard]] bool is_local_system() noexcept;

// String SID ("S-1-5-21-...") of the user owning the current process token.
[[nodiscard]] Result<std::wstring> current_user_sid();
// String SID of the user owning `token` (a process or impersonation token handle).
[[nodiscard]] Result<std::wstring> token_user_sid(void* token);
// True when the token belongs to a member of BUILTIN\Administrators, including UAC-filtered
// tokens (the linked elevated token is inspected).
[[nodiscard]] Result<bool> token_is_admin_capable(void* token);

// Enables a privilege (e.g. SE_BACKUP_NAME) on the process token. Fails with
// access_denied when the token does not hold it.
[[nodiscard]] Status enable_privilege(std::wstring_view privilege_name);

[[nodiscard]] Result<std::wstring> sid_to_string(const void* sid);

}  // namespace unmark::security
