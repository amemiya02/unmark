#pragma once
// "Could a non-administrator have prepared or still modify this object?" Used before a
// privileged process trusts a directory it did not create itself (the service state
// directory, the unmark-setup install root and log directory).

#include <string>
#include <vector>

#include "unmark/core/error.hpp"

namespace unmark::fs {

// SID string of NT SERVICE\TrustedInstaller.
inline constexpr wchar_t k_trusted_installer_sid[] = L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

// True when `owner` (a PSID) is SYSTEM, BUILTIN\Administrators, TrustedInstaller or one of
// `extra_trusted_sids`.
[[nodiscard]] bool is_trusted_owner(void* owner, const std::vector<std::wstring>& extra_trusted_sids);

// Does the DACL (a PACL) let anyone but the trusted principals modify the object (or, for a
// directory, add, delete or rename entries)? Unknown ACE types and a NULL DACL count as writable.
[[nodiscard]] bool dacl_grants_untrusted_write(void* dacl, const std::vector<std::wstring>& extra_trusted_sids);

// Reads owner and DACL through a handle that does not follow links. False for a reparse point,
// an untrusted owner or a DACL that grants a non-administrator write access. A non-admin with
// write access may already hold an open handle that keeps that access after any DACL change,
// so such objects can only be moved out of the way, never "fixed" in place.
[[nodiscard]] Result<bool> object_is_admin_controlled(const std::wstring& path,
                                                      const std::vector<std::wstring>& extra_trusted_sids = {});

}  // namespace unmark::fs
