#pragma once
// Shared-component and protected-path safety checks.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace unmark::uninstall {

// Reference count from HKLM\...\CurrentVersion\SharedDLLs (64-bit and WOW6432Node).
[[nodiscard]] std::optional<std::uint32_t> shared_dll_refcount(std::wstring_view file_path);

// VC++ / UCRT runtimes, .NET, DirectX, WinSxS, Common Files\Microsoft Shared, ...: files the
// uninstaller must never delete even if this install placed (a copy of) them.
[[nodiscard]] bool is_shared_runtime_path(std::wstring_view file_path);

// Directories that must never be deleted themselves (Windows, Program Files, Users, the
// profile roots, ProgramData, ...), whatever the manifest says.
[[nodiscard]] bool is_protected_directory(std::wstring_view dir_path);

}  // namespace unmark::uninstall
