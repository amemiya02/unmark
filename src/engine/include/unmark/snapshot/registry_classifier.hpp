#pragma once
// Derives semantic system artifacts from raw registry changes: uninstall entries,
// environment variables (with token-level diffs for PATH-like variables), COM classes,
// ProgIDs, file associations, shell extensions, startup entries and fonts.
// The registry artifacts remain the unit of removal/restoration; classified artifacts give
// the uninstaller and the UI the semantics (e.g. PATH token removal, explorer restart for
// shell extensions, RemoveFontResource for fonts).

#include <optional>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/types.hpp"
#include "unmark/snapshot/registry_snapshot.hpp"

namespace unmark::snapshot {

struct ClassifiedArtifact {
    SystemArtifactType type = SystemArtifactType::uninstall_entry;
    std::wstring identifier;   // unique per type (usually the defining key or key\value path)
    // The registry object that defines the artifact, for exact-level evidence lookups.
    std::wstring key_path;
    std::optional<std::wstring> value_name;  // set for value-defined artifacts (Run, Fonts, ...)
    OpType op = OpType::created;
    std::optional<nlohmann::json> before;
    std::optional<nlohmann::json> after;
};

[[nodiscard]] std::vector<ClassifiedArtifact> classify_registry_changes(std::span<const RegistryChange> changes);

// Uninstall-entry facts extracted from a registry diff (for session metadata).
struct UninstallEntryInfo {
    std::wstring key_path;
    std::wstring display_name;
    std::wstring display_version;
    std::wstring publisher;
    std::wstring install_location;
    std::wstring uninstall_string;
    std::wstring quiet_uninstall_string;
    std::wstring msi_product_code;   // set when WindowsInstaller=1 and the key name is a GUID
    bool windows_installer = false;
    bool system_component = false;
};
[[nodiscard]] std::vector<UninstallEntryInfo> extract_uninstall_entries(std::span<const RegistryChange> changes);

// REG_SZ / REG_EXPAND_SZ / REG_LINK payload as text (trailing NULs removed).
[[nodiscard]] std::optional<std::wstring> value_as_string(const RegistryValueData& v);
[[nodiscard]] std::optional<std::uint32_t> value_as_dword(const RegistryValueData& v);
[[nodiscard]] RegistryValueData make_string_value(std::wstring_view text, std::uint32_t type);

}  // namespace unmark::snapshot
