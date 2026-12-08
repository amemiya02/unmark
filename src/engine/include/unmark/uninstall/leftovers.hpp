#pragma once
// Stage 5: runtime leftovers that the install manifest cannot contain because the
// application created them after the install (caches, logs, crash dumps, local databases,
// per-user settings). Candidates under %AppData%, %LocalAppData%, %LocalAppData%Low,
// %ProgramData% and the temp directories, plus per-user / machine registry vendor keys, are
// scored from independent signals. Findings are never deleted without explicit review.

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/error.hpp"
#include "unmark/core/types.hpp"
#include "unmark/track/noise_filter.hpp"

namespace unmark::uninstall {

enum class LeftoverKind : std::uint8_t { file = 1, directory, registry_key };

struct LeftoverFinding {
    std::int64_t id = 0;
    std::wstring path;
    LeftoverKind kind = LeftoverKind::directory;
    Confidence confidence = Confidence::low;
    int score = 0;  // 0..100
    std::vector<std::string> signals;
    std::optional<std::uint64_t> size_bytes;
    FileTime last_write = 0;
};

struct LeftoverQuery {
    InstallSession session;
    std::set<std::wstring> manifest_keys;      // upper-cased paths / key paths already in the manifest
    std::vector<std::wstring> guid_tokens;     // product codes, CLSIDs (any case, with braces)
    std::vector<std::wstring> file_roots;      // empty: defaults for session.user_sid
    std::vector<std::wstring> registry_roots;  // empty: defaults for session.user_sid
};

[[nodiscard]] std::vector<std::wstring> default_leftover_file_roots(const std::wstring& user_sid);
[[nodiscard]] std::vector<std::wstring> default_leftover_registry_roots(const std::wstring& user_sid);
// ProfileImagePath of a user SID (HKLM\...\ProfileList).
[[nodiscard]] std::optional<std::wstring> profile_directory(const std::wstring& user_sid);

[[nodiscard]] Result<std::vector<LeftoverFinding>> scan_leftovers(const LeftoverQuery& query,
                                                                  const track::NoiseFilter& noise);

// Registry keys a leftover removal must never touch: hive roots, the vendor containers
// themselves (HKLM\SOFTWARE, HKU\<sid>\Software, their WOW6432Node), shared trees directly
// below them (Classes, Policies, Microsoft, Windows, Clients, ...) and everything outside a
// Software container (HKLM\SYSTEM, per-user Environment, Control Panel, HKCR, ...).
[[nodiscard]] bool is_protected_registry_key(std::wstring_view key_path);
// True for the shared container names above (case-insensitive), wherever they appear
// directly below a leftover root.
[[nodiscard]] bool is_shared_registry_container(std::wstring_view name);
// Names the scan never reports because many vendors share them (Microsoft, Temp, Google,
// Packages, ...): a finding with such a name directly below a root is refused.
[[nodiscard]] bool is_generic_container_name(std::wstring_view name);

[[nodiscard]] nlohmann::json to_json(const LeftoverFinding& f);
[[nodiscard]] Result<LeftoverFinding> leftover_from_json(const nlohmann::json& j);

}  // namespace unmark::uninstall
