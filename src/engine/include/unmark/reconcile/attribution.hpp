#pragma once
// Attribution: who changed an artifact during the install window.
//
// The snapshot/USN delta is the ground truth for WHAT changed. ETW evidence recorded in the
// AttributionIndex tells WHO changed it (tracked installer process, system broker, other
// process). Correlation signals decide broker and evidence-less cases. Nothing observed in
// the delta is dropped: changes that cannot be attributed are persisted as excluded rows.
//
// Policy (an artifact is "included" only when deleting it is the expected outcome):
//   tracked writer only                         -> process / high    / included
//   tracked writer + an unrelated writer        -> process / medium  / included if strongly correlated
//   broker writer + strong correlation          -> broker  / high    / included
//   broker writer + weak or no correlation      -> broker  / medium|low / excluded
//   unrelated writer only                       -> unattributed / low / excluded
//   no evidence + strong correlation            -> correlated / medium (high without tracing) / included
//   no evidence + weak correlation              -> correlated / low  / excluded
//   no evidence                                 -> unattributed / low / excluded
// Strong correlation: inside a validated install location, inside a directory the tracked
// tree created, or (system artifacts) referencing a binary this session created.
// Weak correlation: product / publisher name tokens only.

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/time.hpp"
#include "unmark/core/types.hpp"

namespace unmark::reconcile {

enum class Role : std::uint8_t { tracked = 1, broker, other };

struct Evidence {
    bool tracked = false;
    bool broker = false;
    bool other = false;
    std::vector<std::uint32_t> pids;   // distinct, bounded; tracked writers first
    std::wstring other_image;          // first non-tracked, non-broker writer
    FileTime first = 0;
    FileTime last = 0;
    std::uint32_t events = 0;
};

class AttributionIndex {
public:
    static constexpr std::size_t k_max_entries = 2'000'000;
    static constexpr std::size_t k_max_pids = 8;

    // `path` must be a normalized DOS path; `key_path` a canonical registry path.
    void record_file(std::wstring_view path, std::uint32_t pid, Role role, FileTime ts, std::wstring_view image = {});
    // value_name == nullptr: key-level operation; L"" is the default value.
    void record_registry(std::wstring_view key_path, const std::wstring* value_name, std::uint32_t pid, Role role,
                         FileTime ts, std::wstring_view image = {});
    // Copies the evidence of `from` to `to` (rename destinations: the provider reports the
    // source path only).
    void alias_file(std::wstring_view from, std::wstring_view to);

    [[nodiscard]] std::optional<Evidence> file(std::wstring_view display_path) const;
    // Exact level only: value evidence for values, key evidence for keys (no fallback).
    [[nodiscard]] std::optional<Evidence> registry_value(std::wstring_view key_path, std::wstring_view value_name) const;
    [[nodiscard]] std::optional<Evidence> registry_key(std::wstring_view key_path) const;

    [[nodiscard]] std::size_t size() const;
    [[nodiscard]] std::uint64_t dropped() const;

private:
    void record(std::map<std::wstring, Evidence>& m, std::wstring key, std::uint32_t pid, Role role, FileTime ts,
                std::wstring_view image);

    mutable std::mutex mutex_;
    std::map<std::wstring, Evidence> files_;
    std::map<std::wstring, Evidence> registry_;  // "KEY" and "KEY\x1F" + "VALUE"
    std::uint64_t dropped_ = 0;
};

struct CorrelationContext {
    std::vector<std::wstring> location_keys;      // upper-cased validated install locations
    std::set<std::wstring> created_dirs;          // upper-cased dirs created by the tracked tree
    std::vector<std::wstring> tokens;             // lowercase product / publisher tokens
    std::set<std::wstring> created_file_keys;     // upper-cased objects created in this session
    bool etw_active = false;
    bool etw_lossy = false;                       // events/buffers lost or evidence dropped

    // Builds tokens from names, removing generic words ("setup", "inc", "x64", ...).
    void add_name_tokens(std::wstring_view name);
    // Accepts a location unless it is a protected/shared folder (Program Files, Common Files,
    // a profile root, ...). Returns whether it was accepted.
    bool add_location(std::wstring_view path);
};

struct Decision {
    Attribution attribution = Attribution::unattributed;
    Confidence confidence = Confidence::low;
    bool excluded = false;
    std::string reason;
    std::optional<std::uint32_t> pid;
};

[[nodiscard]] Decision decide_file(const std::optional<Evidence>& evidence, std::wstring_view display_path,
                                   const CorrelationContext& ctx);
[[nodiscard]] Decision decide_registry(const std::optional<Evidence>& evidence, std::wstring_view key_path,
                                       const std::optional<RegistryValueData>& data, const CorrelationContext& ctx);
// System artifacts are attributed through the binaries they reference and the evidence of
// the registry/file object that defines them.
[[nodiscard]] Decision decide_system(SystemArtifactType type, std::wstring_view identifier,
                                     const nlohmann::json& state, const std::optional<Evidence>& evidence,
                                     const CorrelationContext& ctx);

// Paths referenced by a system artifact state (service binary, task actions, firewall
// application, COM servers, ...), normalized. Quotes and arguments are stripped.
[[nodiscard]] std::vector<std::wstring> referenced_paths(const nlohmann::json& state);
// Extracts the executable path from a command line ("\"C:\\x\\a.exe\" /S" -> C:\x\a.exe).
[[nodiscard]] std::wstring executable_from_command(std::wstring_view command_line);

}  // namespace unmark::reconcile
