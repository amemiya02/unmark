#pragma once
// Rule-based exclusion filter for operating system background noise (Defender, Windows
// Update / TiWorker, Prefetch, paging files, browser caches, Explorer shell bags, ...).
//
// Rules are JSON documents (see src/engine/config/default_noise_rules.json):
//   { "version": 1, "rules": [ { "id": "...", "scope": "file|registry|process",
//       "action": "exclude|include", "pattern": "{SystemRoot}\\Prefetch\\**",
//       "description": "...", "enabled": true } ] }
// `include` rules win over `exclude` rules so administrators can carve exceptions.
// Patterns may reference macros which are expanded when the filter is built:
//   {SystemRoot} {SystemDrive} {ProgramData} {ProgramFiles} {ProgramFilesX86}
//   {Users} (profiles directory, e.g. C:\Users) {UserProfile} = {Users}\*
// Registry patterns use canonical roots (HKLM\..., HKU\<sid>\...); "HKCU\" is rewritten to
// "HKU\*\" so a rule applies to every user hive.

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/core/enum_names.hpp"
#include "unmark/track/glob.hpp"

namespace unmark::track {

enum class RuleScope : std::uint8_t { file = 1, registry = 2, process = 3 };
enum class RuleAction : std::uint8_t { exclude = 1, include = 2 };

struct NoiseRule {
    std::string id;
    std::string description;
    RuleScope scope = RuleScope::file;
    RuleAction action = RuleAction::exclude;
    std::wstring pattern;   // as configured (before macro expansion)
    bool enabled = true;
};

// Macro name (without braces, case-insensitive) -> replacement (no trailing separator).
using MacroMap = std::map<std::wstring, std::wstring, std::less<>>;

// Values for the current machine (SHGetKnownFolderPath / environment).
[[nodiscard]] MacroMap system_macros();

struct NoiseVerdict {
    bool excluded = false;
    std::string rule_id;    // rule that decided the verdict (empty if none matched)
};

class NoiseFilter {
public:
    NoiseFilter() = default;

    [[nodiscard]] static Result<NoiseFilter> from_json(std::string_view json, const MacroMap& macros);
    // The embedded default rule set.
    [[nodiscard]] static Result<NoiseFilter> with_defaults(const MacroMap& macros);

    // Adds the rules of another JSON document (e.g. an administrator override file).
    [[nodiscard]] Status merge_json(std::string_view json);
    void add_rule(NoiseRule rule);

    [[nodiscard]] NoiseVerdict evaluate_file(std::wstring_view display_path) const;
    // `key_path` is a canonical registry key path; `value_name` is matched as
    // "<key_path>\<value_name>" when supplied so rules can target single values.
    [[nodiscard]] NoiseVerdict evaluate_registry(std::wstring_view key_path,
                                                 const std::wstring* value_name = nullptr) const;
    // Image path or bare image name of a process ("MsMpEng.exe").
    [[nodiscard]] NoiseVerdict evaluate_process(std::wstring_view image_path) const;

    // True when every possible key below (and including) `key_path` is excluded: an exclude
    // rule of the form "<prefix>\**" matches the key and no include rule can reach into the
    // subtree. Snapshots use this to skip reading known-noise subtrees entirely.
    [[nodiscard]] bool excludes_registry_subtree(std::wstring_view key_path) const;

    [[nodiscard]] std::size_t rule_count() const noexcept { return compiled_.size(); }
    [[nodiscard]] const std::vector<NoiseRule>& rules() const noexcept { return rules_; }

private:
    struct Compiled {
        std::size_t rule_index;
        RuleScope scope;
        RuleAction action;
        GlobPattern glob;
    };

    [[nodiscard]] NoiseVerdict evaluate_key(RuleScope scope, std::wstring_view subject_key) const;
    [[nodiscard]] std::vector<std::wstring> expand(const NoiseRule& rule) const;

    MacroMap macros_;
    std::vector<NoiseRule> rules_;
    std::vector<Compiled> compiled_;
};

}  // namespace unmark::track

namespace unmark {
template <>
struct EnumNames<track::RuleScope> {
    static constexpr std::array entries{
        std::pair{track::RuleScope::file, std::string_view{"file"}},
        std::pair{track::RuleScope::registry, std::string_view{"registry"}},
        std::pair{track::RuleScope::process, std::string_view{"process"}},
    };
};
template <>
struct EnumNames<track::RuleAction> {
    static constexpr std::array entries{
        std::pair{track::RuleAction::exclude, std::string_view{"exclude"}},
        std::pair{track::RuleAction::include, std::string_view{"include"}},
    };
};
}  // namespace unmark
