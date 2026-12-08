#include "unmark/track/noise_filter.hpp"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <format>
#include <set>

#include <nlohmann/json.hpp>

#include "unmark/core/embedded.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace unmark::track {

namespace {

constexpr std::size_t k_max_wildcards_per_pattern = 12;
constexpr std::string_view k_default_rules_file = "default_noise_rules.json";

std::wstring known_folder(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    std::wstring out;
    if (SUCCEEDED(::SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &raw)) && raw != nullptr) {
        out = path::normalize(raw);
    }
    ::CoTaskMemFree(raw);
    return out;
}

std::size_t wildcard_count(std::wstring_view p) {
    std::size_t n = 0;
    for (const wchar_t c : p) {
        if (c == L'*' || c == L'?') {
            ++n;
        }
    }
    return n;
}

}  // namespace

MacroMap system_macros() {
    MacroMap m;
    const auto windows = known_folder(FOLDERID_Windows);
    m[L"SystemRoot"] = windows;
    m[L"SystemDrive"] = windows.size() >= 2 ? windows.substr(0, 2) : L"C:";
    m[L"ProgramData"] = known_folder(FOLDERID_ProgramData);
    m[L"ProgramFiles"] = known_folder(FOLDERID_ProgramFiles);
    m[L"ProgramFilesX86"] = known_folder(FOLDERID_ProgramFilesX86);
    const auto users = known_folder(FOLDERID_UserProfiles);
    m[L"Users"] = users;
    m[L"UserProfile"] = users + L"\\*";
    return m;
}

std::vector<std::wstring> NoiseFilter::expand(const NoiseRule& rule) const {
    // 1) macros
    std::wstring out;
    const std::wstring& p = rule.pattern;
    for (std::size_t i = 0; i < p.size();) {
        if (p[i] == L'{') {
            const auto close = p.find(L'}', i);
            if (close != std::wstring::npos) {
                const std::wstring name = p.substr(i + 1, close - i - 1);
                const MacroMap::const_iterator it = std::find_if(macros_.begin(), macros_.end(), [&](const auto& kv) {
                    return str::iequals(kv.first, name);
                });
                if (it != macros_.end()) {
                    out += it->second;
                    i = close + 1;
                    continue;
                }
                return {};  // unknown macro: caller reports
            }
        }
        out.push_back(p[i]);
        ++i;
    }

    if (rule.scope != RuleScope::registry) {
        return {out};
    }

    // 2) registry roots: canonicalize, HKCU -> every user hive, HKCR -> machine + users.
    const auto normalized = regpath::normalize(out);
    const auto parts = regpath::split_root(normalized);
    const std::wstring tail = parts.subkey.empty() ? std::wstring{} : L"\\" + parts.subkey;
    if (parts.root == L"HKCU") {
        return {L"HKU\\*" + tail};
    }
    if (parts.root == L"HKCR") {
        return {L"HKLM\\SOFTWARE\\Classes" + tail, L"HKU\\*\\Software\\Classes" + tail};
    }
    return {normalized};
}

Result<NoiseFilter> NoiseFilter::from_json(std::string_view json, const MacroMap& macros) {
    NoiseFilter filter;
    filter.macros_ = macros;
    UM_TRY(filter.merge_json(json));
    return filter;
}

Result<NoiseFilter> NoiseFilter::with_defaults(const MacroMap& macros) {
    const auto file = embed::find(resources::config::files(), k_default_rules_file);
    if (!file) {
        return fail(Errc::not_found, "embedded default noise rules are missing");
    }
    return from_json(file->view(), macros);
}

Status NoiseFilter::merge_json(std::string_view json) {
    const auto doc = nlohmann::json::parse(json, nullptr, /*allow_exceptions=*/false, /*ignore_comments=*/true);
    if (doc.is_discarded() || !doc.is_object()) {
        return fail(Errc::parse_error, "noise rules: document is not a JSON object");
    }
    if (!doc.contains("version") || !doc["version"].is_number_integer() || doc["version"].get<int>() != 1) {
        return fail(Errc::parse_error, "noise rules: unsupported or missing \"version\" (expected 1)");
    }
    if (!doc.contains("rules") || !doc["rules"].is_array()) {
        return fail(Errc::parse_error, "noise rules: \"rules\" must be an array");
    }

    std::set<std::string> ids_in_doc;
    std::vector<NoiseRule> parsed;
    std::size_t index = 0;
    for (const auto& r : doc["rules"]) {
        const auto where = std::format("noise rules: rules[{}]", index++);
        if (!r.is_object()) {
            return fail(Errc::parse_error, where + " is not an object");
        }
        auto get_string = [&](const char* key, bool required, std::string& out) -> Status {
            if (!r.contains(key)) {
                if (required) {
                    return fail(Errc::parse_error, std::format("{}.{} is required", where, key));
                }
                return {};
            }
            if (!r[key].is_string()) {
                return fail(Errc::parse_error, std::format("{}.{} must be a string", where, key));
            }
            out = r[key].get<std::string>();
            return {};
        };
        NoiseRule rule;
        std::string scope, action = "exclude", pattern;
        UM_TRY(get_string("id", true, rule.id));
        UM_TRY(get_string("scope", true, scope));
        UM_TRY(get_string("action", false, action));
        UM_TRY(get_string("pattern", true, pattern));
        UM_TRY(get_string("description", false, rule.description));
        if (r.contains("enabled")) {
            if (!r["enabled"].is_boolean()) {
                return fail(Errc::parse_error, where + ".enabled must be a boolean");
            }
            rule.enabled = r["enabled"].get<bool>();
        }
        if (rule.id.empty()) {
            return fail(Errc::parse_error, where + ".id must not be empty");
        }
        if (!ids_in_doc.insert(rule.id).second) {
            return fail(Errc::parse_error, std::format("{}: duplicate rule id '{}'", where, rule.id));
        }
        const auto s = enum_parse<RuleScope>(scope);
        const auto a = enum_parse<RuleAction>(action);
        if (!s) {
            return fail(Errc::parse_error, std::format("{}.scope '{}' is invalid", where, scope));
        }
        if (!a) {
            return fail(Errc::parse_error, std::format("{}.action '{}' is invalid", where, action));
        }
        rule.scope = *s;
        rule.action = *a;
        rule.pattern = str::to_wide(pattern);
        if (rule.pattern.empty()) {
            return fail(Errc::parse_error, where + ".pattern must not be empty");
        }
        if (wildcard_count(rule.pattern) > k_max_wildcards_per_pattern) {
            return fail(Errc::parse_error, std::format("{}.pattern has too many wildcards", where));
        }
        if (expand(rule).empty()) {
            return fail(Errc::parse_error, std::format("{}.pattern references an unknown macro", where));
        }
        parsed.push_back(std::move(rule));
    }

    for (auto& rule : parsed) {
        add_rule(std::move(rule));
    }
    return {};
}

void NoiseFilter::add_rule(NoiseRule rule) {
    // A rule with an existing id replaces it (administrator overrides).
    const auto existing = std::find_if(rules_.begin(), rules_.end(), [&](const NoiseRule& r) { return r.id == rule.id; });
    std::size_t index = 0;
    if (existing != rules_.end()) {
        index = static_cast<std::size_t>(existing - rules_.begin());
        *existing = std::move(rule);
        std::erase_if(compiled_, [&](const Compiled& c) { return c.rule_index == index; });
    } else {
        index = rules_.size();
        rules_.push_back(std::move(rule));
    }
    const NoiseRule& r = rules_[index];
    if (!r.enabled) {
        return;
    }
    for (auto& pattern : expand(r)) {
        compiled_.push_back(Compiled{index, r.scope, r.action, GlobPattern(pattern)});
    }
}

NoiseVerdict NoiseFilter::evaluate_key(RuleScope scope, std::wstring_view subject_key) const {
    const Compiled* exclude_hit = nullptr;
    for (const auto& c : compiled_) {
        if (c.scope != scope || !c.glob.matches_key(subject_key)) {
            continue;
        }
        if (c.action == RuleAction::include) {
            return {false, rules_[c.rule_index].id};
        }
        if (exclude_hit == nullptr) {
            exclude_hit = &c;
        }
    }
    if (exclude_hit != nullptr) {
        return {true, rules_[exclude_hit->rule_index].id};
    }
    return {};
}

NoiseVerdict NoiseFilter::evaluate_file(std::wstring_view display_path) const {
    return evaluate_key(RuleScope::file, path::key(display_path));
}

NoiseVerdict NoiseFilter::evaluate_registry(std::wstring_view key_path, const std::wstring* value_name) const {
    const auto key = regpath::key(key_path);
    if (value_name == nullptr) {
        return evaluate_key(RuleScope::registry, key);
    }
    const auto value_subject = key + L"\\" + str::to_upper(*value_name);
    const auto by_value = evaluate_key(RuleScope::registry, value_subject);
    const auto by_key = evaluate_key(RuleScope::registry, key);
    // Explicit includes on either subject win; otherwise any exclusion applies.
    if (!by_value.excluded && !by_value.rule_id.empty()) {
        return by_value;
    }
    if (!by_key.excluded && !by_key.rule_id.empty()) {
        return by_key;
    }
    if (by_value.excluded) {
        return by_value;
    }
    return by_key;
}

bool NoiseFilter::excludes_registry_subtree(std::wstring_view key_path) const {
    const auto key = regpath::key(key_path);
    bool excluded = false;
    for (const auto& c : compiled_) {
        if (c.scope != RuleScope::registry) {
            continue;
        }
        const auto& prefix = c.glob.literal_prefix();
        if (c.action == RuleAction::include) {
            // An include rule whose literal part overlaps the subtree might match below it.
            const bool overlaps = prefix.empty() || std::wstring_view(key).starts_with(prefix) ||
                                  std::wstring_view(prefix).starts_with(key);
            if (overlaps) {
                return false;
            }
            continue;
        }
        if (!excluded && c.glob.pattern().ends_with(L"\\**") && c.glob.matches_key(key)) {
            excluded = true;
        }
    }
    return excluded;
}

NoiseVerdict NoiseFilter::evaluate_process(std::wstring_view image_path) const {
    const auto full = str::to_upper(image_path);
    const auto name = std::wstring(path::filename(full));
    const Compiled* exclude_hit = nullptr;
    for (const auto& c : compiled_) {
        if (c.scope != RuleScope::process) {
            continue;
        }
        const bool by_name = c.glob.pattern().find_first_of(L"\\/") == std::wstring::npos;
        if (!c.glob.matches_key(by_name ? std::wstring_view(name) : std::wstring_view(full))) {
            continue;
        }
        if (c.action == RuleAction::include) {
            return {false, rules_[c.rule_index].id};
        }
        if (exclude_hit == nullptr) {
            exclude_hit = &c;
        }
    }
    if (exclude_hit != nullptr) {
        return {true, rules_[exclude_hit->rule_index].id};
    }
    return {};
}

}  // namespace unmark::track
