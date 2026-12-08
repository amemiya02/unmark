#include "unmark/reconcile/attribution.hpp"

#include <algorithm>
#include <array>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/snapshot/registry_classifier.hpp"
#include "unmark/uninstall/shared_components.hpp"

namespace unmark::reconcile {

namespace {

constexpr wchar_t k_value_separator = L'\x1F';

std::wstring key_index(std::wstring_view key_path) { return regpath::key(regpath::normalize(key_path)); }

std::wstring value_index(std::wstring_view key_path, std::wstring_view value_name) {
    std::wstring k = key_index(key_path);
    k.push_back(k_value_separator);
    k += str::to_upper(value_name);
    return k;
}

constexpr std::array<std::wstring_view, 40> k_stop_words{
    L"the",     L"and",      L"for",     L"inc",      L"ltd",       L"llc",     L"gmbh",     L"corp",
    L"corporation", L"company", L"software", L"setup", L"installer", L"install", L"windows",  L"microsoft",
    L"x64",     L"x86",      L"amd64",   L"arm64",    L"win32",     L"win64",   L"version",  L"update",
    L"edition", L"free",     L"pro",     L"professional", L"app",   L"application", L"tools", L"tool",
    L"bit",     L"64bit",    L"32bit",   L"program",  L"files",     L"data",
};

constexpr std::array<std::wstring_view, 12> k_shared_leaf_names{
    L"PROGRAMS", L"COMMON FILES", L"MICROSOFT", L"TEMP",    L"DESKTOP",   L"DOCUMENTS",
    L"DOWNLOADS", L"APPDATA",     L"ROAMING",   L"LOCAL",   L"LOCALLOW",  L"START MENU",
};

bool is_stop_word(const std::wstring& t) {
    return std::find(k_stop_words.begin(), k_stop_words.end(), t) != k_stop_words.end() ||
           std::all_of(t.begin(), t.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
}

// `key` itself or one of its ancestors is in `roots`.
bool under_any(const std::wstring& key, const std::vector<std::wstring>& roots) {
    return std::any_of(roots.begin(), roots.end(),
                       [&](const std::wstring& r) { return !r.empty() && path::is_under(key, r, true); });
}

bool under_any(const std::wstring& key, const std::set<std::wstring>& roots) {
    std::wstring_view cur = key;
    while (!cur.empty()) {
        if (roots.contains(std::wstring(cur))) {
            return true;
        }
        cur = path::parent(cur);
    }
    return false;
}

// True when one of the tokens appears as (a prefix of) a path segment.
bool token_match(std::wstring_view path_like, const std::vector<std::wstring>& tokens) {
    if (tokens.empty()) {
        return false;
    }
    for (const auto& s : str::name_tokens(path_like, 3)) {
        for (const auto& t : tokens) {
            if (s == t || (t.size() >= 5 && s.starts_with(t))) {
                return true;
            }
        }
    }
    return false;
}

enum class Correlation { none, weak, strong };

Decision decide(const std::optional<Evidence>& evidence, Correlation corr, const CorrelationContext& ctx) {
    Decision d;
    if (evidence) {
        d.pid = evidence->pids.empty() ? std::nullopt : std::optional<std::uint32_t>(evidence->pids.front());
    }
    if (evidence && evidence->tracked) {
        d.attribution = Attribution::process;
        if (!evidence->other) {
            d.confidence = Confidence::high;
            d.reason = "written by the installer process tree";
            return d;
        }
        // Another program wrote the same object during the window.
        d.confidence = Confidence::medium;
        d.excluded = corr != Correlation::strong;
        d.reason = "written by the installer and by " + str::to_utf8(evidence->other_image);
        return d;
    }
    if (evidence && evidence->broker) {
        d.attribution = Attribution::broker;
        if (corr == Correlation::strong && !evidence->other) {
            d.confidence = Confidence::high;
            d.reason = "written by a system broker inside the product's footprint";
            return d;
        }
        d.confidence = corr == Correlation::weak ? Confidence::medium : Confidence::low;
        d.excluded = true;
        d.reason = "written by a system broker, not correlated with the product";
        return d;
    }
    if (evidence && evidence->other) {
        d.attribution = Attribution::unattributed;
        d.confidence = Confidence::low;
        d.excluded = true;
        d.reason = "written by an unrelated process: " + str::to_utf8(evidence->other_image);
        return d;
    }
    switch (corr) {
        case Correlation::strong:
            d.attribution = Attribution::correlated;
            d.confidence = ctx.etw_active ? Confidence::medium : Confidence::high;
            d.excluded = false;
            d.reason = "inside the product's install footprint";
            return d;
        case Correlation::weak:
            d.attribution = Attribution::correlated;
            d.confidence = Confidence::low;
            d.excluded = true;
            d.reason = "matches the product name only";
            return d;
        case Correlation::none: break;
    }
    d.attribution = Attribution::unattributed;
    d.confidence = Confidence::low;
    d.excluded = true;
    d.reason = !ctx.etw_active ? "changed during the install window (no process tracing)"
               : ctx.etw_lossy ? "changed during the install window (trace lost events)"
                               : "changed during the install window by an untraced mechanism";
    return d;
}

Correlation path_correlation(std::wstring_view display_path, const CorrelationContext& ctx) {
    const auto key = path::key(display_path);
    if (under_any(key, ctx.location_keys) || under_any(key, ctx.created_dirs)) {
        return Correlation::strong;
    }
    return token_match(display_path, ctx.tokens) ? Correlation::weak : Correlation::none;
}

}  // namespace

// ---- AttributionIndex ----------------------------------------------------------------------

void AttributionIndex::record(std::map<std::wstring, Evidence>& m, std::wstring key, std::uint32_t pid, Role role,
                              FileTime ts, std::wstring_view image) {
    auto it = m.find(key);
    if (it == m.end()) {
        if (files_.size() + registry_.size() >= k_max_entries) {
            ++dropped_;  // counted: the session is then treated as lossy
            return;
        }
        it = m.emplace(std::move(key), Evidence{}).first;
    }
    Evidence& e = it->second;
    e.tracked = e.tracked || role == Role::tracked;
    e.broker = e.broker || role == Role::broker;
    if (role == Role::other && !e.other) {
        e.other = true;
        e.other_image.assign(image.empty() ? std::wstring_view(L"<unknown>") : path::filename(image));
    }
    if (pid != 0 && e.pids.size() < k_max_pids && std::find(e.pids.begin(), e.pids.end(), pid) == e.pids.end()) {
        if (role == Role::tracked) {
            e.pids.insert(e.pids.begin(), pid);
        } else {
            e.pids.push_back(pid);
        }
    }
    if (ts != 0) {
        e.first = e.first == 0 ? ts : std::min(e.first, ts);
        e.last = std::max(e.last, ts);
    }
    ++e.events;
}

void AttributionIndex::record_file(std::wstring_view p, std::uint32_t pid, Role role, FileTime ts,
                                   std::wstring_view image) {
    std::scoped_lock lock(mutex_);
    record(files_, path::key(p), pid, role, ts, image);
}

void AttributionIndex::record_registry(std::wstring_view key_path, const std::wstring* value_name, std::uint32_t pid,
                                       Role role, FileTime ts, std::wstring_view image) {
    std::scoped_lock lock(mutex_);
    if (value_name != nullptr) {
        record(registry_, value_index(key_path, *value_name), pid, role, ts, image);
    } else {
        record(registry_, key_index(key_path), pid, role, ts, image);
    }
}

void AttributionIndex::alias_file(std::wstring_view from, std::wstring_view to) {
    std::scoped_lock lock(mutex_);
    const auto src = files_.find(path::key(from));
    if (src == files_.end()) {
        return;
    }
    const Evidence copy = src->second;
    auto [it, inserted] = files_.try_emplace(path::key(to), copy);
    if (!inserted) {
        Evidence& e = it->second;
        e.tracked = e.tracked || copy.tracked;
        e.broker = e.broker || copy.broker;
        if (copy.other && !e.other) {
            e.other = true;
            e.other_image = copy.other_image;
        }
        for (const auto pid : copy.pids) {
            if (e.pids.size() < k_max_pids && std::find(e.pids.begin(), e.pids.end(), pid) == e.pids.end()) {
                e.pids.push_back(pid);
            }
        }
    }
}

std::optional<Evidence> AttributionIndex::file(std::wstring_view display_path) const {
    std::scoped_lock lock(mutex_);
    const auto it = files_.find(path::key(display_path));
    return it == files_.end() ? std::nullopt : std::optional<Evidence>(it->second);
}

std::optional<Evidence> AttributionIndex::registry_value(std::wstring_view key_path, std::wstring_view value_name) const {
    std::scoped_lock lock(mutex_);
    const auto it = registry_.find(value_index(key_path, value_name));
    return it == registry_.end() ? std::nullopt : std::optional<Evidence>(it->second);
}

std::optional<Evidence> AttributionIndex::registry_key(std::wstring_view key_path) const {
    std::scoped_lock lock(mutex_);
    const auto it = registry_.find(key_index(key_path));
    return it == registry_.end() ? std::nullopt : std::optional<Evidence>(it->second);
}

std::size_t AttributionIndex::size() const {
    std::scoped_lock lock(mutex_);
    return files_.size() + registry_.size();
}

std::uint64_t AttributionIndex::dropped() const {
    std::scoped_lock lock(mutex_);
    return dropped_;
}

// ---- correlation ---------------------------------------------------------------------------

void CorrelationContext::add_name_tokens(std::wstring_view name) {
    for (auto& t : str::name_tokens(name, 4)) {
        if (!is_stop_word(t) && std::find(tokens.begin(), tokens.end(), t) == tokens.end()) {
            tokens.push_back(std::move(t));
        }
    }
}

bool CorrelationContext::add_location(std::wstring_view p) {
    auto k = path::normalized_key(p);
    if (k.empty() || !path::is_absolute(k) || path::is_drive_root(k) || uninstall::is_protected_directory(k)) {
        return false;
    }
    const auto depth = std::count(k.begin(), k.end(), L'\\');
    if (depth < 2) {
        return false;
    }
    // Shared containers are never a product location (Common Files, ...\Programs, AppData).
    const std::wstring leaf(path::filename(k));
    if (std::find(k_shared_leaf_names.begin(), k_shared_leaf_names.end(), leaf) != k_shared_leaf_names.end()) {
        return false;
    }
    if (std::find(location_keys.begin(), location_keys.end(), k) == location_keys.end()) {
        location_keys.push_back(std::move(k));
    }
    return true;
}

std::wstring executable_from_command(std::wstring_view cmd) {
    cmd = str::trim(cmd);
    if (cmd.empty()) {
        return {};
    }
    if (cmd.front() == L'"') {
        const auto close = cmd.find(L'"', 1);
        return std::wstring(cmd.substr(1, close == std::wstring_view::npos ? std::wstring_view::npos : close - 1));
    }
    // Unquoted: take the prefix ending in a known executable extension. Without one the
    // value is usually a plain path (possibly containing spaces), so keep all of it.
    const auto upper = str::to_upper(cmd);
    for (const auto ext : {L".EXE", L".DLL", L".SYS", L".OCX", L".CPL", L".SCR", L".COM", L".BAT", L".CMD", L".PS1"}) {
        const auto pos = upper.find(ext);
        if (pos != std::wstring::npos) {
            return std::wstring(cmd.substr(0, pos + std::wcslen(ext)));
        }
    }
    return std::wstring(cmd);
}

std::vector<std::wstring> referenced_paths(const nlohmann::json& state) {
    std::vector<std::wstring> out;
    auto add = [&](const std::string& raw) {
        if (raw.empty()) return;
        auto exe = executable_from_command(path::expand_environment(str::to_wide(raw)));
        if (str::istarts_with(exe, L"\\??\\")) exe.erase(0, 4);
        if (path::is_absolute(exe)) {
            out.push_back(path::normalize(exe));
        }
    };
    if (!state.is_object()) {
        return out;
    }
    for (const char* k : {"binaryPath", "applicationName", "ExecutablePath", "CommandLineTemplate"}) {
        if (state.contains(k) && state[k].is_string()) {
            add(state[k].get<std::string>());
        }
    }
    if (state.contains("actions") && state["actions"].is_array()) {
        for (const auto& a : state["actions"]) {
            if (a.is_object() && a.contains("path") && a["path"].is_string()) {
                add(a["path"].get<std::string>());
            }
        }
    }
    if (state.contains("values") && state["values"].is_object()) {
        for (const auto& [name, v] : state["values"].items()) {
            if (v.is_object() && v.contains("display") && v["display"].is_string()) {
                add(v["display"].get<std::string>());
            }
        }
    }
    if (state.contains("value") && state["value"].is_object() && state["value"].contains("display") &&
        state["value"]["display"].is_string()) {
        add(state["value"]["display"].get<std::string>());
    }
    if (state.contains("value") && state["value"].is_string()) {
        add(state["value"].get<std::string>());
    }
    return out;
}

Decision decide_file(const std::optional<Evidence>& evidence, std::wstring_view display_path,
                     const CorrelationContext& ctx) {
    return decide(evidence, path_correlation(display_path, ctx), ctx);
}

Decision decide_registry(const std::optional<Evidence>& evidence, std::wstring_view key_path,
                         const std::optional<RegistryValueData>& data, const CorrelationContext& ctx) {
    Correlation corr = Correlation::none;
    if (data) {
        if (const auto text = snapshot::value_as_string(*data)) {
            const auto exe = executable_from_command(path::expand_environment(*text));
            if (path::is_absolute(exe)) {
                const auto k = path::normalized_key(exe);
                if (under_any(k, ctx.location_keys) || under_any(k, ctx.created_dirs) ||
                    ctx.created_file_keys.contains(k)) {
                    corr = Correlation::strong;
                }
            }
        }
    }
    if (corr == Correlation::none && token_match(key_path, ctx.tokens)) {
        corr = Correlation::weak;
    }
    return decide(evidence, corr, ctx);
}

Decision decide_system(SystemArtifactType type, std::wstring_view identifier, const nlohmann::json& state,
                       const std::optional<Evidence>& evidence, const CorrelationContext& ctx) {
    (void)type;
    Correlation corr = Correlation::none;
    for (const auto& p : referenced_paths(state)) {
        const auto k = path::key(p);
        if (ctx.created_file_keys.contains(k) || under_any(k, ctx.location_keys) || under_any(k, ctx.created_dirs)) {
            corr = Correlation::strong;
            break;
        }
    }
    if (corr == Correlation::none) {
        const auto text = state.is_object() ? state.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace)
                                            : std::string{};
        if (token_match(identifier, ctx.tokens) || token_match(str::to_wide(text), ctx.tokens)) {
            corr = Correlation::weak;
        }
    }
    return decide(evidence, corr, ctx);
}

}  // namespace unmark::reconcile
