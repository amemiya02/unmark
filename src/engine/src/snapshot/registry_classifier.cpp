#include "unmark/snapshot/registry_classifier.hpp"

#include <windows.h>

#include <array>
#include <cstring>
#include <map>

#include "unmark/core/strings.hpp"
#include "unmark/ipc/protocol.hpp"
#include "unmark/track/token_list.hpp"

namespace unmark::snapshot {

namespace {

using nlohmann::json;

std::vector<std::wstring> upper_segments(std::wstring_view path) {
    std::vector<std::wstring> out;
    for (auto s : str::split(path, L'\\')) {
        out.push_back(str::to_upper(s));
    }
    return out;
}

std::wstring join_segments(std::wstring_view original, std::size_t count) {
    // Prefix of the original path consisting of `count` segments (keeps original casing).
    std::size_t pos = 0;
    for (std::size_t i = 0; i < count; ++i) {
        pos = original.find(L'\\', pos);
        if (pos == std::wstring_view::npos) {
            return std::wstring(original);
        }
        ++pos;
    }
    return std::wstring(original.substr(0, pos == 0 ? 0 : pos - 1));
}

// Index of the first segment equal to `needle` at or after `from`.
std::optional<std::size_t> find_segment(const std::vector<std::wstring>& segs, std::wstring_view needle,
                                        std::size_t from = 0) {
    for (std::size_t i = from; i < segs.size(); ++i) {
        if (segs[i] == needle) {
            return i;
        }
    }
    return std::nullopt;
}

// Index of a contiguous segment sequence.
std::optional<std::size_t> find_sequence(const std::vector<std::wstring>& segs,
                                         std::initializer_list<std::wstring_view> seq) {
    if (seq.size() == 0 || segs.size() < seq.size()) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i + seq.size() <= segs.size(); ++i) {
        std::size_t k = 0;
        for (const auto& s : seq) {
            if (segs[i + k] != s) {
                break;
            }
            ++k;
        }
        if (k == seq.size()) {
            return i;
        }
    }
    return std::nullopt;
}

json value_json(const std::optional<RegistryValueData>& v) {
    if (!v) {
        return nullptr;
    }
    return ipc::registry_value_json(*v);
}

struct Builder {
    std::map<std::pair<SystemArtifactType, std::wstring>, ClassifiedArtifact> items;

    ClassifiedArtifact& get(SystemArtifactType type, const std::wstring& identifier, OpType op,
                            std::optional<std::wstring> value_name = std::nullopt,
                            std::optional<std::wstring> key_path = std::nullopt) {
        auto [it, inserted] = items.try_emplace({type, str::to_upper(identifier)});
        if (inserted) {
            it->second.type = type;
            it->second.identifier = identifier;
            it->second.key_path = key_path.value_or(identifier);
            it->second.value_name = std::move(value_name);
            it->second.op = op;
        } else if (op != OpType::modified && it->second.op == OpType::modified) {
            it->second.op = op;  // a key-level create/delete dominates value modifications
        }
        return it->second;
    }

    // Records a value change inside an artifact's state ("values" map).
    void add_value(ClassifiedArtifact& a, const RegistryChange& c, const std::wstring& relative_name) {
        const auto name = str::to_utf8(relative_name);
        if (c.before) {
            if (!a.before) a.before = json::object();
            (*a.before)["values"][name] = value_json(c.before);
        }
        if (c.after) {
            if (!a.after) a.after = json::object();
            (*a.after)["values"][name] = value_json(c.after);
        }
    }
};

constexpr std::array<std::wstring_view, 22> k_reserved_class_names{
    L"CLSID", L"INTERFACE", L"TYPELIB", L"APPID", L"WOW6432NODE", L"APPLICATIONS", L"SYSTEMFILEASSOCIATIONS",
    L"DIRECTORY", L"FOLDER", L"DRIVE", L"*", L"ALLFILESYSTEMOBJECTS", L"DESKTOPBACKGROUND", L"LOCAL SETTINGS",
    L"MIME", L"INSTALLER", L"PACKAGEDCOM", L"EXTENSIONS", L"PROTOCOLS", L"MEDIA TYPE", L"FILETYPE", L"UNKNOWN",
};

bool is_reserved_class(const std::wstring& upper) {
    for (const auto r : k_reserved_class_names) {
        if (upper == r) {
            return true;
        }
    }
    return false;
}

constexpr std::array<std::wstring_view, 9> k_shellex_containers{
    L"CONTEXTMENUHANDLERS", L"PROPERTYSHEETHANDLERS", L"DRAGDROPHANDLERS", L"COPYHOOKHANDLERS",
    L"COLUMNHANDLERS",      L"ICONHANDLER",           L"PROPERTYHANDLER", L"THUMBNAILPROVIDER", L"PREVIEWHANDLER",
};

}  // namespace

std::optional<std::wstring> value_as_string(const RegistryValueData& v) {
    if (v.type != REG_SZ && v.type != REG_EXPAND_SZ && v.type != REG_LINK) {
        return std::nullopt;
    }
    std::wstring s(reinterpret_cast<const wchar_t*>(v.data.data()), v.data.size() / sizeof(wchar_t));
    while (!s.empty() && s.back() == L'\0') {
        s.pop_back();
    }
    if (const auto nul = s.find(L'\0'); nul != std::wstring::npos) {
        s.resize(nul);
    }
    return s;
}

std::optional<std::uint32_t> value_as_dword(const RegistryValueData& v) {
    if (v.type != REG_DWORD || v.data.size() < 4) {
        return std::nullopt;
    }
    std::uint32_t d = 0;
    std::memcpy(&d, v.data.data(), 4);
    return d;
}

RegistryValueData make_string_value(std::wstring_view text, std::uint32_t type) {
    RegistryValueData v;
    v.type = type;
    const auto* p = reinterpret_cast<const std::byte*>(text.data());
    v.data.assign(p, p + text.size() * sizeof(wchar_t));
    v.data.push_back(std::byte{0});
    v.data.push_back(std::byte{0});
    return v;
}

std::vector<ClassifiedArtifact> classify_registry_changes(std::span<const RegistryChange> changes) {
    Builder b;
    for (const auto& c : changes) {
        const auto segs = upper_segments(c.key_path);
        const bool key_level = c.kind == RegistryArtifactKind::key;
        const std::wstring value_name = c.value_name.value_or(std::wstring{});

        // Uninstall entries: ...\Microsoft\Windows\CurrentVersion\Uninstall\<id>
        if (const auto u = find_sequence(segs, {L"MICROSOFT", L"WINDOWS", L"CURRENTVERSION", L"UNINSTALL"})) {
            const std::size_t id_index = *u + 4;
            if (segs.size() > id_index) {
                const auto entry_path = join_segments(c.key_path, id_index + 1);
                const bool defines_entry = key_level && segs.size() == id_index + 1;
                auto& a = b.get(SystemArtifactType::uninstall_entry, entry_path,
                                defines_entry ? c.op : OpType::modified);
                if (!key_level && segs.size() == id_index + 1) {
                    b.add_value(a, c, value_name);
                }
                continue;
            }
        }

        // Environment variables (machine and per-user).
        const bool machine_env = segs.size() == 6 && segs[0] == L"HKLM" &&
                                 find_sequence(segs, {L"CONTROL", L"SESSION MANAGER", L"ENVIRONMENT"}).has_value();
        const bool user_env = segs.size() == 3 && segs[0] == L"HKU" && segs[2] == L"ENVIRONMENT";
        if ((machine_env || user_env) && !key_level) {
            const std::wstring scope = machine_env ? L"Machine" : L"User(" + std::wstring(str::split(c.key_path, L'\\')[1]) + L")";
            auto& a = b.get(SystemArtifactType::environment_variable, scope + L"\\" + value_name, c.op, value_name,
                            c.key_path);
            auto text = [](const std::optional<RegistryValueData>& v) -> json {
                if (!v) return nullptr;
                const auto s = value_as_string(*v);
                return s ? json(str::to_utf8(*s)) : json(nullptr);
            };
            if (c.before) a.before = json{{"value", text(c.before)}, {"type", ipc::registry_type_name(c.before->type)}};
            if (c.after) a.after = json{{"value", text(c.after)}, {"type", ipc::registry_type_name(c.after->type)}};
            if (track::is_path_list_variable(value_name)) {
                const auto before_s = c.before ? value_as_string(*c.before).value_or(L"") : L"";
                const auto after_s = c.after ? value_as_string(*c.after).value_or(L"") : L"";
                const auto d = track::diff_tokens(track::split_path_list(before_s), track::split_path_list(after_s));
                json added = json::array(), removed = json::array();
                for (const auto& t : d.added) added.push_back(str::to_utf8(t));
                for (const auto& t : d.removed) removed.push_back(str::to_utf8(t));
                if (!a.after) a.after = json::object();
                (*a.after)["tokenList"] = true;
                (*a.after)["addedTokens"] = std::move(added);
                (*a.after)["removedTokens"] = std::move(removed);
            }
            continue;
        }

        // Startup entries: Run / RunOnce / Policies\Explorer\Run values, Winlogon hooks, IFEO.
        if (!key_level) {
            const bool run = find_sequence(segs, {L"MICROSOFT", L"WINDOWS", L"CURRENTVERSION", L"RUN"}).has_value() &&
                             segs.back() == L"RUN";
            const bool run_once = segs.back() == L"RUNONCE" &&
                                  find_sequence(segs, {L"WINDOWS", L"CURRENTVERSION", L"RUNONCE"}).has_value();
            const bool policy_run = find_sequence(segs, {L"POLICIES", L"EXPLORER", L"RUN"}).has_value() &&
                                    segs.back() == L"RUN";
            const auto upper_value = str::to_upper(value_name);
            const bool winlogon = segs.back() == L"WINLOGON" &&
                                  (upper_value == L"SHELL" || upper_value == L"USERINIT" || upper_value == L"TASKMAN");
            const bool ifeo = segs.size() >= 2 && segs[segs.size() - 2] == L"IMAGE FILE EXECUTION OPTIONS" &&
                              upper_value == L"DEBUGGER";
            if (run || run_once || policy_run || winlogon || ifeo) {
                auto& a = b.get(SystemArtifactType::startup_entry, c.key_path + L"\\" + value_name, c.op, value_name,
                                c.key_path);
                if (c.before) a.before = json{{"value", value_json(c.before)}};
                if (c.after) a.after = json{{"value", value_json(c.after)}};
                continue;
            }
        }

        // Fonts: ...\Windows NT\CurrentVersion\Fonts values.
        if (!key_level && segs.back() == L"FONTS" &&
            find_sequence(segs, {L"MICROSOFT", L"WINDOWS NT", L"CURRENTVERSION", L"FONTS"}).has_value()) {
            auto& a = b.get(SystemArtifactType::font, c.key_path + L"\\" + value_name, c.op, value_name, c.key_path);
            if (c.before) a.before = json{{"file", value_json(c.before)}};
            if (c.after) a.after = json{{"file", value_json(c.after)}};
            continue;
        }

        // Shell extension registrations outside Classes.
        if (const auto e = find_sequence(segs, {L"EXPLORER", L"SHELLICONOVERLAYIDENTIFIERS"});
            e && segs.size() > *e + 2) {
            b.get(SystemArtifactType::shell_extension, join_segments(c.key_path, *e + 3),
                  key_level && segs.size() == *e + 3 ? c.op : OpType::modified);
            continue;
        }
        if (const auto e = find_sequence(segs, {L"EXPLORER", L"BROWSER HELPER OBJECTS"}); e && segs.size() > *e + 2) {
            b.get(SystemArtifactType::shell_extension, join_segments(c.key_path, *e + 3),
                  key_level && segs.size() == *e + 3 ? c.op : OpType::modified);
            continue;
        }
        if (!key_level && segs.back() == L"APPROVED" && segs.size() >= 2 && segs[segs.size() - 2] == L"SHELL EXTENSIONS") {
            auto& a = b.get(SystemArtifactType::shell_extension, c.key_path + L"\\" + value_name, c.op, value_name,
                            c.key_path);
            if (c.after) a.after = json{{"value", value_json(c.after)}};
            if (c.before) a.before = json{{"value", value_json(c.before)}};
            continue;
        }

        // Everything below lives under a Classes root.
        const auto classes = find_segment(segs, L"CLASSES");
        if (!classes) {
            continue;
        }
        std::size_t base = *classes + 1;
        if (segs.size() > base && segs[base] == L"WOW6432NODE") {
            ++base;  // Classes\Wow6432Node\CLSID\...
        }
        if (segs.size() <= base) {
            continue;
        }
        const auto& first = segs[base];

        // COM classes: Classes\CLSID\{guid}
        if (first == L"CLSID" && segs.size() > base + 1) {
            const auto class_path = join_segments(c.key_path, base + 2);
            auto& a = b.get(SystemArtifactType::com_class, class_path,
                            key_level && segs.size() == base + 2 ? c.op : OpType::modified);
            if (!key_level && segs.size() == base + 3 &&
                (segs[base + 2] == L"INPROCSERVER32" || segs[base + 2] == L"LOCALSERVER32" ||
                 segs[base + 2] == L"PROGID") &&
                value_name.empty()) {
                b.add_value(a, c, std::wstring(str::split(c.key_path, L'\\').back()));
            }
            continue;
        }

        // Shell extension handlers: Classes\<type>\shellex\<container>\<name>
        if (const auto sx = find_segment(segs, L"SHELLEX", base); sx && segs.size() > *sx + 1) {
            bool handler_container = false;
            for (const auto k : k_shellex_containers) {
                if (segs[*sx + 1] == k) {
                    handler_container = true;
                    break;
                }
            }
            const std::size_t depth = handler_container ? *sx + 3 : *sx + 2;
            if (segs.size() >= depth) {
                b.get(SystemArtifactType::shell_extension, join_segments(c.key_path, depth),
                      key_level && segs.size() == depth ? c.op : OpType::modified);
                continue;
            }
        }
        // Static verbs on shared types: Classes\(*|Directory|Folder|Drive|...)\shell\<verb>
        if ((first == L"*" || first == L"DIRECTORY" || first == L"FOLDER" || first == L"DRIVE" ||
             first == L"ALLFILESYSTEMOBJECTS" || first == L"DESKTOPBACKGROUND") &&
            segs.size() > base + 2 && segs[base + 1] == L"SHELL") {
            b.get(SystemArtifactType::shell_extension, join_segments(c.key_path, base + 3),
                  key_level && segs.size() == base + 3 ? c.op : OpType::modified);
            continue;
        }
        if (first == L"DIRECTORY" && segs.size() > base + 3 && segs[base + 1] == L"BACKGROUND" &&
            segs[base + 2] == L"SHELL") {
            b.get(SystemArtifactType::shell_extension, join_segments(c.key_path, base + 4),
                  key_level && segs.size() == base + 4 ? c.op : OpType::modified);
            continue;
        }

        // File associations: Classes\.ext
        if (!first.empty() && first.front() == L'.') {
            const auto assoc_path = join_segments(c.key_path, base + 1);
            if (key_level && segs.size() == base + 1) {
                b.get(SystemArtifactType::file_association, assoc_path, c.op);
            } else if (!key_level && segs.size() == base + 1 && value_name.empty()) {
                auto& a = b.get(SystemArtifactType::file_association, assoc_path, OpType::modified);
                b.add_value(a, c, L"(default)");
            } else if (segs.size() == base + 2 && segs[base + 1] == L"OPENWITHPROGIDS" && !key_level) {
                auto& a = b.get(SystemArtifactType::file_association, assoc_path, OpType::modified);
                b.add_value(a, c, L"OpenWithProgids\\" + value_name);
            }
            continue;
        }

        // ProgIDs: Classes\<ProgID> (direct children that are not reserved containers).
        if (!is_reserved_class(first) && first.front() != L'{' && key_level && segs.size() == base + 1) {
            b.get(SystemArtifactType::prog_id, join_segments(c.key_path, base + 1), c.op);
        }
    }

    std::vector<ClassifiedArtifact> out;
    out.reserve(b.items.size());
    for (auto& [k, v] : b.items) {
        out.push_back(std::move(v));
    }
    return out;
}

std::vector<UninstallEntryInfo> extract_uninstall_entries(std::span<const RegistryChange> changes) {
    std::map<std::wstring, UninstallEntryInfo> entries;
    for (const auto& c : changes) {
        if (c.kind != RegistryArtifactKind::value || !c.after || !c.value_name) {
            continue;
        }
        const auto segs = upper_segments(c.key_path);
        const auto u = find_sequence(segs, {L"MICROSOFT", L"WINDOWS", L"CURRENTVERSION", L"UNINSTALL"});
        if (!u || segs.size() != *u + 5) {
            continue;
        }
        auto& e = entries[str::to_upper(c.key_path)];
        e.key_path = c.key_path;
        const auto name = str::to_upper(*c.value_name);
        const auto text = value_as_string(*c.after);
        const auto number = value_as_dword(*c.after);
        if (name == L"DISPLAYNAME" && text) e.display_name = *text;
        else if (name == L"DISPLAYVERSION" && text) e.display_version = *text;
        else if (name == L"PUBLISHER" && text) e.publisher = *text;
        else if (name == L"INSTALLLOCATION" && text) e.install_location = *text;
        else if (name == L"UNINSTALLSTRING" && text) e.uninstall_string = *text;
        else if (name == L"QUIETUNINSTALLSTRING" && text) e.quiet_uninstall_string = *text;
        else if (name == L"WINDOWSINSTALLER" && number) e.windows_installer = *number != 0;
        else if (name == L"SYSTEMCOMPONENT" && number) e.system_component = *number != 0;
    }
    std::vector<UninstallEntryInfo> out;
    for (auto& [k, e] : entries) {
        const auto id = str::split(e.key_path, L'\\').back();
        if (e.windows_installer && id.size() == 38 && id.front() == L'{' && id.back() == L'}') {
            e.msi_product_code = std::wstring(id);
        }
        out.push_back(std::move(e));
    }
    return out;
}

}  // namespace unmark::snapshot
