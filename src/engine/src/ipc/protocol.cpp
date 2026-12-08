#include "unmark/ipc/protocol.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <format>

#include "unmark/core/strings.hpp"
#include "unmark/persist/repositories.hpp"

namespace unmark::ipc {

bool is_privileged_method(std::string_view m) noexcept {
    // Allow-list of read-only methods: anything not listed (including methods added later)
    // is privileged by default.
    static constexpr std::array<std::string_view, 10> k_unprivileged{
        method::system_ping,      method::system_status,  method::events_subscribe, method::sessions_list,
        method::sessions_get,     method::sessions_artifacts, method::uninstall_status, method::quarantine_list,
        method::audit_query,      method::locks_query,
    };
    for (const auto p : k_unprivileged) {
        if (p == m) {
            return false;
        }
    }
    return true;
}

// ---- ParamReader -------------------------------------------------------------------------

namespace {
std::unexpected<Error> invalid(std::string_view key, std::string_view what) {
    return std::unexpected(Error::make(Errc::invalid_argument, std::format("params.{}: {}", key, what)));
}
}  // namespace

const Json* ParamReader::member(std::string_view key) const {
    if (!params_.is_object()) {
        return nullptr;  // accessors reject non-object params via check_shape()
    }
    const auto it = params_.find(key);
    if (it == params_.end() || it->is_null()) {
        return nullptr;
    }
    return &*it;
}

Status ParamReader::check_shape() const {
    if (!params_.is_object() && !params_.is_null()) {
        return fail(Errc::invalid_argument, "params must be an object");
    }
    return {};
}

Status ParamReader::require_object() const {
    if (!params_.is_object()) {
        return fail(Errc::invalid_argument, "params must be an object");
    }
    return {};
}

Status ParamReader::allow_only(std::initializer_list<std::string_view> keys) const {
    UM_TRY(require_object());
    for (const auto& [k, v] : params_.items()) {
        bool known = false;
        for (const auto allowed : keys) {
            if (k == allowed) {
                known = true;
                break;
            }
        }
        if (!known) {
            return invalid(k, "unknown member");
        }
    }
    return {};
}

Result<std::int64_t> ParamReader::required_int(std::string_view key) const {
    UM_TRY_ASSIGN(const auto v, optional_int(key));
    if (!v) {
        return invalid(key, "required");
    }
    return *v;
}

Result<std::optional<std::int64_t>> ParamReader::optional_int(std::string_view key) const {
    UM_TRY(check_shape());
    const Json* m = member(key);
    if (m == nullptr) {
        return std::optional<std::int64_t>{};
    }
    if (!m->is_number_integer()) {
        return invalid(key, "expected integer");
    }
    if (m->is_number_unsigned() && m->get<std::uint64_t>() > static_cast<std::uint64_t>(INT64_MAX)) {
        return invalid(key, "integer out of range");
    }
    return std::optional<std::int64_t>(m->get<std::int64_t>());
}

Result<std::int64_t> ParamReader::int_or(std::string_view key, std::int64_t fallback, std::int64_t min,
                                         std::int64_t max) const {
    UM_TRY_ASSIGN(const auto v, optional_int(key));
    const auto value = v.value_or(fallback);
    if (value < min || value > max) {
        return invalid(key, std::format("must be between {} and {}", min, max));
    }
    return value;
}

Result<bool> ParamReader::bool_or(std::string_view key, bool fallback) const {
    UM_TRY(check_shape());
    const Json* m = member(key);
    if (m == nullptr) {
        return fallback;
    }
    if (!m->is_boolean()) {
        return invalid(key, "expected boolean");
    }
    return m->get<bool>();
}

Result<std::string> ParamReader::required_string(std::string_view key, std::size_t max_len) const {
    UM_TRY_ASSIGN(auto v, optional_string(key, max_len));
    if (!v) {
        return invalid(key, "required");
    }
    return std::move(*v);
}

Result<std::optional<std::string>> ParamReader::optional_string(std::string_view key, std::size_t max_len) const {
    UM_TRY(check_shape());
    const Json* m = member(key);
    if (m == nullptr) {
        return std::optional<std::string>{};
    }
    if (!m->is_string()) {
        return invalid(key, "expected string");
    }
    auto s = m->get<std::string>();
    if (s.size() > max_len) {
        return invalid(key, std::format("longer than {} bytes", max_len));
    }
    if (s.find('\0') != std::string::npos) {
        return invalid(key, "embedded NUL characters are not allowed");
    }
    return std::optional<std::string>(std::move(s));
}

Result<std::vector<std::int64_t>> ParamReader::int_array(std::string_view key, bool required,
                                                         std::size_t max_items) const {
    UM_TRY(check_shape());
    const Json* m = member(key);
    if (m == nullptr) {
        if (required) {
            return invalid(key, "required");
        }
        return std::vector<std::int64_t>{};
    }
    if (!m->is_array()) {
        return invalid(key, "expected array of integers");
    }
    if (m->size() > max_items) {
        return invalid(key, std::format("more than {} items", max_items));
    }
    std::vector<std::int64_t> out;
    out.reserve(m->size());
    for (const auto& e : *m) {
        if (!e.is_number_integer() ||
            (e.is_number_unsigned() && e.get<std::uint64_t>() > static_cast<std::uint64_t>(INT64_MAX))) {
            return invalid(key, "expected array of integers");
        }
        out.push_back(e.get<std::int64_t>());
    }
    return out;
}

Result<std::vector<std::string>> ParamReader::string_array(std::string_view key, bool required,
                                                           std::size_t max_items) const {
    UM_TRY(check_shape());
    const Json* m = member(key);
    if (m == nullptr) {
        if (required) {
            return invalid(key, "required");
        }
        return std::vector<std::string>{};
    }
    if (!m->is_array()) {
        return invalid(key, "expected array of strings");
    }
    if (m->size() > max_items) {
        return invalid(key, std::format("more than {} items", max_items));
    }
    std::vector<std::string> out;
    out.reserve(m->size());
    for (const auto& e : *m) {
        if (!e.is_string()) {
            return invalid(key, "expected array of strings");
        }
        auto s = e.get<std::string>();
        if (s.size() > 32768) {
            return invalid(key, "item longer than 32768 bytes");
        }
        if (s.find('\0') != std::string::npos) {
            return invalid(key, "embedded NUL characters are not allowed");
        }
        out.push_back(std::move(s));
    }
    return out;
}

Result<std::optional<Json>> ParamReader::optional_object(std::string_view key) const {
    UM_TRY(check_shape());
    const Json* m = member(key);
    if (m == nullptr) {
        return std::optional<Json>{};
    }
    if (!m->is_object()) {
        return invalid(key, "expected object");
    }
    return std::optional<Json>(*m);
}

// ---- serializers ---------------------------------------------------------------------------

namespace {

Json opt_time(const std::optional<FileTime>& t) { return t ? Json(to_iso8601(*t)) : Json(nullptr); }

Json utf8(const std::wstring& s) { return str::to_utf8(s); }

Json stored_json(const std::optional<std::string>& text) {
    if (!text || text->empty()) {
        return nullptr;
    }
    auto parsed = Json::parse(*text, nullptr, false);
    return parsed.is_discarded() ? Json(*text) : parsed;
}

}  // namespace

Json provenance_json(const ArtifactProvenance& p) {
    Json j = {
        {"attribution", enum_name(p.attribution)},
        {"confidence", enum_name(p.confidence)},
        {"excluded", p.excluded},
        {"firstSeen", p.first_seen != 0 ? Json(to_iso8601(p.first_seen)) : Json(nullptr)},
        {"lastSeen", p.last_seen != 0 ? Json(to_iso8601(p.last_seen)) : Json(nullptr)},
    };
    j["pid"] = p.pid ? Json(*p.pid) : Json(nullptr);
    j["exclusionReason"] = p.exclusion_reason.empty() ? Json(nullptr) : Json(p.exclusion_reason);
    return j;
}

Json to_json(const db::ArtifactCounts& c) {
    return {{"files", c.files},          {"directories", c.directories}, {"registryKeys", c.registry_keys},
            {"registryValues", c.registry_values}, {"system", c.system}, {"excluded", c.excluded},
            {"processes", c.processes}};
}

Json session_summary_json(const InstallSession& s, const db::ArtifactCounts* counts) {
    Json j = {
        {"sessionId", s.id},
        {"uuid", s.uuid},
        {"displayName", utf8(s.display_name)},
        {"productName", utf8(s.product_name)},
        {"publisher", utf8(s.publisher)},
        {"productVersion", utf8(s.product_version)},
        {"installLocation", utf8(s.install_location)},
        {"state", enum_name(s.state)},
        {"startedAt", to_iso8601(s.started_at)},
        {"endedAt", opt_time(s.ended_at)},
    };
    if (counts != nullptr) {
        j["counts"] = to_json(*counts);
    }
    return j;
}

Json session_detail_json(const InstallSession& s, const db::ArtifactCounts* counts,
                         const std::vector<SessionProcess>& processes) {
    Json j = session_summary_json(s, counts);
    j["msiProductCode"] = utf8(s.msi_product_code);
    j["uninstallString"] = utf8(s.uninstall_string);
    j["quietUninstallString"] = utf8(s.quiet_uninstall_string);
    j["uninstallKeyPath"] = utf8(s.uninstall_key_path);
    j["installerPath"] = utf8(s.installer_path);
    j["installerSha256"] = s.installer_sha256;
    j["userSid"] = utf8(s.user_sid);
    j["etwEventsLost"] = s.etw_events_lost;
    j["etwBuffersLost"] = s.etw_buffers_lost;
    j["errorMessage"] = s.error_message;
    j["stats"] = s.stats_json.empty() ? Json::object() : stored_json(s.stats_json);
    Json procs = Json::array();
    for (const auto& p : processes) {
        procs.push_back(to_json(p));
    }
    j["processes"] = std::move(procs);
    return j;
}

Json to_json(const FileArtifact& a) {
    Json j = {
        {"id", a.id},
        {"path", utf8(a.path)},
        {"op", enum_name(a.op)},
        {"isDirectory", a.is_directory},
        {"isReparsePoint", a.is_reparse_point},
        {"quarantined", a.quarantine_path.has_value()},
        {"provenance", provenance_json(a.provenance)},
    };
    j["stream"] = a.stream_name.empty() ? Json(nullptr) : utf8(a.stream_name);
    j["sha256"] = a.post_install_sha256 ? Json(*a.post_install_sha256) : Json(nullptr);
    j["size"] = a.post_install_size ? Json(*a.post_install_size) : Json(nullptr);
    j["mtime"] = opt_time(a.post_install_mtime);
    j["attributes"] = a.file_attributes ? Json(*a.file_attributes) : Json(nullptr);
    j["reparseTag"] = a.reparse_tag ? Json(*a.reparse_tag) : Json(nullptr);
    j["reparseTarget"] = a.reparse_target ? utf8(*a.reparse_target) : Json(nullptr);
    j["hardLinkCount"] = a.hard_link_count ? Json(*a.hard_link_count) : Json(nullptr);
    j["renamedFrom"] = a.renamed_from ? utf8(*a.renamed_from) : Json(nullptr);
    j["renamedOriginModified"] = a.renamed_origin_modified;
    return j;
}

std::string_view registry_type_name(std::uint32_t type) noexcept {
    switch (type) {
        case REG_NONE: return "REG_NONE";
        case REG_SZ: return "REG_SZ";
        case REG_EXPAND_SZ: return "REG_EXPAND_SZ";
        case REG_BINARY: return "REG_BINARY";
        case REG_DWORD: return "REG_DWORD";
        case REG_DWORD_BIG_ENDIAN: return "REG_DWORD_BIG_ENDIAN";
        case REG_LINK: return "REG_LINK";
        case REG_MULTI_SZ: return "REG_MULTI_SZ";
        case REG_RESOURCE_LIST: return "REG_RESOURCE_LIST";
        case REG_FULL_RESOURCE_DESCRIPTOR: return "REG_FULL_RESOURCE_DESCRIPTOR";
        case REG_RESOURCE_REQUIREMENTS_LIST: return "REG_RESOURCE_REQUIREMENTS_LIST";
        case REG_QWORD: return "REG_QWORD";
        default: return "REG_UNKNOWN";
    }
}

Json registry_value_json(const RegistryValueData& v) {
    Json j = {
        {"type", registry_type_name(v.type)},
        {"typeId", v.type},
        {"size", v.data.size()},
        {"data", str::base64_encode(v.data)},
    };
    auto wide_view = [&]() -> std::wstring_view {
        return {reinterpret_cast<const wchar_t*>(v.data.data()), v.data.size() / sizeof(wchar_t)};
    };
    switch (v.type) {
        case REG_SZ:
        case REG_EXPAND_SZ:
        case REG_LINK: {
            auto w = wide_view();
            if (const auto nul = w.find(L'\0'); nul != std::wstring_view::npos) {
                w = w.substr(0, nul);
            }
            j["display"] = str::to_utf8(w);
            break;
        }
        case REG_MULTI_SZ: {
            Json items = Json::array();
            std::string joined;
            for (const auto& item : str::split_multi_sz(wide_view())) {
                items.push_back(str::to_utf8(item));
                if (!joined.empty()) {
                    joined += " | ";
                }
                joined += str::to_utf8(item);
            }
            j["items"] = std::move(items);
            j["display"] = joined;
            break;
        }
        case REG_DWORD:
            if (v.data.size() >= 4) {
                std::uint32_t d = 0;
                std::memcpy(&d, v.data.data(), 4);
                j["display"] = std::format("0x{:08x} ({})", d, d);
                j["number"] = d;
                break;
            }
            [[fallthrough]];
        case REG_QWORD:
            if (v.type == REG_QWORD && v.data.size() >= 8) {
                std::uint64_t q = 0;
                std::memcpy(&q, v.data.data(), 8);
                j["display"] = std::format("0x{:016x} ({})", q, q);
                j["number"] = q;
                break;
            }
            [[fallthrough]];
        default: {
            const auto shown = std::min<std::size_t>(v.data.size(), 64);
            std::string hex = str::hex_encode(std::span<const std::byte>(v.data.data(), shown));
            if (shown < v.data.size()) {
                hex += "...";
            }
            j["display"] = hex;
            break;
        }
    }
    return j;
}

Json to_json(const RegistryArtifact& a) {
    Json j = {
        {"id", a.id},
        {"hive", utf8(a.hive)},
        {"subkey", utf8(a.subkey)},
        {"path", utf8(a.full_key_path())},
        {"kind", enum_name(a.kind)},
        {"view", a.wow64_view},
        {"op", enum_name(a.op)},
        {"provenance", provenance_json(a.provenance)},
    };
    j["valueName"] = a.value_name ? utf8(*a.value_name) : Json(nullptr);
    j["before"] = a.before ? registry_value_json(*a.before) : Json(nullptr);
    j["after"] = a.after ? registry_value_json(*a.after) : Json(nullptr);
    return j;
}

Json to_json(const SystemArtifact& a) {
    return {
        {"id", a.id},
        {"type", enum_name(a.type)},
        {"identifier", utf8(a.identifier)},
        {"op", enum_name(a.op)},
        {"before", stored_json(a.before_json)},
        {"after", stored_json(a.after_json)},
        {"provenance", provenance_json(a.provenance)},
    };
}

Json to_json(const SessionProcess& p) {
    Json j = {
        {"pid", p.pid},
        {"imagePath", utf8(p.image_path)},
        {"commandLine", utf8(p.command_line)},
        {"startedAt", to_iso8601(p.started_at)},
        {"endedAt", opt_time(p.ended_at)},
        {"isRoot", p.is_root},
        {"isBroker", p.is_broker},
    };
    j["parentPid"] = p.parent_pid ? Json(*p.parent_pid) : Json(nullptr);
    j["exitCode"] = p.exit_code ? Json(*p.exit_code) : Json(nullptr);
    return j;
}

Json to_json(const db::AuditEntry& e) {
    Json j = {
        {"id", e.id},
        {"ts", to_iso8601(e.ts)},
        {"actorSid", e.actor_sid},
        {"action", e.action},
        {"target", e.target},
        {"outcome", enum_name(e.outcome)},
        {"detail", stored_json(e.detail_json)},
        {"rowHash", e.row_hash},
    };
    j["sessionId"] = e.session_id ? Json(*e.session_id) : Json(nullptr);
    j["runId"] = e.run_id ? Json(*e.run_id) : Json(nullptr);
    j["stage"] = e.stage ? Json(*e.stage) : Json(nullptr);
    return j;
}

}  // namespace unmark::ipc
