#include "unmark/etw/event_parser.hpp"

#include <windows.h>
#include <evntcons.h>
#include <tdh.h>

#include <cstring>

#pragma comment(lib, "tdh.lib")

namespace unmark::etw {

// {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} Microsoft-Windows-Kernel-Process
const GUID ProviderIds::kernel_process = {0x22FB2CD6, 0x0E7B, 0x422B, {0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}};
// {EDD08927-9CC4-4E65-B970-C2560FB5C289} Microsoft-Windows-Kernel-File
const GUID ProviderIds::kernel_file = {0xEDD08927, 0x9CC4, 0x4E65, {0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}};
// {70EB4F03-C1DE-4F73-A051-33D13D5413BD} Microsoft-Windows-Kernel-Registry
const GUID ProviderIds::kernel_registry = {0x70EB4F03, 0xC1DE, 0x4F73, {0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD}};

namespace {

std::wstring ansi_to_wide(std::string_view s) {
    if (s.empty()) {
        return {};
    }
    const int n = ::MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::size_t scalar_size(std::uint16_t in_type, std::size_t pointer_size) {
    switch (static_cast<InType>(in_type)) {
        case InType::int8:
        case InType::uint8: return 1;
        case InType::int16:
        case InType::uint16: return 2;
        case InType::int32:
        case InType::uint32:
        case InType::hexint32:
        case InType::boolean: return 4;
        case InType::int64:
        case InType::uint64:
        case InType::hexint64:
        case InType::filetime: return 8;
        case InType::pointer: return pointer_size;
        case InType::guid:
        case InType::systemtime: return 16;
        default: break;
    }
    if (in_type == 11) return 4;  // TDH_INTYPE_FLOAT
    if (in_type == 12) return 8;  // TDH_INTYPE_DOUBLE
    return 0;
}

std::uint64_t read_number(const std::byte* p, std::size_t n) {
    std::uint64_t v = 0;
    std::memcpy(&v, p, std::min<std::size_t>(n, sizeof(v)));
    return v;
}

}  // namespace

std::vector<std::pair<std::wstring_view, DecodedValue>> decode_properties(const EventSchema& schema,
                                                                           std::span<const std::byte> data,
                                                                           std::size_t pointer_size) {
    std::vector<std::pair<std::wstring_view, DecodedValue>> out;
    out.reserve(schema.properties.size());
    std::size_t off = 0;
    for (const auto& prop : schema.properties) {
        if (prop.unsupported) {
            break;
        }
        const std::size_t remaining = data.size() - off;
        DecodedValue v;
        std::size_t consumed = 0;
        std::size_t explicit_len = prop.fixed_length;
        if (prop.length_from_property >= 0) {
            const auto idx = static_cast<std::size_t>(prop.length_from_property);
            if (idx >= out.size()) {
                break;
            }
            explicit_len = static_cast<std::size_t>(out[idx].second.number);
        }
        const auto type = static_cast<InType>(prop.in_type);
        if (type == InType::unicode_string) {
            const auto* chars = reinterpret_cast<const wchar_t*>(data.data() + off);
            const std::size_t max_chars = remaining / sizeof(wchar_t);
            std::size_t n = 0;
            if (explicit_len > 0) {
                if (explicit_len > max_chars) break;
                n = explicit_len;
                consumed = n * sizeof(wchar_t);
            } else {
                while (n < max_chars && chars[n] != L'\0') ++n;
                if (n == max_chars) {
                    consumed = n * sizeof(wchar_t);  // unterminated tail: take what is there
                } else {
                    consumed = (n + 1) * sizeof(wchar_t);
                }
            }
            v.text.assign(chars, n);
            while (!v.text.empty() && v.text.back() == L'\0') v.text.pop_back();
            v.is_text = true;
        } else if (type == InType::ansi_string) {
            const auto* chars = reinterpret_cast<const char*>(data.data() + off);
            std::size_t n = 0;
            if (explicit_len > 0) {
                if (explicit_len > remaining) break;
                n = explicit_len;
                consumed = n;
            } else {
                while (n < remaining && chars[n] != '\0') ++n;
                consumed = n == remaining ? n : n + 1;
            }
            v.text = ansi_to_wide(std::string_view(chars, n));
            v.is_text = true;
        } else if (type == InType::sid) {
            if (remaining < 8) break;
            const auto sub_count = static_cast<std::size_t>(data[off + 1]);
            consumed = 8 + 4 * sub_count;
            if (consumed > remaining) break;
        } else if (type == InType::binary) {
            if (explicit_len == 0 || explicit_len > remaining) break;
            consumed = explicit_len;
        } else {
            const std::size_t n = scalar_size(prop.in_type, pointer_size);
            if (n == 0 || n > remaining) break;
            v.number = read_number(data.data() + off, n);
            consumed = n;
        }
        off += consumed;
        out.emplace_back(prop.name, std::move(v));
    }
    return out;
}

const DecodedValue* find_property(const std::vector<std::pair<std::wstring_view, DecodedValue>>& props,
                                  std::wstring_view name) {
    for (const auto& [n, v] : props) {
        if (n == name) {
            return &v;
        }
    }
    return nullptr;
}

const EventSchema* SchemaCache::get(const EVENT_RECORD* record) {
    std::uint64_t g[2];
    std::memcpy(g, &record->EventHeader.ProviderId, sizeof(g));
    const Key key{g[0], g[1], record->EventHeader.EventDescriptor.Id, record->EventHeader.EventDescriptor.Version};
    std::scoped_lock lock(mutex_);
    if (const auto it = cache_.find(key); it != cache_.end()) {
        return it->second ? &*it->second : nullptr;
    }
    ULONG size = 0;
    ULONG status = ::TdhGetEventInformation(const_cast<EVENT_RECORD*>(record), 0, nullptr, nullptr, &size);
    if (status != ERROR_INSUFFICIENT_BUFFER) {
        cache_.emplace(key, std::nullopt);
        return nullptr;
    }
    std::vector<std::byte> buffer(size);
    auto* info = reinterpret_cast<TRACE_EVENT_INFO*>(buffer.data());
    status = ::TdhGetEventInformation(const_cast<EVENT_RECORD*>(record), 0, nullptr, info, &size);
    if (status != ERROR_SUCCESS) {
        cache_.emplace(key, std::nullopt);
        return nullptr;
    }
    EventSchema schema;
    for (ULONG i = 0; i < info->TopLevelPropertyCount; ++i) {
        const auto& p = info->EventPropertyInfoArray[i];
        PropertyDef def;
        def.name = reinterpret_cast<const wchar_t*>(buffer.data() + p.NameOffset);
        if ((p.Flags & PropertyStruct) != 0 || (p.Flags & PropertyParamCount) != 0 || p.count > 1) {
            def.unsupported = true;
        } else {
            def.in_type = p.nonStructType.InType;
            if ((p.Flags & PropertyParamLength) != 0) {
                def.length_from_property = static_cast<std::int32_t>(p.lengthPropertyIndex);
            } else {
                def.fixed_length = p.length;
            }
        }
        schema.properties.push_back(std::move(def));
        if (schema.properties.back().unsupported) {
            break;
        }
    }
    const auto [it, inserted] = cache_.emplace(key, std::move(schema));
    return &*it->second;
}

std::size_t SchemaCache::size() const {
    std::scoped_lock lock(mutex_);
    return cache_.size();
}

EtwEvent translate_record(const EVENT_RECORD* r, SchemaCache& cache) {
    EtwEvent e;
    const auto& h = r->EventHeader;
    e.pid = h.ProcessId;
    e.tid = h.ThreadId;
    e.timestamp = h.TimeStamp.QuadPart;
    const auto id = h.EventDescriptor.Id;
    const GUID& provider = h.ProviderId;

    EventKind kind = EventKind::unknown;
    if (IsEqualGUID(provider, ProviderIds::kernel_process)) {
        kind = id == 1 ? EventKind::process_start : id == 2 ? EventKind::process_stop : EventKind::unknown;
    } else if (IsEqualGUID(provider, ProviderIds::kernel_file)) {
        switch (id) {
            case 12:
            case 30: kind = EventKind::file_create; break;
            case 16: kind = EventKind::file_write; break;
            case 26: kind = EventKind::file_delete; break;
            case 27: kind = EventKind::file_rename; break;
            case 28: kind = EventKind::file_link; break;
            default: break;
        }
    } else if (IsEqualGUID(provider, ProviderIds::kernel_registry)) {
        switch (id) {
            case 1: kind = EventKind::registry_create_key; break;
            case 3: kind = EventKind::registry_delete_key; break;
            case 5: kind = EventKind::registry_set_value; break;
            case 6: kind = EventKind::registry_delete_value; break;
            default: break;
        }
    }
    if (kind == EventKind::unknown) {
        return e;
    }
    const EventSchema* schema = cache.get(r);
    if (schema == nullptr) {
        return e;
    }
    const std::size_t ptr = (h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0 ? 4 : 8;
    const auto props = decode_properties(
        *schema, std::span<const std::byte>(static_cast<const std::byte*>(r->UserData), r->UserDataLength), ptr);
    auto num = [&](std::wstring_view n) -> std::uint64_t {
        const auto* v = find_property(props, n);
        return v != nullptr ? v->number : 0;
    };
    auto text = [&](std::wstring_view n) -> std::wstring {
        const auto* v = find_property(props, n);
        return v != nullptr ? v->text : std::wstring{};
    };

    e.kind = kind;
    switch (kind) {
        case EventKind::process_start:
            e.process_id = static_cast<std::uint32_t>(num(L"ProcessID"));
            e.parent_pid = static_cast<std::uint32_t>(num(L"ParentProcessID"));
            e.image = text(L"ImageName");
            break;
        case EventKind::process_stop:
            e.process_id = static_cast<std::uint32_t>(num(L"ProcessID"));
            e.exit_code = static_cast<std::uint32_t>(num(L"ExitCode"));
            break;
        case EventKind::file_create:
            e.file_object = num(L"FileObject");
            e.path = text(L"FileName");
            e.create_disposition = static_cast<std::uint32_t>(num(L"CreateOptions") >> 24);
            if (id == 30) {
                e.create_disposition = k_file_create;
            }
            break;
        case EventKind::file_write:
            e.file_object = num(L"FileObject");
            break;
        case EventKind::file_delete:
        case EventKind::file_rename:
        case EventKind::file_link:
            e.file_object = num(L"FileObject");
            e.path = text(L"FilePath");
            break;
        case EventKind::registry_create_key: {
            e.key_object = num(L"KeyObject");
            e.status = static_cast<std::uint32_t>(num(L"Status"));
            // REG_CREATED_NEW_KEY (1) vs REG_OPENED_EXISTING_KEY (2); 0 when not reported.
            e.create_disposition = static_cast<std::uint32_t>(num(L"Disposition"));
            const auto base = text(L"BaseName");
            const auto relative = text(L"RelativeName");
            if (relative.starts_with(L"\\REGISTRY\\") || relative.starts_with(L"\\Registry\\") || base.empty()) {
                e.key_name = relative;
            } else {
                e.key_name = base + (base.ends_with(L"\\") ? L"" : L"\\") + relative;
            }
            break;
        }
        case EventKind::registry_delete_key:
            e.key_object = num(L"KeyObject");
            e.status = static_cast<std::uint32_t>(num(L"Status"));
            e.key_name = text(L"KeyName");
            break;
        case EventKind::registry_set_value:
        case EventKind::registry_delete_value:
            e.key_object = num(L"KeyObject");
            e.status = static_cast<std::uint32_t>(num(L"Status"));
            e.key_name = text(L"KeyName");
            e.value_name = text(L"ValueName");
            break;
        default: break;
    }
    return e;
}

}  // namespace unmark::etw
