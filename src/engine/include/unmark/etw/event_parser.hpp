#pragma once
// Fast ETW user-data parsing: the TDH schema of each (provider, id, version) is fetched once
// and cached as a flat property list; events are then decoded by walking UserData directly.
// Properties after the first one with an unsupported layout (structs, variable arrays) are
// simply unavailable - the tracker only needs leading scalar/string fields.

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "unmark/etw/etw_event.hpp"

struct _EVENT_RECORD;

namespace unmark::etw {

// TDH_INTYPE_* values used by the decoder (tdh.h).
enum class InType : std::uint16_t {
    unicode_string = 1,
    ansi_string = 2,
    int8 = 3,
    uint8 = 4,
    int16 = 5,
    uint16 = 6,
    int32 = 7,
    uint32 = 8,
    int64 = 9,
    uint64 = 10,
    boolean = 13,
    binary = 14,
    guid = 15,
    pointer = 16,
    filetime = 17,
    systemtime = 18,
    sid = 19,
    hexint32 = 20,
    hexint64 = 21,
    sizet = 22,  // TDH_INTYPE_SIZET in recent SDKs (pointer sized)
};

struct PropertyDef {
    std::wstring name;
    std::uint16_t in_type = 0;
    std::uint16_t fixed_length = 0;        // bytes (strings: characters) when non-zero
    std::int32_t length_from_property = -1; // index of the property holding the length
    bool unsupported = false;              // struct, array or unknown type: stop decoding here
};

struct EventSchema {
    std::vector<PropertyDef> properties;
};

struct DecodedValue {
    std::uint64_t number = 0;
    std::wstring text;
    bool is_text = false;
};

// Decodes `user_data` according to `schema`. Returns the properties up to the first one that
// cannot be decoded (or the data runs out).
[[nodiscard]] std::vector<std::pair<std::wstring_view, DecodedValue>> decode_properties(
    const EventSchema& schema, std::span<const std::byte> user_data, std::size_t pointer_size);

// Looks up a decoded property by name (case-sensitive, as declared in the manifest).
[[nodiscard]] const DecodedValue* find_property(const std::vector<std::pair<std::wstring_view, DecodedValue>>& props,
                                                std::wstring_view name);

class SchemaCache {
public:
    // Thread-safe. Returns nullptr when TDH has no schema for the event.
    [[nodiscard]] const EventSchema* get(const _EVENT_RECORD* record);
    [[nodiscard]] std::size_t size() const;

private:
    using Key = std::tuple<std::uint64_t, std::uint64_t, std::uint16_t, std::uint8_t>;
    mutable std::mutex mutex_;
    std::map<Key, std::optional<EventSchema>> cache_;
};

// Well-known provider GUIDs.
struct ProviderIds {
    static const struct _GUID kernel_process;
    static const struct _GUID kernel_file;
    static const struct _GUID kernel_registry;
};

// Maps a raw record of one of the providers above to an EtwEvent. Returns kind == unknown
// for events the tracker does not use.
[[nodiscard]] EtwEvent translate_record(const _EVENT_RECORD* record, SchemaCache& cache);

}  // namespace unmark::etw
