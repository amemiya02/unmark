#pragma once
// Path-keyed net-change state machine.
//
// Every raw change event (from ETW, the USN journal or a snapshot diff) is folded into a
// per-object state of three facts:
//     existed_before  - the object existed when the install session started
//     exists_now      - the object exists after the last event
//     changed         - the object's content was rewritten at least once
// The net effect is derived from those facts:
//     !existed_before &&  exists_now            -> created
//     !existed_before && !exists_now            -> net-zero (transient, dropped)
//      existed_before && !exists_now            -> deleted
//      existed_before &&  exists_now && changed -> modified
//      existed_before &&  exists_now && !changed-> net-zero (touched only)
// This collapses sequences such as Create -> Write -> Delete (e.g. %TEMP% extraction) into
// no-ops before anything is persisted. Container removals and renames cascade to the
// descendants that the tracker already knows about.

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "unmark/core/time.hpp"
#include "unmark/core/types.hpp"

namespace unmark::track {

enum class ObjectClass : std::uint8_t {
    file = 1,
    directory = 2,
    registry_key = 3,
    registry_value = 4,
};

[[nodiscard]] constexpr bool is_container(ObjectClass c) noexcept {
    return c == ObjectClass::directory || c == ObjectClass::registry_key;
}

enum class ChangeKind : std::uint8_t {
    create = 1,   // object came into existence (or was superseded when existed_before hint is true)
    modify = 2,   // content / data rewritten
    remove = 3,   // object deleted
    rename = 4,   // object moved from `identity` to `new_identity`
};

struct ChangeEvent {
    ObjectClass object_class = ObjectClass::file;
    ChangeKind kind = ChangeKind::modify;
    // file/directory: display path; registry key: key path; registry value: key path.
    std::wstring identity;
    // registry value: value name ("" = default value). Unused otherwise.
    std::wstring value_name;
    // rename only: destination identity.
    std::wstring new_identity;
    FileTime timestamp = 0;
    std::uint32_t pid = 0;
    // Producer knowledge about whether the object (for rename: the destination) existed
    // before the session. Only consulted on the first event for an object. When absent,
    // `create` and rename destinations conservatively assume the object pre-existed: the
    // worst outcome of a missing hint is a leftover, never deleting something that was
    // already on the machine. Authoritative producers (USN FILE_CREATE, snapshot diffs)
    // always pass the hint.
    std::optional<bool> existed_before;
};

enum class NetState : std::uint8_t { created = 1, modified = 2, deleted = 3 };

[[nodiscard]] constexpr OpType to_op_type(NetState s) noexcept {
    switch (s) {
        case NetState::created: return OpType::created;
        case NetState::modified: return OpType::modified;
        case NetState::deleted: return OpType::deleted;
    }
    return OpType::modified;
}

struct NetChange {
    ObjectClass object_class = ObjectClass::file;
    NetState state = NetState::created;
    std::wstring identity;                     // last seen casing
    std::wstring value_name;                   // registry values only
    std::optional<std::wstring> renamed_from;  // set when pre-existing content was moved here
    bool origin_modified = false;              // ... and that content had been rewritten first
    FileTime first_seen = 0;
    FileTime last_seen = 0;
    std::uint32_t event_count = 0;
    std::vector<std::uint32_t> pids;           // distinct writer PIDs (capped)
};

struct TrackerStats {
    std::uint64_t events_applied = 0;
    std::uint64_t events_ignored = 0;   // malformed (e.g. rename without destination)
    std::uint64_t cascaded = 0;         // descendant updates caused by container remove/rename
};

class NetChangeTracker {
public:
    static constexpr std::size_t k_max_pids_per_object = 8;

    void apply(const ChangeEvent& event);

    // Net results ordered by (identity key, class, value name). Net-zero objects omitted.
    [[nodiscard]] std::vector<NetChange> results() const;

    // Net state for one object, or nullopt when it is untouched / net-zero.
    [[nodiscard]] std::optional<NetChange> find(ObjectClass object_class, std::wstring_view identity,
                                                std::wstring_view value_name = {}) const;

    // Number of tracked objects, including those currently net-zero.
    [[nodiscard]] std::size_t tracked_objects() const noexcept { return entries_.size(); }
    [[nodiscard]] std::size_t net_zero_objects() const;
    [[nodiscard]] const TrackerStats& stats() const noexcept { return stats_; }

    void clear() noexcept;

private:
    struct Key {
        std::wstring identity_key;   // upper-cased identity
        ObjectClass object_class;
        std::wstring value_key;      // upper-cased value name

        friend bool operator<(const Key& a, const Key& b) noexcept {
            if (const int c = a.identity_key.compare(b.identity_key); c != 0) {
                return c < 0;
            }
            if (a.object_class != b.object_class) {
                return a.object_class < b.object_class;
            }
            return a.value_key < b.value_key;
        }
    };

    struct Entry {
        bool existed_before = false;
        bool exists_now = false;
        bool changed = false;
        std::wstring identity;
        std::wstring value_name;
        std::optional<std::wstring> renamed_from;
        bool origin_modified = false;
        FileTime first_seen = 0;
        FileTime last_seen = 0;
        std::uint32_t event_count = 0;
        std::vector<std::uint32_t> pids;
    };

    // Removes trailing separators (except for a drive root) so "C:\A\" and "C:\A" are one
    // object and descendant rewriting on rename cannot splice names together.
    [[nodiscard]] static std::wstring canonical_identity(std::wstring_view identity);

    [[nodiscard]] static Key make_key(ObjectClass c, std::wstring_view identity, std::wstring_view value_name);
    [[nodiscard]] static std::optional<NetState> net_state(const Entry& e) noexcept;
    [[nodiscard]] static NetChange to_net_change(const Key& k, const Entry& e, NetState s);

    Entry& touch(const Key& key, const ChangeEvent& ev, std::wstring_view identity, std::wstring_view value_name,
                 bool& is_new);
    void apply_create(const Key& key, const ChangeEvent& ev);
    void apply_modify(const Key& key, const ChangeEvent& ev);
    void apply_remove(const Key& key, const ChangeEvent& ev, bool cascade);
    void apply_rename(const ChangeEvent& ev);

    // Keys of descendants of a container identity (strictly below it), plus registry values
    // stored directly in the key when `include_own_values`.
    [[nodiscard]] std::vector<Key> descendants(std::wstring_view container_key, bool include_own_values) const;

    std::map<Key, Entry> entries_;
    TrackerStats stats_;
};

}  // namespace unmark::track
