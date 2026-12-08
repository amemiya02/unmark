#include "unmark/track/net_change.hpp"

#include <algorithm>

#include "unmark/core/strings.hpp"

namespace unmark::track {

std::wstring NetChangeTracker::canonical_identity(std::wstring_view identity) {
    std::wstring s(identity);
    while (s.size() > 1 && s.back() == L'\\') {
        if (s.size() == 3 && s[1] == L':') {
            break;  // "C:\"
        }
        s.pop_back();
    }
    return s;
}

NetChangeTracker::Key NetChangeTracker::make_key(ObjectClass c, std::wstring_view identity,
                                                 std::wstring_view value_name) {
    return Key{str::to_upper(identity), c,
               c == ObjectClass::registry_value ? str::to_upper(value_name) : std::wstring{}};
}

std::optional<NetState> NetChangeTracker::net_state(const Entry& e) noexcept {
    if (!e.existed_before) {
        return e.exists_now ? std::optional{NetState::created} : std::nullopt;
    }
    if (!e.exists_now) {
        return NetState::deleted;
    }
    return e.changed ? std::optional{NetState::modified} : std::nullopt;
}

NetChange NetChangeTracker::to_net_change(const Key& k, const Entry& e, NetState s) {
    NetChange c;
    c.object_class = k.object_class;
    c.state = s;
    c.identity = e.identity;
    c.value_name = e.value_name;
    if (s != NetState::deleted) {
        c.renamed_from = e.renamed_from;
        c.origin_modified = e.renamed_from.has_value() && e.origin_modified;
    }
    c.first_seen = e.first_seen;
    c.last_seen = e.last_seen;
    c.event_count = e.event_count;
    c.pids = e.pids;
    return c;
}

NetChangeTracker::Entry& NetChangeTracker::touch(const Key& key, const ChangeEvent& ev, std::wstring_view identity,
                                                 std::wstring_view value_name, bool& is_new) {
    auto [it, inserted] = entries_.try_emplace(key);
    is_new = inserted;
    Entry& e = it->second;
    e.identity.assign(identity);  // keep the most recent spelling
    e.value_name.assign(value_name);
    if (ev.timestamp != 0) {
        if (e.first_seen == 0 || ev.timestamp < e.first_seen) {
            e.first_seen = ev.timestamp;
        }
        e.last_seen = std::max(e.last_seen, ev.timestamp);
    }
    ++e.event_count;
    if (ev.pid != 0 && e.pids.size() < k_max_pids_per_object &&
        std::find(e.pids.begin(), e.pids.end(), ev.pid) == e.pids.end()) {
        e.pids.push_back(ev.pid);
    }
    return e;
}

void NetChangeTracker::apply(const ChangeEvent& raw) {
    ChangeEvent ev = raw;
    ev.identity = canonical_identity(raw.identity);
    if (!raw.new_identity.empty()) {
        ev.new_identity = canonical_identity(raw.new_identity);
    }
    if (ev.identity.empty()) {
        ++stats_.events_ignored;
        return;
    }
    switch (ev.kind) {
        case ChangeKind::create:
            apply_create(make_key(ev.object_class, ev.identity, ev.value_name), ev);
            break;
        case ChangeKind::modify:
            apply_modify(make_key(ev.object_class, ev.identity, ev.value_name), ev);
            break;
        case ChangeKind::remove:
            apply_remove(make_key(ev.object_class, ev.identity, ev.value_name), ev, is_container(ev.object_class));
            break;
        case ChangeKind::rename:
            if (ev.new_identity.empty() || ev.object_class == ObjectClass::registry_value) {
                ++stats_.events_ignored;
                return;
            }
            apply_rename(ev);
            break;
        default:
            ++stats_.events_ignored;
            return;
    }
    ++stats_.events_applied;
}

void NetChangeTracker::apply_create(const Key& key, const ChangeEvent& ev) {
    bool is_new = false;
    Entry& e = touch(key, ev, ev.identity, ev.value_name, is_new);
    const bool content_object = !is_container(ev.object_class);
    if (is_new) {
        // No hint: assume it pre-existed (see ChangeEvent::existed_before).
        e.existed_before = ev.existed_before.value_or(true);
        e.exists_now = true;
        // Creating over an existing file (supersede/overwrite) rewrites its content.
        e.changed = e.existed_before && content_object;
        return;
    }
    e.exists_now = true;
    if (content_object) {
        e.changed = true;  // re-created after delete, or superseded while present
    }
}

void NetChangeTracker::apply_modify(const Key& key, const ChangeEvent& ev) {
    bool is_new = false;
    Entry& e = touch(key, ev, ev.identity, ev.value_name, is_new);
    if (is_new) {
        e.existed_before = ev.existed_before.value_or(true);
    }
    e.exists_now = true;
    e.changed = true;
}

void NetChangeTracker::apply_remove(const Key& key, const ChangeEvent& ev, bool cascade) {
    bool is_new = false;
    Entry& e = touch(key, ev, ev.identity, ev.value_name, is_new);
    if (is_new) {
        e.existed_before = ev.existed_before.value_or(true);
    }
    e.exists_now = false;

    if (!cascade) {
        return;
    }
    for (const auto& dk : descendants(key.identity_key, ev.object_class == ObjectClass::registry_key)) {
        Entry& d = entries_.at(dk);
        if (d.exists_now) {
            d.exists_now = false;
            if (ev.timestamp != 0) {
                d.last_seen = std::max(d.last_seen, ev.timestamp);
            }
            ++stats_.cascaded;
        }
    }
}

void NetChangeTracker::apply_rename(const ChangeEvent& ev) {
    const Key src_key = make_key(ev.object_class, ev.identity, {});
    const Key dst_key = make_key(ev.object_class, ev.new_identity, {});

    if (src_key.identity_key == dst_key.identity_key) {
        // Case-only rename: same object for a case-insensitive file system / registry.
        bool is_new = false;
        Entry& e = touch(src_key, ev, ev.new_identity, {}, is_new);
        if (is_new) {
            e.existed_before = true;
            e.exists_now = true;
        }
        return;
    }

    // Collect descendants before the map is mutated.
    std::vector<Key> desc;
    if (is_container(ev.object_class)) {
        desc = descendants(src_key.identity_key, ev.object_class == ObjectClass::registry_key);
    }

    bool src_new = false;
    Entry& src = touch(src_key, ev, ev.identity, {}, src_new);
    if (src_new) {
        src.existed_before = true;
        src.exists_now = true;
    }
    // Provenance of the moved content: the pre-existing object it came from (if any) and
    // whether that content had already been rewritten in this session.
    std::optional<std::wstring> origin = src.existed_before ? std::optional{src.identity} : src.renamed_from;
    const bool origin_modified = src.existed_before ? src.changed : src.origin_modified;
    const bool src_changed = src.changed;
    src.exists_now = false;

    bool dst_new = false;
    Entry& dst = touch(dst_key, ev, ev.new_identity, {}, dst_new);
    if (dst_new) {
        dst.existed_before = ev.existed_before.value_or(true);
    }
    const bool dst_existed_before = dst.existed_before;
    dst.exists_now = true;
    if (!is_container(ev.object_class)) {
        dst.changed = true;
    } else {
        dst.changed = dst.changed || (dst.existed_before && src_changed);
    }
    dst.renamed_from = std::move(origin);
    dst.origin_modified = origin_modified;

    // Move known descendants under the new container identity.
    const std::size_t src_len = ev.identity.size();
    for (const auto& dk : desc) {
        Entry snapshot = entries_.at(dk);
        if (!snapshot.exists_now) {
            continue;
        }
        entries_.at(dk).exists_now = false;

        if (snapshot.identity.size() < src_len) {
            continue;  // defensive: identity spelling shorter than its container
        }
        std::wstring new_identity = ev.new_identity + snapshot.identity.substr(src_len);
        const Key nk = make_key(dk.object_class, new_identity, snapshot.value_name);
        auto [it, inserted] = entries_.try_emplace(nk);
        Entry& nd = it->second;
        if (inserted) {
            // A new container location implies new child locations; if the destination
            // container pre-existed, its children might have too (conservative).
            nd.existed_before = dst_existed_before;
            nd.first_seen = snapshot.first_seen;
            nd.pids = snapshot.pids;
        }
        nd.identity = std::move(new_identity);
        nd.value_name = snapshot.value_name;
        nd.exists_now = true;
        nd.changed = nd.changed || snapshot.changed || nd.existed_before;
        nd.renamed_from = snapshot.existed_before ? std::optional{snapshot.identity} : snapshot.renamed_from;
        nd.origin_modified = snapshot.existed_before ? snapshot.changed : snapshot.origin_modified;
        nd.last_seen = std::max({nd.last_seen, snapshot.last_seen, ev.timestamp});
        nd.event_count += 1;
        ++stats_.cascaded;
    }
}

std::vector<NetChangeTracker::Key> NetChangeTracker::descendants(std::wstring_view container_key,
                                                                 bool include_own_values) const {
    std::vector<Key> out;
    if (include_own_values) {
        const Key lo{std::wstring(container_key), ObjectClass::registry_value, std::wstring{}};
        for (auto it = entries_.lower_bound(lo); it != entries_.end(); ++it) {
            if (it->first.identity_key != container_key || it->first.object_class != ObjectClass::registry_value) {
                break;
            }
            out.push_back(it->first);
        }
    }
    std::wstring prefix(container_key);
    if (prefix.empty() || prefix.back() != L'\\') {
        prefix.push_back(L'\\');
    }
    const Key lo{prefix, static_cast<ObjectClass>(0), std::wstring{}};
    for (auto it = entries_.lower_bound(lo); it != entries_.end(); ++it) {
        if (!it->first.identity_key.starts_with(prefix)) {
            break;
        }
        out.push_back(it->first);
    }
    return out;
}

std::vector<NetChange> NetChangeTracker::results() const {
    std::vector<NetChange> out;
    out.reserve(entries_.size());
    for (const auto& [k, e] : entries_) {
        if (const auto s = net_state(e)) {
            out.push_back(to_net_change(k, e, *s));
        }
    }
    return out;
}

std::optional<NetChange> NetChangeTracker::find(ObjectClass object_class, std::wstring_view identity,
                                                std::wstring_view value_name) const {
    const auto it = entries_.find(make_key(object_class, canonical_identity(identity), value_name));
    if (it == entries_.end()) {
        return std::nullopt;
    }
    if (const auto s = net_state(it->second)) {
        return to_net_change(it->first, it->second, *s);
    }
    return std::nullopt;
}

std::size_t NetChangeTracker::net_zero_objects() const {
    return static_cast<std::size_t>(
        std::count_if(entries_.begin(), entries_.end(), [](const auto& kv) { return !net_state(kv.second); }));
}

void NetChangeTracker::clear() noexcept {
    entries_.clear();
    stats_ = {};
}

}  // namespace unmark::track
