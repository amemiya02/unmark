#include "unmark/snapshot/usn_events.hpp"

#include <windows.h>

#include <algorithm>
#include <set>

#include "unmark/core/path.hpp"

namespace unmark::snapshot {

namespace {

struct Location {
    FileId128 parent;
    std::wstring name;
    friend bool operator==(const Location&, const Location&) = default;
};

constexpr int k_max_depth = 512;

class PathBuilder {
public:
    PathBuilder(const FileIdResolver& resolver, std::size_t& unresolved) : resolver_(resolver), unresolved_(unresolved) {}

    std::map<FileId128, Location> locations;

    std::wstring path_of(const FileId128& frn) {
        std::vector<const std::wstring*> names;
        FileId128 cur = frn;
        std::set<FileId128> visited;
        std::wstring base;
        bool rooted = false;
        for (int depth = 0; depth < k_max_depth; ++depth) {
            const auto it = locations.find(cur);
            if (it == locations.end() || it->second.parent == cur || !visited.insert(cur).second) {
                base = resolve(cur);
                rooted = true;
                break;
            }
            names.push_back(&it->second.name);
            cur = it->second.parent;
        }
        if (!rooted) {
            // Depth cap hit: never return a relative path (it would resolve against the
            // service's working directory).
            ++unresolved_;
            const std::string hex = frn.hex();
            return L"\\\\?\\unresolved\\" + std::wstring(hex.begin(), hex.end());
        }
        std::wstring out = base;
        for (auto n = names.rbegin(); n != names.rend(); ++n) {
            if (!out.empty() && out.back() != L'\\') {
                out.push_back(L'\\');
            }
            out += **n;
        }
        return out;
    }

    std::wstring path_in(const FileId128& parent, const std::wstring& name) {
        std::wstring out = path_of(parent);
        if (!out.empty() && out.back() != L'\\') {
            out.push_back(L'\\');
        }
        return out + name;
    }

private:
    std::wstring resolve(const FileId128& frn) {
        auto it = cache_.find(frn);
        if (it == cache_.end()) {
            std::optional<std::wstring> p = resolver_ ? resolver_(frn) : std::nullopt;
            it = cache_.emplace(frn, std::move(p)).first;
        }
        if (it->second) {
            return *it->second;
        }
        ++unresolved_;
        const std::string hex = frn.hex();
        return L"\\\\?\\unresolved\\" + std::wstring(hex.begin(), hex.end());
    }

    const FileIdResolver& resolver_;
    std::size_t& unresolved_;
    std::map<FileId128, std::optional<std::wstring>> cache_;
};

}  // namespace

UsnBuildResult build_change_events(std::span<const RawUsnRecord> records, const FileIdResolver& resolver,
                                   const PathExists& exists, const UsnEventOptions& options) {
    using namespace usn_reason;
    UsnBuildResult out;
    out.records = records.size();
    PathBuilder paths(resolver, out.unresolved_paths);

    // Pass 1: pre-existing references start at the location of their first record.
    {
        std::set<FileId128> first_seen;
        for (const auto& r : records) {
            if (first_seen.insert(r.frn).second && (r.reason & file_create) == 0) {
                paths.locations[r.frn] = Location{r.parent_frn, r.name};
            }
        }
    }

    std::map<FileId128, std::uint32_t> accumulated;
    std::set<FileId128> deleted;

    auto emit = [&](track::ChangeKind kind, const RawUsnRecord& r, std::wstring identity,
                    std::optional<bool> existed = std::nullopt, std::wstring new_identity = {}) {
        track::ChangeEvent e;
        e.object_class = (r.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ? track::ObjectClass::directory
                                                                          : track::ObjectClass::file;
        e.kind = kind;
        e.identity = path::normalize(identity);
        if (!new_identity.empty()) {
            e.new_identity = path::normalize(new_identity);
        }
        e.timestamp = r.timestamp;
        e.existed_before = existed;
        out.events.push_back(std::move(e));
    };

    for (const auto& r : records) {
        auto& acc = accumulated[r.frn];
        const std::uint32_t fresh = r.reason & ~acc;
        acc |= r.reason;

        if ((fresh & file_create) != 0) {
            paths.locations[r.frn] = Location{r.parent_frn, r.name};
            emit(track::ChangeKind::create, r, paths.path_of(r.frn), /*existed=*/false);
        }

        if ((r.reason & rename_new_name) != 0) {
            const Location target{r.parent_frn, r.name};
            const auto it = paths.locations.find(r.frn);
            // A rename destination is new unless another object occupied it; NTFS logs a
            // FILE_DELETE for a replaced target before the rename, so the tracker already
            // knows that path and ignores this hint.
            if (it == paths.locations.end()) {
                paths.locations[r.frn] = target;
                emit(track::ChangeKind::create, r, paths.path_of(r.frn), /*existed=*/false);
            } else if (!(it->second == target)) {
                const std::wstring old_path = paths.path_of(r.frn);
                it->second = target;
                emit(track::ChangeKind::rename, r, old_path, /*existed=*/false, paths.path_of(r.frn));
            }
        }

        if ((fresh & hard_link_change) != 0 && (fresh & (file_create | file_delete)) == 0) {
            const auto link_path = paths.path_in(r.parent_frn, r.name);
            if (exists && exists(link_path)) {
                emit(track::ChangeKind::create, r, link_path, /*existed=*/false);
            } else {
                emit(track::ChangeKind::remove, r, link_path, /*existed=*/true);
            }
        }

        const std::uint32_t modify_mask = content_mask | (options.metadata_counts_as_modify ? metadata_mask : 0u);
        if ((fresh & modify_mask) != 0 && (fresh & file_delete) == 0) {
            emit(track::ChangeKind::modify, r, paths.path_of(r.frn));
        }

        if ((fresh & file_delete) != 0) {
            emit(track::ChangeKind::remove, r, paths.path_of(r.frn));
            deleted.insert(r.frn);
        }

        if ((r.reason & close) != 0) {
            accumulated.erase(r.frn);
        }
    }

    for (const auto& [frn, loc] : paths.locations) {
        (void)loc;
        if (!deleted.contains(frn)) {
            out.final_paths[frn] = path::normalize(paths.path_of(frn));
        }
    }
    return out;
}

}  // namespace unmark::snapshot
