#include "unmark/snapshot/registry_snapshot.hpp"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <cstring>
#include <cwchar>
#include <thread>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"

namespace unmark::snapshot {

namespace {

constexpr REGSAM k_read_access = KEY_READ | KEY_WOW64_64KEY;
// Subtrees rooted at this depth or shallower are scheduled as independent tasks.
constexpr std::size_t k_parallel_depth = 2;

struct Stats {
    std::atomic<std::size_t> keys{0};
    std::atomic<std::size_t> values{0};
    std::atomic<std::size_t> errors{0};
    std::atomic<std::uint64_t> bytes{0};
};

struct KeyInfo {
    DWORD subkeys = 0, max_subkey = 0, values = 0, max_value_name = 0, max_value_data = 0;
    FILETIME last_write{};
};

bool query_info(HKEY key, KeyInfo& info) {
    return ::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &info.subkeys, &info.max_subkey, nullptr, &info.values,
                              &info.max_value_name, &info.max_value_data, nullptr, &info.last_write) == ERROR_SUCCESS;
}

// Sorts `items` by the upper-cased projection without re-mapping case per comparison.
template <class T, class NameOf>
void sort_by_upper_name(std::vector<T>& items, NameOf name_of) {
    if (items.size() < 2) {
        return;
    }
    std::vector<std::pair<std::wstring, std::size_t>> keys;
    keys.reserve(items.size());
    for (std::size_t i = 0; i < items.size(); ++i) {
        keys.emplace_back(str::to_upper(name_of(items[i])), i);
    }
    std::sort(keys.begin(), keys.end());
    std::vector<T> sorted;
    sorted.reserve(items.size());
    for (auto& [k, i] : keys) {
        sorted.push_back(std::move(items[i]));
    }
    items = std::move(sorted);
}

bool read_values(HKEY key, const KeyInfo& info, std::vector<RegValue>& out, Stats& stats, std::size_t max_value_bytes) {
    if (info.max_value_data > max_value_bytes) {
        return false;  // too large to snapshot exactly: the key is reported incomplete
    }
    out.reserve(info.values);
    int retries = 0;
    std::wstring name(static_cast<std::size_t>(info.max_value_name) + 2, L'\0');
    std::vector<std::byte> data(static_cast<std::size_t>(info.max_value_data) + 8);
    for (DWORD i = 0;; ++i) {
        DWORD name_len = static_cast<DWORD>(name.size());
        DWORD data_len = static_cast<DWORD>(data.size());
        DWORD type = 0;
        const LSTATUS rc = ::RegEnumValueW(key, i, name.data(), &name_len, nullptr, &type,
                                           reinterpret_cast<LPBYTE>(data.data()), &data_len);
        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc == ERROR_MORE_DATA) {
            // The key changed while we were reading it: grow and retry this index.
            KeyInfo now;
            if (++retries > 8 || !query_info(key, now) || now.max_value_data > max_value_bytes) {
                return false;
            }
            name.assign(static_cast<std::size_t>(std::max(now.max_value_name, name_len)) + 2, L'\0');
            data.assign(static_cast<std::size_t>(std::max(now.max_value_data, data_len)) + 8, std::byte{0});
            --i;
            continue;
        }
        if (rc != ERROR_SUCCESS) {
            return false;
        }
        if (std::wmemchr(name.data(), L'\0', name_len) != nullptr) {
            return false;  // embedded NUL: the value cannot be addressed safely by name
        }
        RegValue v;
        v.name.assign(name.data(), name_len);
        v.value.type = type;
        v.value.data.assign(data.begin(), data.begin() + data_len);
        stats.bytes += data_len;
        out.push_back(std::move(v));
    }
    sort_by_upper_name(out, [](const RegValue& v) -> const std::wstring& { return v.name; });
    stats.values += out.size();
    return true;
}

bool is_link_node(const RegKeyNode& n) {
    return std::any_of(n.values.begin(), n.values.end(), [](const RegValue& v) {
        return v.value.type == REG_LINK && str::iequals(v.name, L"SymbolicLinkValue");
    });
}

// Minimal fixed-size thread pool; tasks may enqueue further tasks.
class TaskPool {
public:
    explicit TaskPool(std::size_t threads) {
        for (std::size_t i = 0; i < threads; ++i) {
            workers_.emplace_back([this] { run(); });
        }
    }
    ~TaskPool() {
        {
            std::scoped_lock lock(mutex_);
            stopping_ = true;
        }
        cv_.notify_all();
        for (auto& w : workers_) {
            w.join();
        }
    }
    void post(std::function<void()> task) {
        {
            std::scoped_lock lock(mutex_);
            ++pending_;
            queue_.push_back(std::move(task));
        }
        cv_.notify_one();
    }
    void wait_idle() {
        std::unique_lock lock(mutex_);
        idle_cv_.wait(lock, [this] { return pending_ == 0; });
    }

private:
    void run() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock lock(mutex_);
                cv_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
                if (queue_.empty()) {
                    return;
                }
                task = std::move(queue_.front());
                queue_.pop_front();
            }
            task();
            {
                std::scoped_lock lock(mutex_);
                if (--pending_ == 0) {
                    idle_cv_.notify_all();
                }
            }
        }
    }
    std::mutex mutex_;
    std::condition_variable cv_, idle_cv_;
    std::deque<std::function<void()>> queue_;
    std::vector<std::thread> workers_;
    std::size_t pending_ = 0;
    bool stopping_ = false;
};

struct Walker {
    const SnapshotOptions& options;
    Stats& stats;
    TaskPool* pool;  // null: sequential

    // Reads `node` from the already opened `key`. Ownership of `key` is shared so that
    // tasks for children can open subkeys relative to it after this frame returns.
    void read(std::shared_ptr<wil::unique_hkey> key, RegKeyNode& node, std::wstring path, std::size_t depth) {
        ++stats.keys;
        KeyInfo info;
        if (!query_info(key->get(), info) || !read_values(key->get(), info, node.values, stats, options.max_value_bytes)) {
            node.incomplete = true;
            ++stats.errors;
            return;
        }
        node.last_write = filetime_from_parts(info.last_write.dwLowDateTime, info.last_write.dwHighDateTime);
        if (is_link_node(node)) {
            node.is_link = true;
            return;
        }
        if (depth >= options.max_depth) {
            node.incomplete = true;
            ++stats.errors;
            return;
        }
        // Enumeration by index is not atomic: if the key's last-write time moved while we read
        // it, read values and subkeys again; give up (incomplete) if it keeps changing.
        std::vector<std::wstring> child_names;
        bool stable = false;
        for (int attempt = 0; attempt < 3 && !stable; ++attempt) {
            if (attempt > 0) {
                node.values.clear();
                if (!query_info(key->get(), info) ||
                    !read_values(key->get(), info, node.values, stats, options.max_value_bytes)) {
                    break;
                }
                node.last_write = filetime_from_parts(info.last_write.dwLowDateTime, info.last_write.dwHighDateTime);
            }
            child_names.clear();
            std::wstring name(static_cast<std::size_t>(info.max_subkey) + 2, L'\0');
            bool failed = false;
            for (DWORD i = 0;; ++i) {
                DWORD len = static_cast<DWORD>(name.size());
                const LSTATUS rc =
                    ::RegEnumKeyExW(key->get(), i, name.data(), &len, nullptr, nullptr, nullptr, nullptr);
                if (rc == ERROR_NO_MORE_ITEMS) {
                    break;
                }
                if (rc == ERROR_MORE_DATA) {
                    name.assign(name.size() * 2 + 256, L'\0');
                    --i;
                    continue;
                }
                if (rc != ERROR_SUCCESS || std::wmemchr(name.data(), L'\0', len) != nullptr) {
                    // An embedded NUL would make c_str() open a different key.
                    failed = true;
                    break;
                }
                child_names.emplace_back(name.data(), len);
            }
            if (failed) {
                break;
            }
            KeyInfo after;
            stable = query_info(key->get(), after) &&
                     std::memcmp(&after.last_write, &info.last_write, sizeof(FILETIME)) == 0;
        }
        if (!stable) {
            node.incomplete = true;
            ++stats.errors;
            return;
        }
        sort_by_upper_name(child_names, [](const std::wstring& s) -> const std::wstring& { return s; });
        child_names.erase(std::unique(child_names.begin(), child_names.end(),
                                      [](const std::wstring& a, const std::wstring& b) { return str::iequals(a, b); }),
                          child_names.end());

        std::vector<std::pair<std::wstring, std::wstring>> kept;  // (name, path)
        kept.reserve(child_names.size());
        for (auto& child_name : child_names) {
            std::wstring child_path = path + L"\\" + child_name;
            if (options.skip_subtree && options.skip_subtree(child_path)) {
                continue;
            }
            kept.emplace_back(std::move(child_name), std::move(child_path));
        }
        // Size the vector once: tasks hold references into it.
        node.children.resize(kept.size());
        for (std::size_t i = 0; i < kept.size(); ++i) {
            node.children[i].name = std::move(kept[i].first);
            RegKeyNode* child_node = &node.children[i];
            std::wstring child_path = std::move(kept[i].second);
            if (pool != nullptr && depth < k_parallel_depth) {
                pool->post([this, key, child_node, child_path = std::move(child_path), depth]() mutable {
                    guarded_read(key, *child_node, std::move(child_path), depth + 1);
                });
            } else {
                guarded_read(key, *child_node, std::move(child_path), depth + 1);
            }
        }
    }

    void guarded_read(const std::shared_ptr<wil::unique_hkey>& parent, RegKeyNode& child, std::wstring path,
                      std::size_t depth) noexcept {
        try {
            open_and_read(parent, child, std::move(path), depth);
        } catch (...) {
            // e.g. bad_alloc on hostile, oversized data: never crash, never diff this subtree
            child.incomplete = true;
            ++stats.errors;
        }
    }

    void open_and_read(const std::shared_ptr<wil::unique_hkey>& parent, RegKeyNode& child, std::wstring path,
                       std::size_t depth) {
        auto handle = std::make_shared<wil::unique_hkey>();
        const LSTATUS rc =
            ::RegOpenKeyExW(parent->get(), child.name.c_str(), REG_OPTION_OPEN_LINK, k_read_access, handle->put());
        if (rc == ERROR_FILE_NOT_FOUND) {
            child.vanished = true;  // deleted between enumeration and open
            return;
        }
        if (rc != ERROR_SUCCESS) {
            child.incomplete = true;  // e.g. access denied: known to exist, contents unknown
            ++stats.errors;
            ++stats.keys;
            return;
        }
        read(std::move(handle), child, std::move(path), depth);
    }
};

void drop_vanished(RegKeyNode& node) {
    std::erase_if(node.children, [](const RegKeyNode& c) { return c.vanished; });
    for (auto& c : node.children) {
        drop_vanished(c);
    }
}

// ---- diff ---------------------------------------------------------------------------------

void emit_subtree(const RegKeyNode& node, const std::wstring& path, OpType op, std::vector<RegistryChange>& out) {
    RegistryChange key;
    key.key_path = path;
    key.kind = RegistryArtifactKind::key;
    key.op = op;
    key.last_write = node.last_write;
    key.is_link = node.is_link;
    out.push_back(std::move(key));
    for (const auto& v : node.values) {
        RegistryChange c;
        c.key_path = path;
        c.kind = RegistryArtifactKind::value;
        c.value_name = v.name;
        c.op = op;
        if (op == OpType::created) {
            c.after = v.value;
        } else {
            c.before = v.value;
        }
        c.last_write = node.last_write;
        out.push_back(std::move(c));
    }
    for (const auto& child : node.children) {
        emit_subtree(child, path + L"\\" + child.name, op, out);
    }
}

int compare_names(const std::wstring& a, const std::wstring& b) {
    const auto ua = str::to_upper(a);
    const auto ub = str::to_upper(b);
    return ua < ub ? -1 : (ub < ua ? 1 : 0);
}

void diff_values(const RegKeyNode& b, const RegKeyNode& a, const std::wstring& path, std::vector<RegistryChange>& out) {
    std::size_t i = 0, j = 0;
    while (i < b.values.size() || j < a.values.size()) {
        const int cmp = i == b.values.size()   ? 1
                        : j == a.values.size() ? -1
                                               : compare_names(b.values[i].name, a.values[j].name);
        RegistryChange c;
        c.key_path = path;
        c.kind = RegistryArtifactKind::value;
        c.last_write = a.last_write;
        if (cmp < 0) {
            c.value_name = b.values[i].name;
            c.op = OpType::deleted;
            c.before = b.values[i].value;
            out.push_back(std::move(c));
            ++i;
        } else if (cmp > 0) {
            c.value_name = a.values[j].name;
            c.op = OpType::created;
            c.after = a.values[j].value;
            out.push_back(std::move(c));
            ++j;
        } else {
            if (!(b.values[i].value == a.values[j].value)) {
                c.value_name = a.values[j].name;
                c.op = OpType::modified;
                c.before = b.values[i].value;
                c.after = a.values[j].value;
                out.push_back(std::move(c));
            }
            ++i;
            ++j;
        }
    }
}

void diff_nodes(const RegKeyNode& b, const RegKeyNode& a, const std::wstring& path, std::vector<RegistryChange>& out) {
    if (b.incomplete || a.incomplete) {
        return;  // never report changes we could not observe on both sides
    }
    diff_values(b, a, path, out);
    if (b.is_link || a.is_link) {
        return;
    }
    std::size_t i = 0, j = 0;
    while (i < b.children.size() || j < a.children.size()) {
        const int cmp = i == b.children.size()   ? 1
                        : j == a.children.size() ? -1
                                                 : compare_names(b.children[i].name, a.children[j].name);
        if (cmp < 0) {
            if (!b.children[i].incomplete) {
                emit_subtree(b.children[i], path + L"\\" + b.children[i].name, OpType::deleted, out);
            }
            ++i;
        } else if (cmp > 0) {
            if (!a.children[j].incomplete) {
                emit_subtree(a.children[j], path + L"\\" + a.children[j].name, OpType::created, out);
            }
            ++j;
        } else {
            diff_nodes(b.children[i], a.children[j], path + L"\\" + a.children[j].name, out);
            ++i;
            ++j;
        }
    }
}

}  // namespace

std::vector<RegistryRoot> default_registry_roots(std::wstring_view user_sid) {
    std::vector<RegistryRoot> roots{
        {L"HKLM\\SOFTWARE", L"HKLM\\SOFTWARE"},
        {L"HKLM\\SYSTEM\\CurrentControlSet\\Services", L"HKLM\\SYSTEM\\CurrentControlSet\\Services"},
        {L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
         L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"},
    };
    if (!user_sid.empty()) {
        const std::wstring sid(user_sid);
        roots.push_back({L"HKU\\" + sid, L"HKU\\" + sid});
        roots.push_back({L"HKU\\" + sid + L"_Classes", L"HKU\\" + sid + L"\\Software\\Classes"});
    }
    return roots;
}

Result<OpenTarget> resolve_registry_root(std::wstring_view key_path) {
    const auto normalized = regpath::normalize(key_path);
    const auto parts = regpath::split_root(normalized);
    OpenTarget t;
    t.subkey = parts.subkey;
    if (parts.root == L"HKLM") {
        t.hkey_root = HKEY_LOCAL_MACHINE;
    } else if (parts.root == L"HKU") {
        t.hkey_root = HKEY_USERS;
    } else if (parts.root == L"HKCU") {
        t.hkey_root = HKEY_CURRENT_USER;
    } else if (parts.root == L"HKCR") {
        t.hkey_root = HKEY_CLASSES_ROOT;
    } else if (parts.root == L"HKCC") {
        t.hkey_root = HKEY_CURRENT_CONFIG;
    } else {
        return fail(Errc::invalid_argument, "unsupported registry root in '" + str::to_utf8(key_path) + "'");
    }
    return t;
}

Result<RegistrySnapshot> take_registry_snapshot(std::span<const RegistryRoot> roots, const SnapshotOptions& options) {
    RegistrySnapshot snap;
    snap.taken_at = now_filetime();
    Stats stats;
    const std::size_t threads =
        options.threads != 0 ? options.threads : std::clamp<std::size_t>(std::thread::hardware_concurrency(), 2, 8);
    Walker walker{options, stats, nullptr};
    // Declared after walker: destroyed (and drained) first on every return path.
    std::unique_ptr<TaskPool> pool = threads > 1 ? std::make_unique<TaskPool>(threads) : nullptr;
    walker.pool = pool.get();

    snap.roots.reserve(roots.size());  // tasks keep references into these nodes
    for (const auto& root : roots) {
        RegistrySnapshot::Root entry;
        entry.root = root;
        UM_TRY_ASSIGN(const auto target, resolve_registry_root(root.open_path));
        auto key = std::make_shared<wil::unique_hkey>();
        const LSTATUS rc = ::RegOpenKeyExW(static_cast<HKEY>(target.hkey_root), target.subkey.c_str(), 0,
                                           k_read_access, key->put());
        if (rc == ERROR_FILE_NOT_FOUND) {
            snap.roots.push_back(std::move(entry));
            continue;
        }
        if (rc != ERROR_SUCCESS) {
            if (pool) {
                pool->wait_idle();
            }
            return fail_win32(static_cast<std::uint32_t>(rc), "open registry root " + str::to_utf8(root.open_path));
        }
        entry.node.emplace();
        entry.node->name = root.display_path;
        snap.roots.push_back(std::move(entry));
        walker.read(std::move(key), *snap.roots.back().node, root.display_path, 0);
    }
    if (pool) {
        pool->wait_idle();
    }
    for (auto& r : snap.roots) {
        if (r.node) {
            drop_vanished(*r.node);
        }
    }
    snap.key_count = stats.keys;
    snap.value_count = stats.values;
    snap.errors = stats.errors;
    snap.data_bytes = stats.bytes;
    return snap;
}

std::vector<RegistryChange> diff_registry(const RegistrySnapshot& before, const RegistrySnapshot& after) {
    std::vector<RegistryChange> out;
    for (const auto& a : after.roots) {
        const auto b_it = std::find_if(before.roots.begin(), before.roots.end(), [&](const RegistrySnapshot::Root& r) {
            return str::iequals(r.root.display_path, a.root.display_path);
        });
        const RegKeyNode* b_node = (b_it != before.roots.end() && b_it->node) ? &*b_it->node : nullptr;
        const RegKeyNode* a_node = a.node ? &*a.node : nullptr;
        const auto& path = a.root.display_path;
        if (b_node == nullptr && a_node != nullptr) {
            if (b_it != before.roots.end()) {
                emit_subtree(*a_node, path, OpType::created, out);
            }
        } else if (b_node != nullptr && a_node == nullptr) {
            // A tracked root that vanished (e.g. a user hive unloaded at logoff) is not
            // observable: never report the whole tree as deleted.
            continue;
        } else if (b_node != nullptr && a_node != nullptr) {
            diff_nodes(*b_node, *a_node, path, out);
        }
    }
    return out;
}

Result<std::optional<RegistryValueData>> read_registry_value(std::wstring_view key_path, std::wstring_view value_name) {
    UM_TRY_ASSIGN(const auto target, resolve_registry_root(key_path));
    wil::unique_hkey key;
    LSTATUS rc = ::RegOpenKeyExW(static_cast<HKEY>(target.hkey_root), target.subkey.c_str(), 0,
                                 KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
    if (rc == ERROR_FILE_NOT_FOUND) {
        return std::optional<RegistryValueData>{};
    }
    if (rc != ERROR_SUCCESS) {
        return fail_win32(static_cast<std::uint32_t>(rc), "open " + str::to_utf8(key_path));
    }
    const std::wstring name(value_name);
    for (int attempt = 0; attempt < 4; ++attempt) {
        DWORD type = 0, size = 0;
        rc = ::RegQueryValueExW(key.get(), name.c_str(), nullptr, &type, nullptr, &size);
        if (rc == ERROR_FILE_NOT_FOUND) {
            return std::optional<RegistryValueData>{};
        }
        if (rc != ERROR_SUCCESS) {
            return fail_win32(static_cast<std::uint32_t>(rc), "query " + str::to_utf8(name));
        }
        RegistryValueData v;
        v.type = type;
        v.data.resize(size);
        DWORD size2 = size;
        rc = ::RegQueryValueExW(key.get(), name.c_str(), nullptr, &type, reinterpret_cast<LPBYTE>(v.data.data()),
                                &size2);
        if (rc == ERROR_MORE_DATA) {
            continue;  // grew between calls
        }
        if (rc != ERROR_SUCCESS) {
            return fail_win32(static_cast<std::uint32_t>(rc), "query " + str::to_utf8(name));
        }
        v.type = type;
        v.data.resize(size2);
        return std::optional<RegistryValueData>(std::move(v));
    }
    return fail(Errc::busy, "registry value keeps changing: " + str::to_utf8(name));
}

}  // namespace unmark::snapshot
