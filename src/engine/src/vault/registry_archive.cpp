#include "unmark/vault/registry_archive.hpp"

#include <windows.h>

#include <cstring>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"

namespace unmark::vault {

namespace {

constexpr char k_magic[8] = {'U', 'N', 'M', 'K', 'R', 'E', 'G', '1'};
constexpr std::size_t k_max_depth = 512;
constexpr std::uint32_t k_max_name_chars = 32767;

class Out {
public:
    std::vector<std::byte> bytes;
    void u8(std::uint8_t v) { bytes.push_back(static_cast<std::byte>(v)); }
    void u32(std::uint32_t v) {
        for (int i = 0; i < 4; ++i) u8(static_cast<std::uint8_t>(v >> (8 * i)));
    }
    void u64(std::uint64_t v) {
        for (int i = 0; i < 8; ++i) u8(static_cast<std::uint8_t>(v >> (8 * i)));
    }
    void wstr(const std::wstring& s) {
        u32(static_cast<std::uint32_t>(s.size()));
        const auto* p = reinterpret_cast<const std::byte*>(s.data());
        bytes.insert(bytes.end(), p, p + s.size() * sizeof(wchar_t));
    }
    void blob(const std::vector<std::byte>& b) {
        u32(static_cast<std::uint32_t>(b.size()));
        bytes.insert(bytes.end(), b.begin(), b.end());
    }
};

class In {
public:
    explicit In(std::span<const std::byte> d) : d_(d) {}
    bool u8(std::uint8_t& v) {
        if (pos_ + 1 > d_.size()) return false;
        v = static_cast<std::uint8_t>(d_[pos_++]);
        return true;
    }
    bool u32(std::uint32_t& v) {
        if (pos_ + 4 > d_.size()) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(d_[pos_ + static_cast<std::size_t>(i)]) << (8 * i);
        pos_ += 4;
        return true;
    }
    bool u64(std::uint64_t& v) {
        if (pos_ + 8 > d_.size()) return false;
        v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(d_[pos_ + static_cast<std::size_t>(i)]) << (8 * i);
        pos_ += 8;
        return true;
    }
    bool wstr(std::wstring& s) {
        std::uint32_t n = 0;
        if (!u32(n) || n > k_max_name_chars || pos_ + std::size_t{n} * 2 > d_.size()) return false;
        s.assign(reinterpret_cast<const wchar_t*>(d_.data() + pos_), n);
        pos_ += std::size_t{n} * 2;
        return true;
    }
    bool blob(std::vector<std::byte>& b) {
        std::uint32_t n = 0;
        if (!u32(n) || pos_ + n > d_.size()) return false;
        b.assign(d_.begin() + static_cast<std::ptrdiff_t>(pos_), d_.begin() + static_cast<std::ptrdiff_t>(pos_ + n));
        pos_ += n;
        return true;
    }
    bool skip_magic() {
        if (d_.size() < 8 || std::memcmp(d_.data(), k_magic, 8) != 0) return false;
        pos_ = 8;
        return true;
    }
    [[nodiscard]] bool done() const { return pos_ == d_.size(); }

private:
    std::span<const std::byte> d_;
    std::size_t pos_ = 0;
};

void write_node(Out& o, const snapshot::RegKeyNode& n) {
    o.wstr(n.name);
    o.u64(static_cast<std::uint64_t>(n.last_write));
    o.u8(static_cast<std::uint8_t>((n.is_link ? 1 : 0) | (n.incomplete ? 2 : 0)));
    o.u32(static_cast<std::uint32_t>(n.values.size()));
    for (const auto& v : n.values) {
        o.wstr(v.name);
        o.u32(v.value.type);
        o.blob(v.value.data);
    }
    o.u32(static_cast<std::uint32_t>(n.children.size()));
    for (const auto& c : n.children) {
        write_node(o, c);
    }
}

bool read_node(In& in, snapshot::RegKeyNode& n, std::size_t depth) {
    if (depth > k_max_depth) return false;
    std::uint64_t last_write = 0;
    std::uint8_t flags = 0;
    std::uint32_t values = 0, children = 0;
    if (!in.wstr(n.name) || !in.u64(last_write) || !in.u8(flags) || !in.u32(values)) return false;
    n.last_write = static_cast<FileTime>(last_write);
    n.is_link = (flags & 1) != 0;
    n.incomplete = (flags & 2) != 0;
    for (std::uint32_t i = 0; i < values; ++i) {
        snapshot::RegValue v;
        if (!in.wstr(v.name) || !in.u32(v.value.type) || !in.blob(v.value.data)) return false;
        n.values.push_back(std::move(v));
    }
    if (!in.u32(children)) return false;
    for (std::uint32_t i = 0; i < children; ++i) {
        snapshot::RegKeyNode c;
        if (!read_node(in, c, depth + 1)) return false;
        n.children.push_back(std::move(c));
    }
    return true;
}

// True when `key` holds `name` with exactly this type and data.
bool value_equals(HKEY key, const std::wstring& name, const RegistryValueData& want) {
    DWORD type = 0;
    DWORD size = 0;
    if (::RegQueryValueExW(key, name.c_str(), nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        type != want.type || size != want.data.size()) {
        return false;
    }
    std::vector<std::byte> data(size);
    DWORD got = size;
    return ::RegQueryValueExW(key, name.c_str(), nullptr, &type, reinterpret_cast<BYTE*>(data.data()), &got) ==
               ERROR_SUCCESS &&
           type == want.type && got == size && data == want.data;
}

Status write_node_to(HKEY parent, const std::wstring& name, const snapshot::RegKeyNode& n, bool overwrite,
                     std::size_t depth, const std::wstring& display, std::vector<std::wstring>& kept) {
    if (depth > k_max_depth) {
        return fail(Errc::invalid_argument, "registry archive too deep");
    }
    wil::unique_hkey key;
    DWORD disposition = 0;
    const DWORD options = n.is_link ? REG_OPTION_CREATE_LINK : REG_OPTION_NON_VOLATILE;
    REGSAM access = KEY_ALL_ACCESS | KEY_WOW64_64KEY | (n.is_link ? KEY_CREATE_LINK : 0);
    LSTATUS rc = ::RegCreateKeyExW(parent, name.c_str(), 0, nullptr, options, access, nullptr, &key, &disposition);
    if (rc != ERROR_SUCCESS && n.is_link) {
        // The link already exists: open the link itself, never its target.
        rc = ::RegOpenKeyExW(parent, name.c_str(), REG_OPTION_OPEN_LINK, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &key);
        disposition = REG_OPENED_EXISTING_KEY;
    }
    if (rc != ERROR_SUCCESS) {
        return fail_win32(static_cast<std::uint32_t>(rc), "create registry key " + str::to_utf8(name));
    }
    for (const auto& v : n.values) {
        if (!overwrite && disposition == REG_OPENED_EXISTING_KEY) {
            DWORD type = 0;
            if (::RegQueryValueExW(key.get(), v.name.c_str(), nullptr, &type, nullptr, nullptr) == ERROR_SUCCESS) {
                // Already as archived, or changed since: kept either way, reported when changed.
                if (!value_equals(key.get(), v.name, v.value)) {
                    kept.push_back(display + L"\\" + (v.name.empty() ? std::wstring(L"(Default)") : v.name));
                }
                continue;
            }
        }
        rc = ::RegSetValueExW(key.get(), v.name.c_str(), 0, v.value.type,
                              reinterpret_cast<const BYTE*>(v.value.data.data()),
                              static_cast<DWORD>(v.value.data.size()));
        if (rc != ERROR_SUCCESS) {
            return fail_win32(static_cast<std::uint32_t>(rc), "set registry value " + str::to_utf8(v.name));
        }
    }
    if (n.is_link) {
        return {};
    }
    for (const auto& c : n.children) {
        UM_TRY(write_node_to(key.get(), c.name, c, overwrite, depth + 1, display + L"\\" + c.name, kept));
    }
    return {};
}

}  // namespace

std::vector<std::byte> serialize_registry_tree(const snapshot::RegKeyNode& node) {
    Out o;
    for (const char c : k_magic) o.u8(static_cast<std::uint8_t>(c));
    write_node(o, node);
    return std::move(o.bytes);
}

Result<snapshot::RegKeyNode> deserialize_registry_tree(std::span<const std::byte> data) {
    In in(data);
    if (!in.skip_magic()) {
        return fail(Errc::parse_error, "not a registry archive");
    }
    snapshot::RegKeyNode root;
    if (!read_node(in, root, 0) || !in.done()) {
        return fail(Errc::parse_error, "registry archive is malformed");
    }
    return root;
}

Result<snapshot::RegKeyNode> read_registry_tree(std::wstring_view key_path) {
    const std::wstring path(key_path);
    const std::vector<snapshot::RegistryRoot> roots{{path, path}};
    snapshot::SnapshotOptions opts;
    opts.threads = 1;
    UM_TRY_ASSIGN(auto snap, snapshot::take_registry_snapshot(roots, opts));
    if (!snap.roots.front().node) {
        return fail(Errc::not_found, "registry key does not exist: " + str::to_utf8(path));
    }
    if (snap.errors != 0) {
        return fail(Errc::access_denied, "registry key could not be read completely: " + str::to_utf8(path));
    }
    auto node = std::move(*snap.roots.front().node);
    node.name = std::wstring(regpath::split_root(regpath::normalize(path)).subkey);
    return node;
}

Status write_registry_tree(std::wstring_view key_path, const snapshot::RegKeyNode& node, bool overwrite_values) {
    UM_TRY_ASSIGN(const auto target, snapshot::resolve_registry_root(key_path));
    if (target.subkey.empty()) {
        return fail(Errc::invalid_argument, "refusing to write a registry archive over a hive root");
    }
    std::vector<std::wstring> kept;
    UM_TRY(write_node_to(static_cast<HKEY>(target.hkey_root), target.subkey, node, overwrite_values, 0,
                         std::wstring(key_path), kept));
    if (!kept.empty()) {
        std::string list;
        for (std::size_t i = 0; i < kept.size() && i < 5; ++i) list += (i == 0 ? "" : "; ") + str::to_utf8(kept[i]);
        if (kept.size() > 5) list += "; ...";
        return fail(Errc::conflict, "skipped: exists (" + std::to_string(kept.size()) +
                                        " registry value(s) changed since the archive were kept; restore with "
                                        "overwrite to replace them): " +
                                        list);
    }
    return {};
}

}  // namespace unmark::vault
