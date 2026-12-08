#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <algorithm>
#include <chrono>

#include <wil/resource.h>

#include "test_support.hpp"
#include "unmark/core/security.hpp"
#include "unmark/snapshot/registry_classifier.hpp"
#include "unmark/snapshot/registry_snapshot.hpp"
#include "unmark/track/noise_filter.hpp"

using namespace unmark;
using namespace unmark::snapshot;

namespace {

// HKCU\Software\UnmarkTests\<uuid>, deleted recursively on scope exit.
class RegistrySandbox {
public:
    RegistrySandbox() : subkey_(L"Software\\UnmarkTests\\" + str::to_wide(new_uuid())) {
        REQUIRE(::RegCreateKeyExW(HKEY_CURRENT_USER, subkey_.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key_,
                                  nullptr) == ERROR_SUCCESS);
    }
    ~RegistrySandbox() {
        key_.reset();
        ::RegDeleteTreeW(HKEY_CURRENT_USER, subkey_.c_str());
        ::RegDeleteKeyW(HKEY_CURRENT_USER, subkey_.c_str());
    }
    [[nodiscard]] std::wstring path() const { return L"HKCU\\" + subkey_; }

    void set(const std::wstring& rel, const std::wstring& name, DWORD type, const void* data, DWORD size) const {
        wil::unique_hkey k;
        REQUIRE(::RegCreateKeyExW(key_.get(), rel.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &k, nullptr) ==
                ERROR_SUCCESS);
        REQUIRE(::RegSetValueExW(k.get(), name.c_str(), 0, type, static_cast<const BYTE*>(data), size) == ERROR_SUCCESS);
    }
    void set_sz(const std::wstring& rel, const std::wstring& name, const std::wstring& v) const {
        set(rel, name, REG_SZ, v.c_str(), static_cast<DWORD>((v.size() + 1) * sizeof(wchar_t)));
    }
    void set_dword(const std::wstring& rel, const std::wstring& name, DWORD v) const {
        set(rel, name, REG_DWORD, &v, sizeof(v));
    }
    void remove_value(const std::wstring& rel, const std::wstring& name) const {
        REQUIRE(::RegDeleteKeyValueW(key_.get(), rel.empty() ? nullptr : rel.c_str(), name.c_str()) == ERROR_SUCCESS);
    }
    void remove_tree(const std::wstring& rel) const {
        // With a subkey argument RegDeleteTree removes that key as well.
        REQUIRE(::RegDeleteTreeW(key_.get(), rel.c_str()) == ERROR_SUCCESS);
    }

private:
    std::wstring subkey_;
    wil::unique_hkey key_;
};

const RegistryChange* find(const std::vector<RegistryChange>& changes, const std::wstring& key_suffix,
                           std::optional<std::wstring> value) {
    const auto it = std::find_if(changes.begin(), changes.end(), [&](const RegistryChange& c) {
        return str::iends_with(c.key_path, key_suffix) && c.value_name == value;
    });
    return it == changes.end() ? nullptr : &*it;
}

}  // namespace

TEST_CASE("registry snapshots diff with exact Before/After state", "[registry]") {
    RegistrySandbox box;
    const std::vector<std::byte> blob{std::byte{1}, std::byte{2}, std::byte{3}};
    box.set_sz(L"App", L"Name", L"one");
    box.set_dword(L"App", L"Counter", 1);
    box.set(L"App", L"Blob", REG_BINARY, blob.data(), 3);
    box.set(L"App", L"Empty", REG_SZ, L"", 0);  // zero-length data
    box.set_sz(L"App", L"", L"default-value");
    box.set_sz(L"App\\Settings", L"Theme", L"dark");
    box.set_sz(L"Doomed\\Child", L"x", L"y");

    const std::vector<RegistryRoot> roots{{box.path(), box.path()}};
    const auto before = take_registry_snapshot(roots);
    REQUIRE(before);
    CHECK(before->key_count == 5);  // root, App, App\Settings, Doomed, Doomed\Child
    CHECK(before->errors == 0);

    box.set_sz(L"App", L"Name", L"two");                    // modified
    box.remove_value(L"App", L"Counter");                   // deleted
    const DWORD one = 1;
    box.set(L"App", L"Blob", REG_DWORD, &one, sizeof(one)); // type change
    box.set_sz(L"App", L"Added", L"new");                   // created value
    box.set_sz(L"App\\New\\Deep", L"v", L"w");              // created subtree
    box.remove_tree(L"Doomed");                             // deleted subtree

    const auto after = take_registry_snapshot(roots);
    REQUIRE(after);
    const auto changes = diff_registry(*before, *after);

    const auto* name = find(changes, L"\\App", L"Name");
    REQUIRE(name);
    CHECK(name->op == OpType::modified);
    CHECK(value_as_string(*name->before) == L"one");
    CHECK(value_as_string(*name->after) == L"two");

    const auto* counter = find(changes, L"\\App", L"Counter");
    REQUIRE(counter);
    CHECK(counter->op == OpType::deleted);
    CHECK(value_as_dword(*counter->before) == 1u);
    CHECK_FALSE(counter->after.has_value());

    const auto* blob_change = find(changes, L"\\App", L"Blob");
    REQUIRE(blob_change);
    CHECK(blob_change->op == OpType::modified);
    CHECK(blob_change->before->type == REG_BINARY);
    CHECK(blob_change->before->data == blob);
    CHECK(blob_change->after->type == REG_DWORD);

    CHECK(find(changes, L"\\App", L"Added")->op == OpType::created);
    CHECK(find(changes, L"\\App\\New", std::nullopt)->op == OpType::created);
    CHECK(find(changes, L"\\App\\New\\Deep", std::nullopt)->op == OpType::created);
    CHECK(find(changes, L"\\App\\New\\Deep", L"v")->op == OpType::created);
    CHECK(find(changes, L"\\Doomed", std::nullopt)->op == OpType::deleted);
    const auto* doomed_value = find(changes, L"\\Doomed\\Child", L"x");
    REQUIRE(doomed_value);
    CHECK(doomed_value->op == OpType::deleted);
    CHECK(value_as_string(*doomed_value->before) == L"y");

    // Unchanged values produce nothing.
    CHECK_FALSE(find(changes, L"\\App", L"Empty"));
    CHECK_FALSE(find(changes, L"\\App", L""));
    CHECK_FALSE(find(changes, L"\\App\\Settings", L"Theme"));
    CHECK(changes.size() == 10);  // 4 value changes in App, 3 New/Deep items, Doomed + Child + x

    // Exact single-value reads.
    const auto direct = read_registry_value(box.path() + L"\\App", L"Name");
    REQUIRE(direct);
    REQUIRE(direct->has_value());
    CHECK(value_as_string(**direct) == L"two");
    CHECK_FALSE(read_registry_value(box.path() + L"\\App", L"missing").value().has_value());
    CHECK_FALSE(read_registry_value(box.path() + L"\\NoSuchKey", L"x").value().has_value());
}

TEST_CASE("snapshot skip predicate prunes subtrees", "[registry]") {
    RegistrySandbox box;
    box.set_sz(L"Keep", L"a", L"1");
    box.set_sz(L"Noise\\Deep", L"b", L"2");
    SnapshotOptions opts;
    opts.skip_subtree = [](std::wstring_view p) { return str::iends_with(p, L"\\Noise"); };
    const std::vector<RegistryRoot> roots{{box.path(), box.path()}};
    const auto snap = take_registry_snapshot(roots, opts);
    REQUIRE(snap);
    CHECK(snap->key_count == 2);  // root + Keep
}

TEST_CASE("missing roots diff as empty trees", "[registry]") {
    RegistrySandbox box;
    const std::wstring missing = box.path() + L"\\LaterCreated";
    const std::vector<RegistryRoot> roots{{missing, missing}};
    const auto before = take_registry_snapshot(roots);
    REQUIRE(before);
    REQUIRE_FALSE(before->roots[0].node.has_value());
    box.set_sz(L"LaterCreated", L"v", L"x");
    const auto after = take_registry_snapshot(roots);
    REQUIRE(after);
    const auto changes = diff_registry(*before, *after);
    REQUIRE(changes.size() == 2);
    CHECK(changes[0].kind == RegistryArtifactKind::key);
    CHECK(changes[0].op == OpType::created);
}

TEST_CASE("HKLM\\SOFTWARE snapshot completes with both registry views", "[registry][perf]") {
    const std::vector<RegistryRoot> roots{{L"HKLM\\SOFTWARE", L"HKLM\\SOFTWARE"}};
    // Production configuration: subtrees the noise filter excludes entirely are not read.
    const auto filter = track::NoiseFilter::with_defaults(track::system_macros());
    REQUIRE(filter);
    SnapshotOptions opts;
    opts.skip_subtree = [&](std::wstring_view p) { return filter->excludes_registry_subtree(p); };
    const auto start = std::chrono::steady_clock::now();
    const auto snap = take_registry_snapshot(roots, opts);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
    REQUIRE(snap);
    WARN("HKLM\\SOFTWARE: " << snap->key_count << " keys, " << snap->value_count << " values, "
                            << snap->data_bytes / 1024 << " KiB, " << snap->errors << " unreadable, "
                            << elapsed.count() << " ms");
    CHECK(snap->key_count > 1000);
    CHECK(elapsed.count() < 120'000);

    // Parallel and sequential traversals produce identical trees.
    SnapshotOptions seq = opts;
    seq.threads = 1;
    const std::vector<RegistryRoot> small{{L"HKLM\\SOFTWARE\\Microsoft\\Windows NT", L"HKLM\\SOFTWARE\\Microsoft\\Windows NT"}};
    const auto p1 = take_registry_snapshot(small, opts);
    const auto p2 = take_registry_snapshot(small, seq);
    REQUIRE(p1);
    REQUIRE(p2);
    CHECK(p1->key_count == p2->key_count);
    CHECK(diff_registry(*p1, *p2).size() < 20);
    // The WOW6432Node subtree is part of the single 64-bit traversal.
    const auto& root = *snap->roots[0].node;
    CHECK(std::any_of(root.children.begin(), root.children.end(),
                      [](const RegKeyNode& n) { return str::iequals(n.name, L"WOW6432Node"); }));
    // An identical second snapshot diffs to (almost) nothing: background noise only.
    const auto again = take_registry_snapshot(roots, opts);
    REQUIRE(again);
    CHECK(diff_registry(*snap, *again).size() < 200);
}

TEST_CASE("registry symbolic links are recorded, not traversed", "[registry]") {
    RegistrySandbox box;
    box.set_sz(L"Target\\Sub", L"v", L"x");
    const auto sid = security::current_user_sid();
    REQUIRE(sid);
    // HKCU\...\<box>\Link -> \REGISTRY\USER\<sid>\...\<box>\Target
    const auto box_subkey = box.path().substr(5);  // strip "HKCU\"
    const std::wstring target = L"\\REGISTRY\\USER\\" + *sid + L"\\" + box_subkey + L"\\Target";
    const std::wstring link_subkey = box_subkey + L"\\Link";
    wil::unique_hkey link;
    const LSTATUS rc = ::RegCreateKeyExW(HKEY_CURRENT_USER, link_subkey.c_str(), 0, nullptr,
                                         REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE,
                                         KEY_ALL_ACCESS | KEY_CREATE_LINK, nullptr, &link, nullptr);
    if (rc != ERROR_SUCCESS) {
        SKIP("registry symbolic links cannot be created in this environment (" << rc << ")");
    }
    REQUIRE(::RegSetValueExW(link.get(), L"SymbolicLinkValue", 0, REG_LINK,
                             reinterpret_cast<const BYTE*>(target.data()),
                             static_cast<DWORD>(target.size() * sizeof(wchar_t))) == ERROR_SUCCESS);
    // Delete the link itself (not its target) when the test ends.
    auto cleanup = wil::scope_exit([&] {
        link.reset();
        wil::unique_hkey own;
        if (::RegOpenKeyExW(HKEY_CURRENT_USER, link_subkey.c_str(), REG_OPTION_OPEN_LINK, DELETE | KEY_WOW64_64KEY,
                            &own) == ERROR_SUCCESS) {
            ::RegDeleteKeyW(own.get(), L"");
        }
    });

    const std::vector<RegistryRoot> roots{{box.path(), box.path()}};
    const auto snap = take_registry_snapshot(roots);
    REQUIRE(snap);
    const auto& root = *snap->roots[0].node;
    const auto it = std::find_if(root.children.begin(), root.children.end(),
                                 [](const RegKeyNode& n) { return n.name == L"Link"; });
    REQUIRE(it != root.children.end());
    CHECK(it->is_link);
    CHECK(it->children.empty());  // the target subtree is not visited through the link
    // Keys: root, Link, Target, Target\Sub -> the Sub key is seen exactly once.
    CHECK(snap->key_count == 4);
}
