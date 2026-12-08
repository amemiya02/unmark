#include "unmark/uninstall/leftovers.hpp"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <cwctype>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/snapshot/registry_snapshot.hpp"
#include "unmark/uninstall/shared_components.hpp"

namespace unmark::uninstall {

namespace {

using nlohmann::json;

constexpr std::size_t k_max_size_walk = 20'000;  // entries visited to estimate a directory size

std::wstring known(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    std::wstring out;
    if (SUCCEEDED(::SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &raw)) && raw != nullptr) {
        out = path::normalize(raw);
    }
    ::CoTaskMemFree(raw);
    return out;
}

std::wstring alnum_lower(std::wstring_view s) {
    std::wstring out;
    for (const wchar_t c : s) {
        if (std::iswalnum(c) != 0) out.push_back(c);
    }
    return str::to_lower(out);
}

// Names that are containers of many vendors and never a leftover by themselves.
bool generic_name(const std::wstring& norm) {
    static const std::vector<std::wstring> k_generic{
        L"microsoft", L"windows", L"packages", L"temp", L"tmp", L"cache", L"caches", L"logs", L"log",
        L"programs", L"common", L"commonfiles", L"crashdumps", L"crashpad", L"google", L"mozilla",
        L"apple", L"adobe", L"intel", L"nvidia", L"amd", L"oracle", L"java", L"python", L"node", L"npm",
    };
    return norm.size() < 3 || std::find(k_generic.begin(), k_generic.end(), norm) != k_generic.end();
}

struct Signals {
    std::wstring product;      // alnum-lowercase
    std::wstring publisher;
    std::wstring install_leaf;
    std::vector<std::wstring> product_tokens;
    std::vector<std::wstring> publisher_tokens;
    std::vector<std::wstring> guids;  // upper-cased without braces
    FileTime installed_at = 0;
};

Signals build_signals(const LeftoverQuery& q) {
    Signals s;
    const auto& session = q.session;
    const std::wstring product = session.product_name.empty() ? session.display_name : session.product_name;
    s.product = alnum_lower(product);
    s.publisher = alnum_lower(session.publisher);
    if (!session.install_location.empty()) {
        s.install_leaf = alnum_lower(path::filename(path::normalize(session.install_location)));
    }
    for (auto& t : str::name_tokens(product, 4)) {
        if (!generic_name(t) && t != L"setup" && t != L"installer") s.product_tokens.push_back(std::move(t));
    }
    for (auto& t : str::name_tokens(session.publisher, 4)) {
        if (!generic_name(t) && t != L"corporation" && t != L"software" && t != L"limited")
            s.publisher_tokens.push_back(std::move(t));
    }
    auto add_guid = [&](std::wstring g) {
        std::erase(g, L'{');
        std::erase(g, L'}');
        if (g.size() == 36) s.guids.push_back(str::to_upper(g));
    };
    add_guid(session.msi_product_code);
    for (const auto& g : q.guid_tokens) add_guid(g);
    s.installed_at = session.started_at;
    return s;
}

struct Score {
    int value = 0;
    std::vector<std::string> signals;
    bool publisher_container = false;  // matches only the publisher: look one level deeper
};

// True when `name` begins with the product word `token` and the word ends right there: at a
// separator, a digit or a camel-case hump ("ContosoCache"), not inside a longer word
// ("Photographs" for "photo").
bool starts_with_word(std::wstring_view name, const std::wstring& token) {
    std::size_t matched = 0;
    std::size_t i = 0;
    for (; i < name.size() && matched < token.size(); ++i) {
        if (std::iswalnum(name[i]) == 0) continue;
        if (std::towlower(name[i]) != token[matched]) return false;
        ++matched;
    }
    if (matched < token.size() || i == 0) return false;
    if (i == name.size()) return true;
    const wchar_t prev = name[i - 1];
    const wchar_t next = name[i];
    return std::iswalnum(next) == 0 || (std::iswdigit(next) != 0 && std::iswdigit(prev) == 0) ||
           (std::iswupper(next) != 0 && std::iswlower(prev) != 0);
}

Score score_name(std::wstring_view name, FileTime last_write, const Signals& s, bool inside_publisher) {
    Score sc;
    const auto norm = alnum_lower(name);
    const auto upper = str::to_upper(name);
    for (const auto& g : s.guids) {
        if (upper.find(g) != std::wstring::npos) {
            sc.value += 70;
            sc.signals.push_back("contains the product code or a registered CLSID");
            break;
        }
    }
    if (!generic_name(norm)) {
        if (!s.product.empty() && (norm == s.product || (!s.install_leaf.empty() && norm == s.install_leaf))) {
            sc.value += 60;
            sc.signals.push_back("name matches the product");
        } else {
            const auto tokens = str::name_tokens(name, 4);
            const bool token = std::any_of(s.product_tokens.begin(), s.product_tokens.end(), [&](const std::wstring& t) {
                return std::find(tokens.begin(), tokens.end(), t) != tokens.end() || starts_with_word(name, t);
            });
            if (token) {
                sc.value += 35;
                sc.signals.push_back("name contains a product word");
            }
            if (!s.publisher.empty() && (norm == s.publisher ||
                                         std::any_of(s.publisher_tokens.begin(), s.publisher_tokens.end(),
                                                     [&](const std::wstring& t) { return norm == t; }))) {
                sc.value += 25;
                sc.publisher_container = true;
                sc.signals.push_back("name matches the publisher");
            }
        }
    }
    if (inside_publisher && sc.value > 0) {
        sc.value += 15;
        sc.signals.push_back("inside the publisher's folder");
    }
    if (sc.value > 0 && s.installed_at != 0) {
        if (last_write >= s.installed_at) {
            sc.value += 15;
            sc.signals.push_back("modified after the install");
        } else {
            sc.value -= 40;  // existed before this product was installed
            sc.signals.push_back("last modified before the install");
        }
    }
    sc.value = std::clamp(sc.value, 0, 100);
    return sc;
}

Confidence confidence_of(int score) {
    return score >= 80 ? Confidence::high : score >= 50 ? Confidence::medium : Confidence::low;
}

std::uint64_t directory_size(const std::wstring& dir) {
    std::uint64_t total = 0;
    std::size_t visited = 0;
    std::vector<std::wstring> stack{dir};
    while (!stack.empty() && visited < k_max_size_walk) {
        const auto d = std::move(stack.back());
        stack.pop_back();
        WIN32_FIND_DATAW fd{};
        HANDLE h = ::FindFirstFileExW((path::to_extended(d) + L"\\*").c_str(), FindExInfoBasic, &fd,
                                      FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            const std::wstring_view n = fd.cFileName;
            if (n == L"." || n == L"..") continue;
            ++visited;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                stack.push_back(path::join(d, n));
            } else {
                total += (static_cast<std::uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
            }
        } while (::FindNextFileW(h, &fd) && visited < k_max_size_walk);
        ::FindClose(h);
    }
    return total;
}

bool in_manifest(const std::wstring& key, const std::set<std::wstring>& manifest) {
    if (manifest.contains(key)) return true;
    // Anything inside a manifest directory is handled by stage 3 already.
    std::wstring_view cur = key;
    while (!cur.empty()) {
        cur = path::parent(cur);
        if (!cur.empty() && manifest.contains(std::wstring(cur))) return true;
    }
    return false;
}

void scan_file_root(const std::wstring& root, const Signals& s, const LeftoverQuery& q,
                    const track::NoiseFilter& noise, std::vector<LeftoverFinding>& out, int depth,
                    bool inside_publisher) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = ::FindFirstFileExW((path::to_extended(root) + L"\\*").c_str(), FindExInfoBasic, &fd,
                                  FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        const std::wstring_view name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        const auto full = path::join(root, name);
        const auto key = path::key(full);
        const bool is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        const bool is_link = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if (in_manifest(key, q.manifest_keys) || noise.evaluate_file(full).excluded ||
            (is_dir && is_protected_directory(full))) {
            continue;
        }
        const FileTime lw = filetime_from_parts(fd.ftLastWriteTime.dwLowDateTime, fd.ftLastWriteTime.dwHighDateTime);
        const auto sc = score_name(name, lw, s, inside_publisher);
        if (sc.publisher_container && is_dir && !is_link && depth == 0) {
            scan_file_root(full, s, q, noise, out, depth + 1, true);
            continue;  // the vendor folder itself is shared by the vendor's products
        }
        if (sc.value < 30) continue;
        LeftoverFinding f;
        f.path = full;
        f.kind = is_dir ? LeftoverKind::directory : LeftoverKind::file;
        f.score = sc.value;
        f.confidence = confidence_of(sc.value);
        f.signals = sc.signals;
        f.last_write = lw;
        f.size_bytes = is_dir ? (is_link ? 0 : directory_size(full))
                              : ((static_cast<std::uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow);
        out.push_back(std::move(f));
    } while (::FindNextFileW(h, &fd));
    ::FindClose(h);
}

void scan_registry_root(const std::wstring& root, const Signals& s, const LeftoverQuery& q,
                        const track::NoiseFilter& noise, std::vector<LeftoverFinding>& out, int depth,
                        bool inside_publisher) {
    const auto target = snapshot::resolve_registry_root(root);
    if (!target) return;
    wil::unique_hkey key;
    if (::RegOpenKeyExW(static_cast<HKEY>(target->hkey_root), target->subkey.c_str(), 0,
                        KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        return;
    }
    wchar_t name[256];
    for (DWORD i = 0;; ++i) {
        DWORD len = 256;
        FILETIME ft{};
        if (::RegEnumKeyExW(key.get(), i, name, &len, nullptr, nullptr, nullptr, &ft) != ERROR_SUCCESS) break;
        const std::wstring child(name, len);
        const auto full = root + L"\\" + child;
        if (in_manifest(regpath::key(full), q.manifest_keys) || noise.evaluate_registry(full).excluded) continue;
        const auto sc = score_name(child, filetime_from_parts(ft.dwLowDateTime, ft.dwHighDateTime), s, inside_publisher);
        if (sc.publisher_container && depth == 0) {
            scan_registry_root(full, s, q, noise, out, depth + 1, true);
            continue;
        }
        if (sc.value < 30) continue;
        LeftoverFinding f;
        f.path = full;
        f.kind = LeftoverKind::registry_key;
        f.score = sc.value;
        f.confidence = confidence_of(sc.value);
        f.signals = sc.signals;
        f.last_write = filetime_from_parts(ft.dwLowDateTime, ft.dwHighDateTime);
        out.push_back(std::move(f));
    }
}

}  // namespace

std::optional<std::wstring> profile_directory(const std::wstring& user_sid) {
    std::wstring value(MAX_PATH * 2, L'\0');
    DWORD size = static_cast<DWORD>(value.size() * sizeof(wchar_t));
    const auto key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + user_sid;
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"ProfileImagePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                       nullptr, value.data(), &size) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    value.resize(size / sizeof(wchar_t));
    while (!value.empty() && value.back() == L'\0') value.pop_back();
    return path::normalize(path::expand_environment(value));
}

std::vector<std::wstring> default_leftover_file_roots(const std::wstring& user_sid) {
    std::vector<std::wstring> roots;
    if (const auto profile = profile_directory(user_sid)) {
        for (const auto* sub : {L"AppData\\Roaming", L"AppData\\Local", L"AppData\\LocalLow", L"AppData\\Local\\Temp"}) {
            roots.push_back(*profile + L"\\" + sub);
        }
    }
    roots.push_back(known(FOLDERID_ProgramData));
    roots.push_back(known(FOLDERID_Windows) + L"\\Temp");
    return roots;
}

std::vector<std::wstring> default_leftover_registry_roots(const std::wstring& user_sid) {
    std::vector<std::wstring> roots{L"HKLM\\SOFTWARE", L"HKLM\\SOFTWARE\\WOW6432Node"};
    if (!user_sid.empty()) roots.push_back(L"HKU\\" + user_sid + L"\\Software");
    return roots;
}

bool is_generic_container_name(std::wstring_view name) { return generic_name(alnum_lower(name)); }

bool is_shared_registry_container(std::wstring_view name) {
    static constexpr std::array<std::wstring_view, 9> k_shared{
        L"CLASSES", L"POLICIES", L"MICROSOFT", L"WINDOWS", L"CLIENTS", L"REGISTEREDAPPLICATIONS",
        L"WOW6432NODE", L"WOW3264NODE", L"DEFAULTUSERENVIRONMENT",
    };
    const auto upper = str::to_upper(name);
    return std::find(k_shared.begin(), k_shared.end(), upper) != k_shared.end();
}

bool is_protected_registry_key(std::wstring_view raw) {
    const auto split = regpath::split_root(regpath::normalize(raw));
    std::vector<std::wstring> parts;
    for (const auto p : str::split(std::wstring_view(split.subkey), L'\\')) {
        if (!p.empty()) parts.push_back(str::to_upper(p));
    }
    const auto root = str::to_upper(split.root);
    std::size_t first = 0;  // index of the first vendor-level component
    if (root == L"HKLM" || root == L"HKCU") {
        if (parts.empty() || parts[0] != L"SOFTWARE") return true;
        first = 1;
    } else if (root == L"HKU") {
        if (parts.size() < 2 || parts[1] != L"SOFTWARE") return true;
        const auto& sid = parts[0];
        if (sid == L".DEFAULT" || sid == L"S-1-5-18" || sid == L"S-1-5-19" || sid == L"S-1-5-20" ||
            sid.ends_with(L"_CLASSES")) {
            return true;
        }
        first = 2;
    } else {
        return true;  // HKCR, HKCC, unknown roots
    }
    if (parts.size() > first && parts[first] == L"WOW6432NODE") ++first;
    return parts.size() <= first || is_shared_registry_container(parts[first]);
}

Result<std::vector<LeftoverFinding>> scan_leftovers(const LeftoverQuery& q, const track::NoiseFilter& noise) {
    const auto s = build_signals(q);
    if (s.product.empty() && s.guids.empty()) {
        return fail(Errc::precondition_failed, "the session has no product identity to match leftovers against");
    }
    std::vector<LeftoverFinding> out;
    const auto file_roots = q.file_roots.empty() ? default_leftover_file_roots(q.session.user_sid) : q.file_roots;
    for (const auto& root : file_roots) {
        if (!root.empty()) scan_file_root(path::normalize(root), s, q, noise, out, 0, false);
    }
    const auto reg_roots =
        q.registry_roots.empty() ? default_leftover_registry_roots(q.session.user_sid) : q.registry_roots;
    for (const auto& root : reg_roots) {
        scan_registry_root(regpath::normalize(root), s, q, noise, out, 0, false);
    }
    std::sort(out.begin(), out.end(), [](const LeftoverFinding& a, const LeftoverFinding& b) {
        return a.score != b.score ? a.score > b.score : a.path < b.path;
    });
    std::int64_t id = 1;
    for (auto& f : out) f.id = id++;
    return out;
}

json to_json(const LeftoverFinding& f) {
    json j = {{"findingId", f.id},
              {"path", str::to_utf8(f.path)},
              {"kind", f.kind == LeftoverKind::file ? "file" : f.kind == LeftoverKind::directory ? "directory"
                                                                                                  : "registry_key"},
              {"confidence", enum_name(f.confidence)},
              {"score", f.score},
              {"signals", f.signals},
              {"lastWrite", f.last_write != 0 ? json(to_iso8601(f.last_write)) : json(nullptr)}};
    j["sizeBytes"] = f.size_bytes ? json(*f.size_bytes) : json(nullptr);
    return j;
}

Result<LeftoverFinding> leftover_from_json(const json& j) {
    if (!j.is_object() || !j.contains("findingId") || !j.contains("path") || !j.contains("kind")) {
        return fail(Errc::parse_error, "malformed leftover finding");
    }
    LeftoverFinding f;
    f.id = j["findingId"].get<std::int64_t>();
    f.path = str::to_wide(j["path"].get<std::string>());
    const auto kind = j["kind"].get<std::string>();
    f.kind = kind == "file" ? LeftoverKind::file : kind == "directory" ? LeftoverKind::directory : LeftoverKind::registry_key;
    f.score = j.value("score", 0);
    f.confidence = enum_parse<Confidence>(j.value("confidence", std::string("low"))).value_or(Confidence::low);
    return f;
}

}  // namespace unmark::uninstall
