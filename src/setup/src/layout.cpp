#include "layout.hpp"

#include <windows.h>
#include <sddl.h>
#include <shlobj.h>

#include <wil/resource.h>

#include <algorithm>
#include <array>
#include <format>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/fs/trust.hpp"

namespace unmark::setup {

namespace {

constexpr std::uint64_t k_max_tree_entries = 100000;
constexpr int k_max_tree_depth = 32;

std::string u8(std::wstring_view w) { return str::to_utf8(w); }
std::wstring ext(const std::wstring& p) { return path::to_extended(path::normalize(p)); }

std::wstring known_folder(REFKNOWNFOLDERID id, const wchar_t* fallback) {
    PWSTR p = nullptr;
    std::wstring out = fallback;
    if (SUCCEEDED(::SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &p)) && p != nullptr) out = p;
    ::CoTaskMemFree(p);
    return path::normalize(out);
}

std::wstring random_hex(std::size_t bytes) {
    std::array<std::byte, 32> buf{};
    if (!crypto::random_bytes(std::span(buf.data(), std::min(bytes, buf.size())))) {
        // CNG failure is not expected; a UUID still gives an unpredictable name.
        return str::to_wide(new_uuid()).substr(0, bytes * 2);
    }
    return str::to_wide(str::hex_encode(std::span<const std::byte>(buf.data(), std::min(bytes, buf.size()))));
}

// Enumerates the children of `dir` (without "." and ".."). Stops early when `fn` fails.
template <class Fn>
Status for_each_child(const std::wstring& dir, Fn&& fn) {
    WIN32_FIND_DATAW fd{};
    wil::unique_hfind find(::FindFirstFileExW(ext(dir + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch,
                                              nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!find) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES) return {};
        return fail_win32(err, "enumerate " + u8(dir));
    }
    do {
        const std::wstring_view name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        UM_TRY(fn(fd));
    } while (::FindNextFileW(find.get(), &fd));
    const DWORD err = ::GetLastError();
    if (err != ERROR_NO_MORE_FILES) return fail_win32(err, "enumerate " + u8(dir));
    return {};
}

Status check_directory_root(const std::wstring& dir) {
    const DWORD attrs = ::GetFileAttributesW(ext(dir).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return fail_win32("open " + u8(dir));
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return fail(Errc::precondition_failed, "the package directory is a junction or symbolic link: " + u8(dir));
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) return fail(Errc::invalid_argument, "not a directory: " + u8(dir));
    return {};
}

Status scan_impl(const std::wstring& dir, int depth, TreeStats& stats) {
    if (depth > k_max_tree_depth) return fail(Errc::precondition_failed, "directory tree too deep: " + u8(dir));
    return for_each_child(dir, [&](const WIN32_FIND_DATAW& fd) -> Status {
        const std::wstring child = dir + L"\\" + fd.cFileName;
        if (stats.files + stats.directories >= k_max_tree_entries) {
            return fail(Errc::precondition_failed, "too many files below " + u8(dir));
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return fail(Errc::precondition_failed, "reparse point (junction or symbolic link) in package: " + u8(child));
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            ++stats.directories;
            return scan_impl(child, depth + 1, stats);
        }
        ++stats.files;
        stats.bytes += (static_cast<std::uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
        return {};
    });
}

Status copy_impl(const std::wstring& from, const std::wstring& to, int depth, TreeStats& stats) {
    if (depth > k_max_tree_depth) return fail(Errc::precondition_failed, "directory tree too deep: " + u8(from));
    if (depth > 0 && !::CreateDirectoryW(ext(to).c_str(), nullptr)) return fail_win32("create " + u8(to));
    return for_each_child(from, [&](const WIN32_FIND_DATAW& fd) -> Status {
        const std::wstring src = from + L"\\" + fd.cFileName;
        const std::wstring dst = to + L"\\" + fd.cFileName;
        if (stats.files + stats.directories >= k_max_tree_entries) {
            return fail(Errc::precondition_failed, "too many files below " + u8(from));
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return fail(Errc::precondition_failed, "reparse point (junction or symbolic link) in package: " + u8(src));
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            ++stats.directories;
            return copy_impl(src, dst, depth + 1, stats);
        }
        UM_TRY(copy_file_no_follow(src, dst));
        ++stats.files;
        stats.bytes += (static_cast<std::uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
        return {};
    });
}

void handle_undeletable(const std::wstring& file, const RemoveOptions& o, RemoveReport& r) {
    if (!o.trash_dir.empty()) {
        const std::wstring target = o.trash_dir + L"\\" + random_hex(8) + L".del";
        if (::MoveFileExW(ext(file).c_str(), ext(target).c_str(), 0)) {
            ++r.moved_to_trash;  // the owner of the trash directory deletes it later
            if (o.reboot_fallback && ::MoveFileExW(ext(target).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                ++r.scheduled;
            }
            return;
        }
        // With a trash directory nothing is ever scheduled under its own name: a later
        // install could reuse that name before the restart.
        r.failed.push_back(file);
        return;
    }
    if (o.reboot_fallback && ::MoveFileExW(ext(file).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
        ++r.scheduled;
        return;
    }
    r.failed.push_back(file);
}

void remove_impl(const std::wstring& p, const RemoveOptions& o, RemoveReport& r, int depth) {
    const DWORD attrs = ::GetFileAttributesW(ext(p).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) r.failed.push_back(p);
        return;
    }
    const bool is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 && (attrs & FILE_ATTRIBUTE_READONLY) != 0) {
        ::SetFileAttributesW(ext(p).c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        // The link itself only: RemoveDirectoryW / DeleteFileW never touch a link's target.
        if (is_dir ? ::RemoveDirectoryW(ext(p).c_str()) : ::DeleteFileW(ext(p).c_str())) {
            ++r.deleted;
        } else {
            r.failed.push_back(p);
        }
        return;
    }
    if (!is_dir) {
        if (::DeleteFileW(ext(p).c_str())) {
            ++r.deleted;
        } else {
            handle_undeletable(p, o, r);
        }
        return;
    }
    if (depth <= k_max_tree_depth) {
        std::vector<std::wstring> children;
        if (!for_each_child(p, [&](const WIN32_FIND_DATAW& fd) -> Status {
                children.push_back(p + L"\\" + fd.cFileName);
                return {};
            })) {
            r.failed.push_back(p);
            return;
        }
        for (const auto& c : children) remove_impl(c, o, r, depth + 1);
    }
    if (::RemoveDirectoryW(ext(p).c_str())) {
        ++r.deleted;
    } else if (o.reboot_fallback && o.reboot_directories &&
               ::MoveFileExW(ext(p).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
        ++r.scheduled;  // processed after the files scheduled before it; only an empty directory goes
    } else {
        r.failed.push_back(p);
    }
}

}  // namespace

// ---- paths -------------------------------------------------------------------------------------

bool is_inside(std::wstring_view raw_path, std::wstring_view raw_root, bool allow_equal) {
    const auto p = path::normalize(raw_path);
    const auto r = path::normalize(raw_root);
    if (!path::is_absolute(p) || !path::is_absolute(r)) return false;
    return path::is_under(path::key(p), path::key(r), allow_equal);
}

std::wstring default_install_root() { return known_folder(FOLDERID_ProgramFiles, L"C:\\Program Files") + L"\\Unmark"; }
std::wstring default_data_dir() { return known_folder(FOLDERID_ProgramData, L"C:\\ProgramData") + L"\\Unmark"; }
std::wstring common_programs_directory() {
    return known_folder(FOLDERID_CommonPrograms, L"C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs");
}

std::wstring system_directory() {
    wchar_t buf[MAX_PATH]{};
    const UINT n = ::GetSystemDirectoryW(buf, MAX_PATH);
    return path::normalize(n > 0 && n < MAX_PATH ? std::wstring(buf, n) : std::wstring(L"C:\\Windows\\System32"));
}

std::wstring windows_temp_directory() {
    wchar_t buf[MAX_PATH]{};
    const UINT n = ::GetSystemWindowsDirectoryW(buf, MAX_PATH);
    return path::normalize(n > 0 && n < MAX_PATH ? std::wstring(buf, n) : std::wstring(L"C:\\Windows")) + L"\\Temp";
}

std::wstring own_image_path() {
    std::wstring buf(32768, L'\0');
    buf.resize(::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size())));
    return path::normalize(buf);
}

std::wstring Layout::staging_dir(const Version& v) const { return root + L"\\.staging-" + v.wtext(); }
std::wstring Layout::legacy_version_dir(const Version& v) const { return root + L"\\" + v.wtext(); }

namespace {
bool is_hex_suffix(std::wstring_view suffix) noexcept {
    return !suffix.empty() && suffix.size() <= 32 &&
           suffix.find_first_not_of(L"0123456789abcdef") == std::wstring_view::npos;
}
}  // namespace

RootEntry classify_root_entry(std::wstring_view name) {
    RootEntry e;
    constexpr std::wstring_view new_staging = L".staging-";
    if (name.starts_with(new_staging)) {
        if (auto v = parse_version(name.substr(new_staging.size()))) {
            e.kind = EntryKind::staging;
            e.version = std::move(v);
        }
        return e;
    }
    constexpr std::wstring_view backup = L".backup-";
    if (name.starts_with(backup)) {
        if (is_hex_suffix(name.substr(backup.size()))) e.kind = EntryKind::backup;
        return e;
    }
    constexpr std::wstring_view failed = L".failed-";
    if (name.starts_with(failed)) {
        if (is_hex_suffix(name.substr(failed.size()))) e.kind = EntryKind::backup;
        return e;
    }
    // Legacy 0.1.x suffixes first: "1.0.0-rc.1.partial" would also parse as a pre-release version.
    constexpr std::wstring_view legacy_staging = L".partial";
    if (name.ends_with(legacy_staging)) {
        if (auto v = parse_version(name.substr(0, name.size() - legacy_staging.size()))) {
            e.kind = EntryKind::staging;
            e.version = std::move(v);
        }
        return e;
    }
    constexpr std::wstring_view retired = L".retired-";
    if (const auto pos = name.find(retired); pos != std::wstring_view::npos) {
        const auto suffix = name.substr(pos + retired.size());
        if (auto v = parse_version(name.substr(0, pos)); v && is_hex_suffix(suffix)) {
            e.kind = EntryKind::retired;
            e.version = std::move(v);
        }
        return e;
    }
    if (auto v = parse_version(name)) {
        e.kind = EntryKind::version;
        e.version = std::move(v);
    }
    return e;
}

// ---- package trees -----------------------------------------------------------------------------

Result<TreeStats> scan_tree(const std::wstring& raw) {
    const auto dir = path::normalize(raw);
    UM_TRY(check_directory_root(dir));
    TreeStats stats;
    UM_TRY(scan_impl(dir, 0, stats));
    return stats;
}

Result<TreeStats> validate_package(const std::wstring& raw) {
    const auto dir = path::normalize(raw);
    // Only the package's own entries: a package extracted into a folder holding other files
    // (Downloads) would otherwise copy them into a Users-readable Program Files tree.
    UM_TRY(for_each_child(dir, [&](const WIN32_FIND_DATAW& fd) -> Status {
        for (const wchar_t* allowed : k_package_entries) {
            if (str::iequals(fd.cFileName, allowed)) return {};
        }
        return fail(Errc::precondition_failed,
                    "the package folder contains '" + u8(fd.cFileName) +
                        "', which is not part of Unmark. Extract the release zip into an empty folder and run "
                        "unmark-setup.exe from there.");
    }));
    UM_TRY_ASSIGN(auto stats, scan_tree(dir));
    for (const wchar_t* rel : k_required_files) {
        const auto file = dir + L"\\" + rel;
        const DWORD attrs = ::GetFileAttributesW(ext(file).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            return fail(Errc::not_found, "the package is incomplete: " + u8(rel) + " is missing");
        }
    }
    return stats;
}

Status copy_file_no_follow(const std::wstring& from, const std::wstring& to) {
    UM_TRY_ASSIGN(auto src, fs::open_verified(path::normalize(from), GENERIC_READ, FILE_SHARE_READ,
                                              FILE_FLAG_SEQUENTIAL_SCAN));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(src.get(), &info)) return fail_win32("query " + u8(from));
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return fail(Errc::precondition_failed, "not a regular file: " + u8(from));
    }
    if (info.nNumberOfLinks != 1) {
        return fail(Errc::precondition_failed, "the file has other hard links: " + u8(from));
    }
    wil::unique_hfile dst(::CreateFileW(ext(to).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!dst) return fail_win32("create " + u8(to));
    std::vector<std::byte> buf(1024 * 1024);
    for (;;) {
        DWORD read = 0;
        if (!::ReadFile(src.get(), buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr)) {
            return fail_win32("read " + u8(from));
        }
        if (read == 0) break;
        DWORD written = 0;
        if (!::WriteFile(dst.get(), buf.data(), read, &written, nullptr) || written != read) {
            return fail_win32("write " + u8(to));
        }
    }
    ::SetFileTime(dst.get(), nullptr, nullptr, &info.ftLastWriteTime);
    if (!::FlushFileBuffers(dst.get())) return fail_win32("flush " + u8(to));
    return {};
}

Result<TreeStats> copy_tree(const std::wstring& raw_from, const std::wstring& raw_to, const wchar_t* sddl) {
    const auto from = path::normalize(raw_from);
    const auto to = path::normalize(raw_to);
    UM_TRY(check_directory_root(from));
    UM_TRY(create_directory_with_sddl(to, sddl));
    TreeStats stats;
    UM_TRY(copy_impl(from, to, 0, stats));
    return stats;
}

RemoveReport remove_tree(const std::wstring& raw, const RemoveOptions& options) {
    RemoveReport report;
    remove_impl(path::normalize(raw), options, report, 0);
    return report;
}

// ---- directories -------------------------------------------------------------------------------

Status create_directory_with_sddl(const std::wstring& raw, const wchar_t* sddl) {
    const auto dir = ext(raw);
    if (sddl == nullptr) {
        if (!::CreateDirectoryW(dir.c_str(), nullptr)) return fail_win32("create " + u8(raw));
        return {};
    }
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        return fail_win32("ConvertStringSecurityDescriptorToSecurityDescriptor");
    }
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    if (::CreateDirectoryW(dir.c_str(), &sa)) return {};
    DWORD err = ::GetLastError();
    if (err == ERROR_INVALID_OWNER) {
        // The token cannot assign that owner: keep the protected DACL, take the default owner.
        std::wstring without_owner(sddl);
        if (const auto pos = without_owner.find(L"D:"); without_owner.starts_with(L"O:") && pos != std::wstring::npos) {
            without_owner = without_owner.substr(pos);
        }
        PSECURITY_DESCRIPTOR sd2 = nullptr;
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(without_owner.c_str(), SDDL_REVISION_1, &sd2,
                                                                    nullptr)) {
            return fail_win32("ConvertStringSecurityDescriptorToSecurityDescriptor");
        }
        auto free_sd2 = wil::scope_exit([&] { ::LocalFree(sd2); });
        SECURITY_ATTRIBUTES sa2{sizeof(sa2), sd2, FALSE};
        if (::CreateDirectoryW(dir.c_str(), &sa2)) return {};
        err = ::GetLastError();
    }
    return fail_win32(err, "create " + u8(raw));
}

Result<std::wstring> create_private_directory(const std::wstring& parent, std::wstring_view prefix, const wchar_t* sddl) {
    const auto base = path::normalize(parent);
    for (int attempt = 0; attempt < 4; ++attempt) {
        const auto dir = base + L"\\" + std::wstring(prefix) + random_hex(8);
        auto st = create_directory_with_sddl(dir, sddl);
        if (st) return dir;
        if (!st.error().is_win32(ERROR_ALREADY_EXISTS)) return std::unexpected(st.error());
    }
    return fail(Errc::conflict, "cannot create a private directory below " + u8(base));
}

Status secure_install_root(const std::wstring& raw, bool enforce, std::wstring* moved_aside) {
    const auto root = path::normalize(raw);
    if (!enforce) return fs::ensure_directory(root);
    for (int attempt = 0; attempt < 4; ++attempt) {
        const DWORD attrs = ::GetFileAttributesW(ext(root).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            auto st = create_directory_with_sddl(root, k_sddl_install_root);
            if (st) return {};  // born with its final DACL
            if (!st.error().is_win32(ERROR_ALREADY_EXISTS)) return st;
            continue;  // someone created the name in between: inspect it
        }
        const bool trusted = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                             fs::object_is_admin_controlled(root).value_or(false);
        if (trusted) return {};
        const auto aside = root + L".untrusted-" + str::to_wide(new_uuid());
        if (!::MoveFileExW(ext(root).c_str(), ext(aside).c_str(), 0)) {
            return fail_win32("the install directory " + u8(root) +
                              " is not writable by administrators only, and it cannot be moved aside");
        }
        if (moved_aside != nullptr) *moved_aside = aside;
    }
    return fail(Errc::integrity_violation, "the install directory could not be created or verified safely");
}

bool same_volume(const std::wstring& a, const std::wstring& b) {
    wchar_t va[MAX_PATH]{};
    wchar_t vb[MAX_PATH]{};
    if (!::GetVolumePathNameW(path::normalize(a).c_str(), va, MAX_PATH) ||
        !::GetVolumePathNameW(path::normalize(b).c_str(), vb, MAX_PATH)) {
        return false;
    }
    return str::iequals(va, vb);
}

Result<Version> read_file_version(const std::wstring& file) {
    DWORD ignored = 0;
    const DWORD size = ::GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, file.c_str(), &ignored);
    if (size == 0) return fail_win32("GetFileVersionInfoSize " + u8(file));
    std::vector<std::byte> data(size);
    if (!::GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, file.c_str(), 0, size, data.data())) {
        return fail_win32("GetFileVersionInfo " + u8(file));
    }
    VS_FIXEDFILEINFO* fixed = nullptr;
    UINT len = 0;
    if (!::VerQueryValueW(data.data(), L"\\", reinterpret_cast<void**>(&fixed), &len) || fixed == nullptr ||
        len < sizeof(VS_FIXEDFILEINFO) || fixed->dwSignature != 0xFEEF04BD) {
        return fail(Errc::parse_error, "no VERSIONINFO in " + u8(file));
    }
    Version v;
    v.major = HIWORD(fixed->dwFileVersionMS);
    v.minor = LOWORD(fixed->dwFileVersionMS);
    v.patch = HIWORD(fixed->dwFileVersionLS);
    return v;
}

}  // namespace unmark::setup
