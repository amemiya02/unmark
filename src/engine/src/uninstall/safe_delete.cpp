#include "unmark/uninstall/safe_delete.hpp"

#include <windows.h>

#include <set>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/uninstall/official_uninstaller.hpp"

namespace unmark::uninstall {

namespace {

DeleteResult result(DeleteOutcome o, DWORD err, std::string msg) { return DeleteResult{o, err, std::move(msg), false}; }

DeleteOutcome classify(DWORD err) {
    switch (err) {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_DELETE_PENDING: return DeleteOutcome::not_found;
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
        case ERROR_USER_MAPPED_FILE: return DeleteOutcome::locked;
        case ERROR_DIR_NOT_EMPTY: return DeleteOutcome::not_empty;
        // STATUS_CANNOT_DELETE (a mapped image, e.g. a running executable) maps here too.
        case ERROR_ACCESS_DENIED: return DeleteOutcome::access_denied;
        default: return DeleteOutcome::failed;
    }
}

// Final path of an open handle in canonical display form ("C:\...").
std::optional<std::wstring> final_path(HANDLE h) {
    std::wstring buffer(1024, L'\0');
    for (int attempt = 0; attempt < 2; ++attempt) {
        const DWORD n = ::GetFinalPathNameByHandleW(h, buffer.data(), static_cast<DWORD>(buffer.size()),
                                                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n == 0) {
            return std::nullopt;
        }
        if (n < buffer.size()) {
            buffer.resize(n);
            return path::normalize(buffer);
        }
        buffer.assign(n + 1, L'\0');
    }
    return std::nullopt;
}

bool dispose(HANDLE h) {
    FILE_DISPOSITION_INFO_EX ex{};
    ex.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
               FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
    if (::SetFileInformationByHandle(h, FileDispositionInfoEx, &ex, sizeof(ex))) {
        return true;
    }
    const DWORD err = ::GetLastError();
    if (err != ERROR_INVALID_PARAMETER && err != ERROR_NOT_SUPPORTED && err != ERROR_INVALID_FUNCTION) {
        ::SetLastError(err);
        return false;
    }
    // File systems without the extended class (FAT, older SMB): clear read-only, then delete.
    FILE_BASIC_INFO basic{};
    if (::GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic)) &&
        (basic.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
        basic.FileAttributes &= ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
        if (basic.FileAttributes == 0) basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        ::SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic));
    }
    FILE_DISPOSITION_INFO legacy{TRUE};
    return ::SetFileInformationByHandle(h, FileDispositionInfo, &legacy, sizeof(legacy)) != FALSE;
}

// Canonical NT form of a PendingFileRenameOperations name ("\??\C:\x", "\\?\C:\x" or
// "C:\x"), upper-cased: "\??\C:\X". Trailing dots and spaces are kept.
std::wstring nt_key(std::wstring_view name) {
    if (str::istarts_with(name, L"\\??\\") || str::istarts_with(name, L"\\\\?\\")) {
        name.remove_prefix(4);
    }
    return path::key(L"\\??\\" + path::normalize(name));
}

}  // namespace

DeleteResult delete_object(const std::wstring& raw) {
    const auto target = path::normalize(raw);
    if (!path::is_absolute(target) || path::is_drive_root(target)) {
        return result(DeleteOutcome::refused, ERROR_INVALID_PARAMETER, "refusing to delete a non-absolute path or a root");
    }
    wil::unique_hfile h(::CreateFileW(path::to_extended(target).c_str(), DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!h) {
        const DWORD err = ::GetLastError();
        return result(classify(err), err, "open for delete failed: " + win32_message(err));
    }
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag))) {
        const DWORD err = ::GetLastError();
        return result(classify(err), err, "cannot query attributes: " + win32_message(err));
    }

    // The opened object must be the requested one: a reparse point in a parent component
    // would have redirected the open.
    if (!fs::handle_refers_to(h.get(), target)) {
        const auto actual = final_path(h.get());
        return result(DeleteOutcome::refused, ERROR_CANT_ACCESS_FILE,
                      "path resolves to " + (actual ? str::to_utf8(*actual) : std::string("<unknown>")) +
                          " (a parent directory is a reparse point); not deleted");
    }

    return delete_open_object(h.get());
}

DeleteResult delete_open_object(void* handle) {
    const auto h = static_cast<HANDLE>(handle);
    DeleteResult r;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag))) {
        r.was_reparse_point = (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    if (!dispose(h)) {
        const DWORD err = ::GetLastError();
        r.outcome = classify(err);
        r.win32_error = err;
        r.message = "delete failed: " + win32_message(err);
        return r;
    }
    r.outcome = DeleteOutcome::deleted;
    return r;
}

TreeDeleteResult delete_tree(const std::wstring& raw_root) {
    TreeDeleteResult out;
    const auto root = path::normalize(raw_root);
    const DWORD attrs = ::GetFileAttributesW(path::to_extended(root).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return out;
    }
    // A root that is a link is removed as a link; a plain file is removed directly.
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        auto r = delete_object(root);
        if (r.ok()) {
            ++out.deleted;
        } else {
            out.failures.emplace_back(root, std::move(r));
        }
        return out;
    }

    struct Frame {
        std::wstring dir;
        bool expanded = false;
    };
    std::vector<Frame> stack{{root, false}};
    while (!stack.empty()) {
        if (!stack.back().expanded) {
            stack.back().expanded = true;
            const std::wstring dir = stack.back().dir;
            WIN32_FIND_DATAW fd{};
            HANDLE find = ::FindFirstFileExW((path::to_extended(dir) + L"\\*").c_str(), FindExInfoBasic, &fd,
                                             FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (find != INVALID_HANDLE_VALUE) {
                do {
                    const std::wstring_view name = fd.cFileName;
                    if (name == L"." || name == L"..") continue;
                    const auto child = path::join(dir, name);
                    const bool descend = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                                         (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
                    if (descend) {
                        stack.push_back({child, false});
                    } else {
                        auto r = delete_object(child);
                        if (r.ok()) {
                            ++out.deleted;
                        } else {
                            out.failures.emplace_back(child, std::move(r));
                        }
                    }
                } while (::FindNextFileW(find, &fd));
                ::FindClose(find);
            }
            continue;
        }
        const auto dir = std::move(stack.back().dir);
        stack.pop_back();
        auto r = delete_object(dir);
        if (r.ok()) {
            ++out.deleted;
        } else {
            out.failures.emplace_back(dir, std::move(r));
        }
    }
    return out;
}

Status schedule_delete_on_reboot(const std::wstring& raw) {
    const auto target = path::normalize(raw);
    if (!path::is_absolute(target) || path::is_drive_root(target)) {
        return fail(Errc::invalid_argument, "refusing to schedule deletion of a root or relative path");
    }
    // Attribute-only access is not subject to sharing, so this succeeds for locked files.
    UM_TRY_ASSIGN(auto h, fs::open_verified(target, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE));
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag))) {
        return fail_win32("query " + str::to_utf8(target));
    }
    if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return fail(Errc::precondition_failed,
                    "links are never scheduled for deletion at reboot: " + str::to_utf8(target));
    }
    const std::wstring file(path::split_stream(target).file);
    if (const auto parent = path::parent(file); !parent.empty()) {
        // No junction or symbolic link between the volume root and the object.
        UM_TRY(fs::open_directory_chain(std::wstring(parent), false).transform([](auto&&) {}));
    }
    // The checks above hold now; Session Manager resolves the name again at boot. Whoever can
    // replace the object or any folder above it (or rewrite their DACLs) until then can point
    // the name at another file, e.g. through a junction to "\RPC Control".
    if (is_user_writable_path(file)) {
        return fail(Errc::precondition_failed,
                    "a standard user can replace this object or a folder above it before the restart, which "
                    "would redirect the deletion: " +
                        str::to_utf8(target));
    }
    // The exact name verified above: the extended form keeps trailing dots and spaces.
    if (!::MoveFileExW(path::to_extended(target).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
        return fail_win32("MoveFileEx(DELAY_UNTIL_REBOOT) " + str::to_utf8(target));
    }
    return {};
}

Result<std::size_t> cancel_delete_on_reboot(std::span<const std::wstring> paths) {
    if (paths.empty()) return std::size_t{0};
    std::set<std::wstring> wanted;
    for (const auto& p : paths) {
        wanted.insert(nt_key(p));
    }
    wil::unique_hkey key;
    LSTATUS rc = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0,
                                 KEY_QUERY_VALUE | KEY_SET_VALUE, &key);
    if (rc != ERROR_SUCCESS) {
        return fail_win32(static_cast<std::uint32_t>(rc), "open Session Manager key");
    }
    std::size_t removed = 0;
    for (const wchar_t* value : {L"PendingFileRenameOperations", L"PendingFileRenameOperations2"}) {
        DWORD type = 0, size = 0;
        rc = ::RegQueryValueExW(key.get(), value, nullptr, &type, nullptr, &size);
        if (rc == ERROR_FILE_NOT_FOUND) continue;
        if (rc != ERROR_SUCCESS) return fail_win32(static_cast<std::uint32_t>(rc), "query pending renames");
        if (type != REG_MULTI_SZ) continue;
        std::vector<wchar_t> data(size / sizeof(wchar_t) + 1, L'\0');
        DWORD got = static_cast<DWORD>(data.size() * sizeof(wchar_t));
        rc = ::RegQueryValueExW(key.get(), value, nullptr, &type, reinterpret_cast<BYTE*>(data.data()), &got);
        if (rc != ERROR_SUCCESS) return fail_win32(static_cast<std::uint32_t>(rc), "read pending renames");
        // Entries are (source, destination) pairs of NUL-terminated strings; a delete has an
        // EMPTY destination, so the usual "stop at the first empty string" parse is wrong.
        const std::size_t n = got / sizeof(wchar_t);
        std::vector<std::wstring> tokens;
        for (std::size_t pos = 0; pos < n;) {
            std::size_t end = pos;
            while (end < n && data[end] != L'\0') ++end;
            tokens.emplace_back(data.data() + pos, end - pos);
            pos = end + 1;
        }
        std::vector<std::wstring> kept;
        std::size_t here = 0;
        for (std::size_t i = 0; i + 1 < tokens.size(); i += 2) {
            if (tokens[i + 1].empty() && wanted.contains(nt_key(tokens[i]))) {
                ++here;
                continue;
            }
            kept.push_back(tokens[i]);
            kept.push_back(tokens[i + 1]);
        }
        if (here == 0) continue;
        if (kept.empty()) {
            rc = ::RegDeleteValueW(key.get(), value);
        } else {
            std::wstring out;
            for (const auto& t : kept) {
                out.append(t);
                out.push_back(L'\0');
            }
            out.push_back(L'\0');
            rc = ::RegSetValueExW(key.get(), value, 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(out.data()),
                                  static_cast<DWORD>(out.size() * sizeof(wchar_t)));
        }
        if (rc != ERROR_SUCCESS) return fail_win32(static_cast<std::uint32_t>(rc), "rewrite pending renames");
        removed += here;
    }
    if (removed == 0) {
        return fail(Errc::not_found, "no pending deletion at reboot matches " + std::to_string(paths.size()) +
                                         " path(s); nothing was cancelled");
    }
    return removed;
}

}  // namespace unmark::uninstall
