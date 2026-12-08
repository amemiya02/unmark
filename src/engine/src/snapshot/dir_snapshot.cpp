#include "unmark/snapshot/dir_snapshot.hpp"

#include <windows.h>

#include <algorithm>
#include <vector>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/fs/file_info.hpp"

namespace unmark::snapshot {

namespace {

// Lists one directory through a handle opened without following reparse points, after
// verifying the handle really refers to `dir`. Returns false when the listing is incomplete.
bool list_directory(const std::wstring& dir, std::vector<DirEntry>& out, std::vector<std::wstring>& subdirs,
                    const std::function<bool(std::wstring_view)>& skip) {
    wil::unique_hfile h(::CreateFileW(path::to_extended(dir).c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES |
                                                                          SYNCHRONIZE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!h) {
        return false;
    }
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;  // swapped for a link (or a file) since its parent was listed
    }
    if (!fs::handle_refers_to(h.get(), dir)) {
        return false;  // a parent component was redirected
    }
    std::vector<std::byte> buffer(64 * 1024);
    FILE_INFO_BY_HANDLE_CLASS cls = FileFullDirectoryRestartInfo;
    for (;;) {
        if (!::GetFileInformationByHandleEx(h.get(), cls, buffer.data(), static_cast<DWORD>(buffer.size()))) {
            return ::GetLastError() == ERROR_NO_MORE_FILES;
        }
        cls = FileFullDirectoryInfo;
        std::size_t offset = 0;
        for (;;) {
            const auto* info = reinterpret_cast<const FILE_FULL_DIR_INFO*>(buffer.data() + offset);
            const std::wstring_view name(info->FileName, info->FileNameLength / sizeof(wchar_t));
            if (name != L"." && name != L"..") {
                DirEntry e;
                e.path = path::join(dir, name);
                if (!skip || !skip(e.path)) {
                    e.key = path::key(e.path);
                    e.attributes = info->FileAttributes;
                    e.size = static_cast<std::uint64_t>(info->EndOfFile.QuadPart);
                    e.last_write = info->LastWriteTime.QuadPart;
                    if ((e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                        (e.attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                        subdirs.push_back(e.path);
                    }
                    out.push_back(std::move(e));
                }
            }
            if (info->NextEntryOffset == 0) break;
            offset += info->NextEntryOffset;
        }
    }
}

bool under_incomplete(const std::wstring& key, const std::vector<std::wstring>& incomplete) {
    return std::any_of(incomplete.begin(), incomplete.end(),
                       [&](const std::wstring& d) { return path::is_under(key, d, /*allow_equal=*/false); });
}

}  // namespace

Result<DirSnapshot> take_dir_snapshot(const std::wstring& raw_root, const std::function<bool(std::wstring_view)>& skip) {
    DirSnapshot snap;
    snap.root = path::normalize(raw_root);
    snap.taken_at = now_filetime();
    const DWORD root_attrs = ::GetFileAttributesW(path::to_extended(snap.root).c_str());
    if (root_attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return snap;  // a missing root is an empty tree
        }
        return fail_win32(err, "scan root " + str::to_utf8(snap.root));
    }
    if ((root_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return fail(Errc::precondition_failed, "scan root is a reparse point: " + str::to_utf8(snap.root));
    }
    std::vector<std::wstring> stack{snap.root};
    while (!stack.empty()) {
        const std::wstring dir = std::move(stack.back());
        stack.pop_back();
        std::vector<std::wstring> subdirs;
        if (!list_directory(dir, snap.entries, subdirs, skip)) {
            ++snap.errors;
            snap.incomplete_dirs.push_back(path::key(dir));
        }
        for (auto& s : subdirs) {
            stack.push_back(std::move(s));
        }
    }
    std::sort(snap.entries.begin(), snap.entries.end(),
              [](const DirEntry& a, const DirEntry& b) { return a.key < b.key; });
    return snap;
}

std::vector<track::ChangeEvent> diff_dir_snapshots(const DirSnapshot& before, const DirSnapshot& after) {
    std::vector<track::ChangeEvent> out;
    auto unobservable = [&](const DirEntry& e) {
        return under_incomplete(e.key, before.incomplete_dirs) || under_incomplete(e.key, after.incomplete_dirs);
    };
    auto ev = [&](const DirEntry& e, track::ChangeKind kind, std::optional<bool> existed, FileTime ts) {
        if (unobservable(e)) {
            return;
        }
        track::ChangeEvent c;
        c.object_class = e.is_directory() ? track::ObjectClass::directory : track::ObjectClass::file;
        c.kind = kind;
        c.identity = e.path;
        c.existed_before = existed;
        c.timestamp = ts;
        out.push_back(std::move(c));
    };
    std::size_t i = 0, j = 0;
    while (i < before.entries.size() || j < after.entries.size()) {
        const int cmp = i == before.entries.size()  ? 1
                        : j == after.entries.size() ? -1
                        : before.entries[i].key < after.entries[j].key ? -1
                        : after.entries[j].key < before.entries[i].key ? 1
                                                                       : 0;
        if (cmp < 0) {
            ev(before.entries[i], track::ChangeKind::remove, true, after.taken_at);
            ++i;
        } else if (cmp > 0) {
            ev(after.entries[j], track::ChangeKind::create, false, after.entries[j].last_write);
            ++j;
        } else {
            const auto& b = before.entries[i];
            const auto& a = after.entries[j];
            if (b.is_directory() != a.is_directory()) {
                ev(b, track::ChangeKind::remove, true, after.taken_at);
                ev(a, track::ChangeKind::create, false, a.last_write);
            } else if (!a.is_directory() && (b.size != a.size || b.last_write != a.last_write)) {
                ev(a, track::ChangeKind::modify, true, a.last_write);
            } else if (((b.attributes ^ a.attributes) & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                ev(a, track::ChangeKind::modify, true, a.last_write);
            }
            ++i;
            ++j;
        }
    }
    return out;
}

}  // namespace unmark::snapshot
