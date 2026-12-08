#include "unmark/fs/file_info.hpp"

#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <aclapi.h>
#include <sddl.h>

#include <cstddef>
#include <cstring>
#include <vector>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/crypto/hash.hpp"

namespace unmark::fs {

namespace {

// REPARSE_DATA_BUFFER lives in the DDK (ntifs.h); the layout is stable and documented.
struct ReparseDataBuffer {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    union {
        struct {
            USHORT SubstituteNameOffset;
            USHORT SubstituteNameLength;
            USHORT PrintNameOffset;
            USHORT PrintNameLength;
            ULONG Flags;
            WCHAR PathBuffer[1];
        } SymbolicLink;
        struct {
            USHORT SubstituteNameOffset;
            USHORT SubstituteNameLength;
            USHORT PrintNameOffset;
            USHORT PrintNameLength;
            WCHAR PathBuffer[1];
        } MountPoint;
        struct {
            UCHAR DataBuffer[1];
        } Generic;
    };
};
constexpr std::size_t k_reparse_header = offsetof(ReparseDataBuffer, MountPoint);
constexpr ULONG k_symlink_flag_relative = 0x00000001;

ReparseKind classify_tag(std::uint32_t tag) noexcept {
    switch (tag) {
        case IO_REPARSE_TAG_MOUNT_POINT: return ReparseKind::mount_point;
        case IO_REPARSE_TAG_SYMLINK: return ReparseKind::symlink;
        case IO_REPARSE_TAG_APPEXECLINK: return ReparseKind::app_exec_link;
        default: break;
    }
    if ((tag & 0xFFFF0FFFu) == IO_REPARSE_TAG_CLOUD) {
        return ReparseKind::cloud;
    }
    return tag == 0 ? ReparseKind::none : ReparseKind::other;
}

wil::unique_hfile open_no_follow(const std::wstring& path, DWORD access, DWORD extra_flags = 0) {
    return wil::unique_hfile(::CreateFileW(path::to_extended(path).c_str(), access,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                           OPEN_EXISTING,
                                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | extra_flags,
                                           nullptr));
}

bool is_missing_error(DWORD err) noexcept {
    return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND || err == ERROR_INVALID_NAME ||
           err == ERROR_BAD_NETPATH || err == ERROR_DIRECTORY;
}

Result<ReparseInfo> read_reparse_handle(HANDLE h) {
    std::vector<std::byte> buffer(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
    DWORD bytes = 0;
    if (!::DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, nullptr, 0, buffer.data(), static_cast<DWORD>(buffer.size()),
                           &bytes, nullptr)) {
        return fail_win32("FSCTL_GET_REPARSE_POINT");
    }
    if (bytes < 8) {
        return fail(Errc::parse_error, "reparse buffer too small");
    }
    const auto* rp = reinterpret_cast<const ReparseDataBuffer*>(buffer.data());
    ReparseInfo info;
    info.tag = rp->ReparseTag;
    info.kind = classify_tag(rp->ReparseTag);

    auto extract = [&](const WCHAR* base, USHORT offset, USHORT length) -> std::wstring {
        const auto* begin = reinterpret_cast<const std::byte*>(base) + offset;
        const auto* end = begin + length;
        if (end > buffer.data() + bytes) {
            return {};
        }
        return std::wstring(reinterpret_cast<const wchar_t*>(begin), length / sizeof(wchar_t));
    };
    if (info.kind == ReparseKind::mount_point && bytes >= k_reparse_header + 8) {
        const auto& m = rp->MountPoint;
        info.substitute_name = extract(m.PathBuffer, m.SubstituteNameOffset, m.SubstituteNameLength);
        info.print_name = extract(m.PathBuffer, m.PrintNameOffset, m.PrintNameLength);
    } else if (info.kind == ReparseKind::symlink && bytes >= k_reparse_header + 12) {
        const auto& s = rp->SymbolicLink;
        info.substitute_name = extract(s.PathBuffer, s.SubstituteNameOffset, s.SubstituteNameLength);
        info.print_name = extract(s.PathBuffer, s.PrintNameOffset, s.PrintNameLength);
        info.relative = (s.Flags & k_symlink_flag_relative) != 0;
    }
    return info;
}

Result<std::string> hash_handle(HANDLE h) {
    UM_TRY_ASSIGN(auto hasher, crypto::Sha256::create());
    std::vector<std::byte> buffer(1u << 20);
    for (;;) {
        DWORD read = 0;
        if (!::ReadFile(h, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
            return fail_win32("ReadFile while hashing");
        }
        if (read == 0) {
            break;
        }
        UM_TRY(hasher.update(std::span<const std::byte>(buffer.data(), read)));
    }
    UM_TRY_ASSIGN(const auto digest, hasher.finish());
    return crypto::to_hex(digest);
}

#ifndef OBJ_DONT_REPARSE
#define OBJ_DONT_REPARSE 0x00001000L
#endif
#ifndef FILE_CREATED
#define FILE_CREATED 0x00000002
#endif
constexpr NTSTATUS k_status_invalid_parameter = static_cast<NTSTATUS>(0xC000000DL);

using NtCreateFileFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER,
                                        ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
using RtlNtStatusToDosErrorFn = ULONG(NTAPI*)(NTSTATUS);

HMODULE ntdll() noexcept { return ::GetModuleHandleW(L"ntdll.dll"); }

NtCreateFileFn nt_create_file() noexcept {
    static const auto fn = reinterpret_cast<NtCreateFileFn>(::GetProcAddress(ntdll(), "NtCreateFile"));
    return fn;
}

DWORD win32_from_nt(NTSTATUS st) noexcept {
    static const auto fn =
        reinterpret_cast<RtlNtStatusToDosErrorFn>(::GetProcAddress(ntdll(), "RtlNtStatusToDosError"));
    return fn != nullptr ? fn(st) : ERROR_GEN_FAILURE;
}

// Errors keep their Win32 code; missing / colliding objects get a dedicated Errc as well.
std::unexpected<Error> fail_open(DWORD err, std::string what) {
    auto e = Error::from_win32(err, std::move(what));
    if (is_missing_error(err)) {
        e.code = Errc::not_found;
    } else if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) {
        e.code = Errc::already_exists;
    }
    return std::unexpected(std::move(e));
}

bool single_component(std::wstring_view name, bool allow_stream_only) noexcept {
    if (name.empty() || name.find_first_of(L"\\/") != std::wstring_view::npos) return false;
    const auto colon = name.find(L':');
    const auto base = name.substr(0, colon);
    if (base == L"." || base == L"..") return false;
    if (base.empty()) return allow_stream_only && colon != std::wstring_view::npos && name.size() > 1;
    return true;
}

std::optional<std::wstring> final_dos_path(HANDLE h) {
    std::wstring buffer(1024, L'\0');
    for (int attempt = 0; attempt < 2; ++attempt) {
        const DWORD n = ::GetFinalPathNameByHandleW(h, buffer.data(), static_cast<DWORD>(buffer.size()),
                                                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n == 0) return std::nullopt;
        if (n < buffer.size()) {
            buffer.resize(n);
            return path::normalize(buffer);
        }
        buffer.assign(n + 1, L'\0');
    }
    return std::nullopt;
}

}  // namespace

bool handle_refers_to(void* handle, std::wstring_view expected_raw) {
    const auto actual = final_dos_path(static_cast<HANDLE>(handle));
    if (!actual) {
        return false;
    }
    const auto expected = path::normalize(expected_raw);
    const auto actual_key = path::key(path::split_stream(*actual).file);
    const std::wstring expected_file(path::split_stream(expected).file);
    if (actual_key == path::key(expected_file)) {
        return true;
    }
    std::wstring long_name(32768, L'\0');
    const DWORD n = ::GetLongPathNameW(path::to_extended(expected_file).c_str(), long_name.data(),
                                       static_cast<DWORD>(long_name.size()));
    if (n == 0 || n >= long_name.size()) {
        return false;
    }
    long_name.resize(n);
    return actual_key == path::key(path::normalize(long_name));
}

std::wstring ReparseInfo::target() const {
    if (!print_name.empty()) {
        return print_name;
    }
    std::wstring_view s = substitute_name;
    if (s.starts_with(L"\\??\\")) {
        s.remove_prefix(4);
    }
    return std::wstring(s);
}

Result<FileState> query_file_state(const std::wstring& path, const QueryOptions& options) {
    FileState st;
    DWORD access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    auto h = open_no_follow(path, access | (options.compute_hash ? FILE_READ_DATA : 0),
                            options.compute_hash ? FILE_FLAG_SEQUENTIAL_SCAN : 0);
    bool can_hash = options.compute_hash;
    if (!h && options.compute_hash && ::GetLastError() == ERROR_ACCESS_DENIED) {
        h = open_no_follow(path, access);  // metadata is still useful without content access
        can_hash = false;
    }
    if (!h) {
        const DWORD err = ::GetLastError();
        if (is_missing_error(err)) {
            return st;  // exists = false
        }
        return fail_win32(err, "open " + str::to_utf8(path));
    }
    if (options.verify_path && !handle_refers_to(h.get(), path)) {
        return fail(Errc::precondition_failed,
                    "path is redirected through a reparse point: " + str::to_utf8(path));
    }
    st.exists = true;

    BY_HANDLE_FILE_INFORMATION bhfi{};
    if (!::GetFileInformationByHandle(h.get(), &bhfi)) {
        return fail_win32("GetFileInformationByHandle " + str::to_utf8(path));
    }
    st.attributes = bhfi.dwFileAttributes;
    st.is_directory = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    st.is_reparse_point = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    st.size = (static_cast<std::uint64_t>(bhfi.nFileSizeHigh) << 32) | bhfi.nFileSizeLow;
    st.creation_time = filetime_from_parts(bhfi.ftCreationTime.dwLowDateTime, bhfi.ftCreationTime.dwHighDateTime);
    st.last_write_time = filetime_from_parts(bhfi.ftLastWriteTime.dwLowDateTime, bhfi.ftLastWriteTime.dwHighDateTime);
    st.link_count = bhfi.nNumberOfLinks;
    st.volume_serial = bhfi.dwVolumeSerialNumber;

    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag))) {
        st.reparse_tag = st.is_reparse_point ? tag.ReparseTag : 0;
    }
    FILE_ID_INFO id{};
    if (::GetFileInformationByHandleEx(h.get(), FileIdInfo, &id, sizeof(id))) {
        st.volume_serial = id.VolumeSerialNumber;
        st.file_id = str::hex_encode(std::span<const std::uint8_t>(id.FileId.Identifier));
    }
    if (st.is_reparse_point && options.read_reparse_data) {
        if (auto rp = read_reparse_handle(h.get())) {
            st.reparse = std::move(*rp);
        }
    }
    if (can_hash && !st.is_directory && !st.is_reparse_point && st.size <= options.max_hash_bytes) {
        UM_TRY_ASSIGN(st.sha256, hash_handle(h.get()));
    }
    return st;
}

Result<std::string> sha256_file(const std::wstring& path) {
    auto h = open_no_follow(path, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_FLAG_SEQUENTIAL_SCAN);
    if (!h) {
        return fail_win32("open for hashing " + str::to_utf8(path));
    }
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag))) {
        return fail_win32("query attributes " + str::to_utf8(path));
    }
    if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return fail(Errc::precondition_failed, "refusing to hash through a reparse point: " + str::to_utf8(path));
    }
    if ((tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return fail(Errc::invalid_argument, "cannot hash a directory: " + str::to_utf8(path));
    }
    return hash_handle(h.get());
}

Result<std::vector<std::wstring>> list_streams_handle(void* handle) {
    const auto h = static_cast<HANDLE>(handle);
    std::vector<std::byte> buffer(16 * 1024);
    for (;;) {
        if (::GetFileInformationByHandleEx(h, FileStreamInfo, buffer.data(), static_cast<DWORD>(buffer.size()))) {
            break;
        }
        const DWORD err = ::GetLastError();
        if (err == ERROR_HANDLE_EOF) {
            return std::vector<std::wstring>{};  // no streams (typical for directories)
        }
        if (err != ERROR_MORE_DATA || buffer.size() >= (8u << 20)) {
            return fail_win32(err, "FileStreamInfo");
        }
        buffer.resize(buffer.size() * 4);
    }
    std::vector<std::wstring> out;
    std::size_t offset = 0;
    for (;;) {
        const auto* info = reinterpret_cast<const FILE_STREAM_INFO*>(buffer.data() + offset);
        std::wstring_view name(info->StreamName, info->StreamNameLength / sizeof(wchar_t));
        // Names look like ":Zone.Identifier:$DATA"; the default stream is "::$DATA".
        if (name.starts_with(L":")) {
            name.remove_prefix(1);
        }
        if (const auto colon = name.rfind(L':'); colon != std::wstring_view::npos) {
            name = name.substr(0, colon);
        }
        if (!name.empty()) {
            out.emplace_back(name);
        }
        if (info->NextEntryOffset == 0) {
            break;
        }
        offset += info->NextEntryOffset;
        if (offset >= buffer.size()) {
            break;
        }
    }
    return out;
}

Result<std::vector<std::wstring>> list_streams(const std::wstring& path) {
    auto h = open_no_follow(path, FILE_READ_ATTRIBUTES | SYNCHRONIZE);
    if (!h) {
        return fail_win32("open " + str::to_utf8(path));
    }
    auto streams = list_streams_handle(h.get());
    if (!streams) {
        return fail(streams.error().code, streams.error().message + " " + str::to_utf8(path));
    }
    return streams;
}

Result<ReparseInfo> read_reparse_point(const std::wstring& path) {
    auto h = open_no_follow(path, FILE_READ_ATTRIBUTES | SYNCHRONIZE);
    if (!h) {
        return fail_win32("open " + str::to_utf8(path));
    }
    return read_reparse_handle(h.get());
}

Result<ReparseInfo> read_reparse_data(void* handle) { return read_reparse_handle(static_cast<HANDLE>(handle)); }

Status write_reparse_data(void* handle, std::uint32_t tag, const std::wstring& substitute,
                          const std::wstring& print, bool relative) {
    if (tag != IO_REPARSE_TAG_MOUNT_POINT && tag != IO_REPARSE_TAG_SYMLINK) {
        return fail(Errc::unsupported, "only junctions and symbolic links can be written");
    }
    if (substitute.empty()) {
        return fail(Errc::invalid_argument, "reparse point without a target");
    }
    const bool symlink = tag == IO_REPARSE_TAG_SYMLINK;
    const std::size_t header = symlink ? 12 : 8;  // name offsets/lengths (+ symlink flags)
    const std::size_t sub_bytes = substitute.size() * sizeof(wchar_t);
    const std::size_t print_bytes = print.size() * sizeof(wchar_t);
    const std::size_t data_len = header + sub_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t);
    if (data_len > MAXIMUM_REPARSE_DATA_BUFFER_SIZE - 8) {
        return fail(Errc::invalid_argument, "reparse target too long");
    }
    std::vector<std::byte> buffer(8 + data_len);
    auto* rp = reinterpret_cast<ReparseDataBuffer*>(buffer.data());
    rp->ReparseTag = tag;
    rp->ReparseDataLength = static_cast<USHORT>(data_len);
    std::byte* names = nullptr;
    if (symlink) {
        rp->SymbolicLink.SubstituteNameOffset = 0;
        rp->SymbolicLink.SubstituteNameLength = static_cast<USHORT>(sub_bytes);
        rp->SymbolicLink.PrintNameOffset = static_cast<USHORT>(sub_bytes + sizeof(wchar_t));
        rp->SymbolicLink.PrintNameLength = static_cast<USHORT>(print_bytes);
        rp->SymbolicLink.Flags = relative ? k_symlink_flag_relative : 0;
        names = reinterpret_cast<std::byte*>(rp->SymbolicLink.PathBuffer);
    } else {
        rp->MountPoint.SubstituteNameOffset = 0;
        rp->MountPoint.SubstituteNameLength = static_cast<USHORT>(sub_bytes);
        rp->MountPoint.PrintNameOffset = static_cast<USHORT>(sub_bytes + sizeof(wchar_t));
        rp->MountPoint.PrintNameLength = static_cast<USHORT>(print_bytes);
        names = reinterpret_cast<std::byte*>(rp->MountPoint.PathBuffer);
    }
    std::memcpy(names, substitute.data(), sub_bytes);
    std::memcpy(names + sub_bytes + sizeof(wchar_t), print.data(), print_bytes);
    DWORD bytes = 0;
    if (!::DeviceIoControl(static_cast<HANDLE>(handle), FSCTL_SET_REPARSE_POINT, buffer.data(),
                           static_cast<DWORD>(buffer.size()), nullptr, 0, &bytes, nullptr)) {
        return fail_win32("FSCTL_SET_REPARSE_POINT");
    }
    return {};
}

Status create_junction(const std::wstring& link, const std::wstring& target) {
    const std::wstring normalized_target = path::normalize(target);
    if (!path::is_absolute(normalized_target)) {
        return fail(Errc::invalid_argument, "junction target must be absolute");
    }
    if (!::CreateDirectoryW(path::to_extended(link).c_str(), nullptr)) {
        return fail_win32("CreateDirectory " + str::to_utf8(link));
    }
    auto remove_dir = wil::scope_exit([&] { ::RemoveDirectoryW(path::to_extended(link).c_str()); });

    wil::unique_hfile h(::CreateFileW(path::to_extended(link).c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!h) {
        return fail_win32("open junction directory " + str::to_utf8(link));
    }
    if (auto st = write_reparse_data(h.get(), IO_REPARSE_TAG_MOUNT_POINT, L"\\??\\" + normalized_target,
                                     normalized_target, false);
        !st) {
        return fail(st.error().code, st.error().message + " " + str::to_utf8(link));
    }
    remove_dir.release();
    return {};
}

Status ensure_directory(const std::wstring& raw, const wchar_t* sddl) {
    const auto path = path::normalize(raw);
    if (!path::is_absolute(path)) {
        return fail(Errc::invalid_argument, "directory path must be absolute: " + str::to_utf8(raw));
    }
    // Create missing ancestors first (outermost to innermost).
    std::vector<std::wstring> missing;
    for (std::wstring p = path; !p.empty(); p = std::wstring(path::parent(p))) {
        const DWORD attrs = ::GetFileAttributesW(path::to_extended(p).c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES) {
            break;
        }
        missing.push_back(p);
        if (path::is_drive_root(p)) {
            break;
        }
    }
    // With an SDDL the directories are born with it: there is no window in which they carry an
    // inherited, user-writable DACL (ProgramData grants Users "create files" to subfolders).
    PSECURITY_DESCRIPTOR create_sd = nullptr;
    auto free_create_sd = wil::scope_exit([&] {
        if (create_sd != nullptr) ::LocalFree(create_sd);
    });
    if (sddl != nullptr &&
        !::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &create_sd, nullptr)) {
        return fail_win32("ConvertStringSecurityDescriptorToSecurityDescriptor");
    }
    for (auto it = missing.rbegin(); it != missing.rend(); ++it) {
        SECURITY_ATTRIBUTES sa{sizeof(sa), create_sd, FALSE};
        BOOL ok = ::CreateDirectoryW(path::to_extended(*it).c_str(), create_sd != nullptr ? &sa : nullptr);
        if (!ok && ::GetLastError() == ERROR_INVALID_OWNER && create_sd != nullptr) {
            // Not SYSTEM (an elevated administrator): keep the DACL, the owner defaults. The
            // converted descriptor is self-relative, so the owner is dropped from the SDDL.
            std::wstring without_owner(sddl);
            if (without_owner.starts_with(L"O:")) {
                for (const wchar_t* part : {L"G:", L"D:", L"S:"}) {
                    if (const auto pos = without_owner.find(part, 2); pos != std::wstring::npos) {
                        without_owner = without_owner.substr(pos);
                        break;
                    }
                }
            }
            PSECURITY_DESCRIPTOR no_owner = nullptr;
            if (::ConvertStringSecurityDescriptorToSecurityDescriptorW(without_owner.c_str(), SDDL_REVISION_1, &no_owner,
                                                                       nullptr)) {
                SECURITY_ATTRIBUTES sa2{sizeof(sa2), no_owner, FALSE};
                ok = ::CreateDirectoryW(path::to_extended(*it).c_str(), &sa2);
                ::LocalFree(no_owner);
            }
        }
        if (!ok && ::GetLastError() != ERROR_ALREADY_EXISTS) {
            return fail_win32("CreateDirectory " + str::to_utf8(*it));
        }
    }
    // Inspect and secure the directory through one handle that does not follow links, so a
    // directory swapped for a junction can neither be used nor have its target re-ACLed.
    const DWORD access = FILE_READ_ATTRIBUTES | READ_CONTROL | (sddl != nullptr ? WRITE_DAC | WRITE_OWNER : 0);
    wil::unique_hfile h(::CreateFileW(path::to_extended(path).c_str(), access,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!h) {
        return fail_win32("open directory " + str::to_utf8(path));
    }
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &tag, sizeof(tag))) {
        return fail_win32("query directory " + str::to_utf8(path));
    }
    if ((tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return fail(Errc::precondition_failed, "not a directory: " + str::to_utf8(path));
    }
    if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !handle_refers_to(h.get(), path)) {
        return fail(Errc::precondition_failed, "refusing to use a reparse point as a state directory: " +
                                                   str::to_utf8(path));
    }
    if (sddl != nullptr) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
            return fail_win32("ConvertStringSecurityDescriptorToSecurityDescriptor");
        }
        auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
        BOOL present = FALSE, defaulted = FALSE;
        PACL dacl = nullptr;
        PSID owner = nullptr;
        ::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
        ::GetSecurityDescriptorOwner(sd, &owner, &defaulted);
        // Take ownership as well: a directory pre-created by another user would otherwise let
        // its owner rewrite the DACL later.
        SECURITY_INFORMATION info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        if (owner != nullptr) {
            info |= OWNER_SECURITY_INFORMATION;
        }
        DWORD rc = ::SetSecurityInfo(h.get(), SE_FILE_OBJECT, info, owner, nullptr, dacl, nullptr);
        if (rc == ERROR_INVALID_OWNER && owner != nullptr) {
            // An elevated administrator cannot assign SYSTEM without SeRestorePrivilege; the
            // DACL still locks the directory down and callers verify the existing owner.
            rc = ::SetSecurityInfo(h.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, dacl, nullptr);
        }
        if (rc != ERROR_SUCCESS) {
            return fail_win32(rc, "secure directory " + str::to_utf8(path));
        }
    }
    return {};
}

std::uint32_t volume_serial_of(const std::wstring& path) noexcept {
    wchar_t root[MAX_PATH + 1] = {};
    if (!::GetVolumePathNameW(path.c_str(), root, MAX_PATH)) {
        return 0;
    }
    DWORD serial = 0;
    if (!::GetVolumeInformationW(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0)) {
        return 0;
    }
    return serial;
}

bool is_name_surrogate(std::uint32_t tag) noexcept {
    return IsReparseTagNameSurrogate(tag) || tag == IO_REPARSE_TAG_MOUNT_POINT || tag == IO_REPARSE_TAG_SYMLINK;
}

Result<wil::unique_hfile> open_verified(const std::wstring& raw, std::uint32_t access, std::uint32_t share,
                                        std::uint32_t extra_flags) {
    const auto p = path::normalize(raw);
    if (!path::is_absolute(p)) {
        return fail(Errc::invalid_argument, "path must be absolute: " + str::to_utf8(raw));
    }
    wil::unique_hfile h(::CreateFileW(path::to_extended(p).c_str(), access, share, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | extra_flags, nullptr));
    if (!h) {
        return fail_open(::GetLastError(), "open " + str::to_utf8(p));
    }
    if (!handle_refers_to(h.get(), p)) {
        return fail(Errc::precondition_failed, "path is redirected through a reparse point: " + str::to_utf8(p));
    }
    return h;
}

Result<RelativeHandle> open_relative(void* root, std::wstring_view name, std::uint32_t access, std::uint32_t share,
                                     Disposition disposition, ObjectKind kind) {
    if (root == nullptr || !single_component(name, true) || name.size() > 32767) {
        return fail(Errc::invalid_argument, "not a single path component: " + str::to_utf8(std::wstring(name)));
    }
    const auto create = nt_create_file();
    if (create == nullptr) {
        return fail(Errc::unsupported, "NtCreateFile unavailable");
    }
    UNICODE_STRING us{};
    us.Buffer = const_cast<PWSTR>(name.data());
    us.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length;
    ULONG options = FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;
    if (kind == ObjectKind::file) options |= FILE_NON_DIRECTORY_FILE;
    if (kind == ObjectKind::directory) options |= FILE_DIRECTORY_FILE;
    for (const bool dont_reparse : {true, false}) {
        OBJECT_ATTRIBUTES oa{};
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | (dont_reparse ? OBJ_DONT_REPARSE : 0),
                                   static_cast<HANDLE>(root), nullptr);
        IO_STATUS_BLOCK io{};
        HANDLE h = nullptr;
        const NTSTATUS st = create(&h, access | SYNCHRONIZE, &oa, &io, nullptr, FILE_ATTRIBUTE_NORMAL, share,
                                   static_cast<ULONG>(disposition), options, nullptr, 0);
        if (st >= 0) {
            RelativeHandle out;
            out.handle.reset(h);
            out.created = io.Information == FILE_CREATED;
            return out;
        }
        if (st == k_status_invalid_parameter && dont_reparse) {
            continue;  // OBJ_DONT_REPARSE is unknown before Windows 10 1607; the name has no link to cross
        }
        return fail_open(win32_from_nt(st), "open " + str::to_utf8(std::wstring(name)));
    }
    return fail(Errc::internal, "unreachable");
}

Result<wil::unique_hfile> open_directory_chain(const std::wstring& raw, bool create_missing,
                                               std::uint32_t extra_access) {
    const auto dir = path::normalize(raw);
    if (!path::is_absolute(dir)) {
        return fail(Errc::invalid_argument, "directory path must be absolute: " + str::to_utf8(raw));
    }
    std::wstring root;
    std::wstring_view rest;
    const std::wstring_view view = dir;
    if (dir.size() >= 3 && dir[1] == L':' && dir[2] == L'\\') {
        root = dir.substr(0, 3);
        rest = view.substr(3);
    } else if (view.starts_with(L"\\\\")) {
        const auto server_end = view.find(L'\\', 2);
        if (server_end == std::wstring_view::npos) {
            return fail(Errc::invalid_argument, "malformed UNC path: " + str::to_utf8(dir));
        }
        const auto share_end = view.find(L'\\', server_end + 1);
        root = std::wstring(share_end == std::wstring_view::npos ? view : view.substr(0, share_end)) + L"\\";
        rest = share_end == std::wstring_view::npos ? std::wstring_view{} : view.substr(share_end + 1);
    } else {
        return fail(Errc::invalid_argument, "unsupported path form: " + str::to_utf8(dir));
    }
    std::vector<std::wstring_view> parts;
    for (const auto part : str::split(rest, L'\\')) {
        if (!part.empty()) parts.push_back(part);
    }
    const DWORD final_access = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
                               FILE_READ_ATTRIBUTES | SYNCHRONIZE | extra_access;
    const DWORD walk_access = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    const DWORD share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const DWORD share_final = FILE_SHARE_READ | FILE_SHARE_WRITE;
    wil::unique_hfile current(::CreateFileW(path::to_extended(root).c_str(), parts.empty() ? final_access : walk_access,
                                            parts.empty() ? share_final : share_all, nullptr, OPEN_EXISTING,
                                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!current) {
        return fail_open(::GetLastError(), "open volume root " + str::to_utf8(root));
    }
    std::wstring so_far = root;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        const bool last = i + 1 == parts.size();
        if (!so_far.ends_with(L'\\')) so_far.push_back(L'\\');
        so_far.append(parts[i]);
        auto next = open_relative(current.get(), parts[i], last ? final_access : walk_access,
                                  last ? share_final : share_all, create_missing ? Disposition::open_if : Disposition::open,
                                  ObjectKind::directory);
        if (!next) {
            return fail(next.error().code, next.error().message + " (" + str::to_utf8(so_far) + ")");
        }
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!::GetFileInformationByHandleEx(next->handle.get(), FileAttributeTagInfo, &tag, sizeof(tag))) {
            return fail_win32("query " + str::to_utf8(so_far));
        }
        if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && is_name_surrogate(tag.ReparseTag)) {
            return fail(Errc::precondition_failed,
                        "a path component is a junction or symbolic link: " + str::to_utf8(so_far));
        }
        if ((tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            return fail(Errc::precondition_failed, "a path component is not a directory: " + str::to_utf8(so_far));
        }
        current = std::move(next->handle);
    }
    if (!handle_refers_to(current.get(), dir)) {
        return fail(Errc::precondition_failed, "directory resolves elsewhere: " + str::to_utf8(dir));
    }
    return current;
}

Status rename_relative(void* handle, void* dir, std::wstring_view leaf, bool replace_existing) {
    if (dir == nullptr || !single_component(leaf, false) || leaf.find(L':') != std::wstring_view::npos) {
        return fail(Errc::invalid_argument, "rename target must be one path component");
    }
    using NtSetInformationFileFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
    static const auto set_info =
        reinterpret_cast<NtSetInformationFileFn>(::GetProcAddress(ntdll(), "NtSetInformationFile"));
    if (set_info == nullptr) {
        return fail(Errc::unsupported, "NtSetInformationFile unavailable");
    }
    // FILE_RENAME_INFORMATION has the FILE_RENAME_INFO layout. NtSetInformationFile is
    // called directly so no layer converts the relative name into a full DOS path.
    constexpr ULONG k_file_rename_information = 10;
    constexpr ULONG k_file_rename_information_ex = 65;
    std::vector<std::byte> buffer(sizeof(FILE_RENAME_INFO) + leaf.size() * sizeof(wchar_t));
    auto* info = reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
    info->Flags = (replace_existing ? FILE_RENAME_FLAG_REPLACE_IF_EXISTS : 0) | FILE_RENAME_FLAG_POSIX_SEMANTICS;
    info->RootDirectory = static_cast<HANDLE>(dir);
    info->FileNameLength = static_cast<DWORD>(leaf.size() * sizeof(wchar_t));
    std::memcpy(info->FileName, leaf.data(), info->FileNameLength);
    IO_STATUS_BLOCK io{};
    NTSTATUS st = set_info(static_cast<HANDLE>(handle), &io, info, static_cast<ULONG>(buffer.size()),
                           k_file_rename_information_ex);
    if (st == k_status_invalid_parameter || st == static_cast<NTSTATUS>(0xC0000003L) /*INVALID_INFO_CLASS*/ ||
        st == static_cast<NTSTATUS>(0xC00000BBL) /*NOT_SUPPORTED*/) {
        info->Flags = 0;
        info->ReplaceIfExists = replace_existing ? TRUE : FALSE;
        st = set_info(static_cast<HANDLE>(handle), &io, info, static_cast<ULONG>(buffer.size()),
                      k_file_rename_information);
    }
    if (st < 0) {
        return fail_open(win32_from_nt(st), "rename to " + str::to_utf8(std::wstring(leaf)));
    }
    return {};
}

Result<std::string> sha256_handle(void* handle) {
    const auto h = static_cast<HANDLE>(handle);
    LARGE_INTEGER zero{};
    if (!::SetFilePointerEx(h, zero, nullptr, FILE_BEGIN)) {
        return fail_win32("rewind for hashing");
    }
    return hash_handle(h);
}

std::string file_id_of(void* handle) {
    FILE_ID_INFO id{};
    if (!::GetFileInformationByHandleEx(static_cast<HANDLE>(handle), FileIdInfo, &id, sizeof(id))) {
        return {};
    }
    return str::hex_encode(std::span<const std::uint8_t>(id.FileId.Identifier));  // as FileState::file_id
}

Result<std::vector<DirChild>> list_directory_handle(void* dir) {
    std::vector<DirChild> out;
    std::vector<std::byte> buffer(64 * 1024);
    FILE_INFO_BY_HANDLE_CLASS cls = FileFullDirectoryRestartInfo;
    for (;;) {
        if (!::GetFileInformationByHandleEx(static_cast<HANDLE>(dir), cls, buffer.data(),
                                            static_cast<DWORD>(buffer.size()))) {
            const DWORD err = ::GetLastError();
            if (err == ERROR_NO_MORE_FILES) return out;
            return fail_win32(err, "list directory");
        }
        cls = FileFullDirectoryInfo;
        std::size_t offset = 0;
        for (;;) {
            const auto* info = reinterpret_cast<const FILE_FULL_DIR_INFO*>(buffer.data() + offset);
            const std::wstring_view name(info->FileName, info->FileNameLength / sizeof(wchar_t));
            if (name != L"." && name != L"..") {
                out.push_back(DirChild{std::wstring(name), info->FileAttributes});
            }
            if (info->NextEntryOffset == 0) break;
            offset += info->NextEntryOffset;
        }
    }
}

}  // namespace unmark::fs
