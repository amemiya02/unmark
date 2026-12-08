#include "unmark/snapshot/usn_journal.hpp"

#include <windows.h>
#include <winioctl.h>

#include <cstring>
#include <format>

#include "unmark/core/path.hpp"
#include "unmark/core/strings.hpp"

namespace unmark::snapshot {

FileId128 FileId128::from_u64(std::uint64_t v) noexcept {
    FileId128 id;
    std::memcpy(id.bytes.data(), &v, sizeof(v));
    return id;
}

std::string FileId128::hex() const { return str::hex_encode(std::span<const std::uint8_t>(bytes)); }

nlohmann::json to_json(const UsnCursor& c) {
    return {
        {"volume", str::to_utf8(c.volume_guid_path)},
        {"root", str::to_utf8(c.root)},
        {"serial", c.volume_serial},
        {"journalId", std::format("{:016x}", c.journal_id)},
        {"nextUsn", c.next_usn},
        {"lowestValidUsn", c.lowest_valid_usn},
        {"maxSize", c.max_size},
        {"takenAt", to_iso8601(c.taken_at)},
    };
}

Result<UsnCursor> usn_cursor_from_json(const nlohmann::json& j) {
    if (!j.is_object() || !j.contains("volume") || !j.contains("journalId") || !j.contains("nextUsn")) {
        return fail(Errc::parse_error, "USN cursor JSON is incomplete");
    }
    UsnCursor c;
    c.volume_guid_path = str::to_wide(j["volume"].get<std::string>());
    c.root = str::to_wide(j.value("root", std::string{}));
    c.volume_serial = j.value("serial", 0u);
    c.journal_id = std::stoull(j["journalId"].get<std::string>(), nullptr, 16);
    c.next_usn = j["nextUsn"].get<std::int64_t>();
    c.lowest_valid_usn = j.value("lowestValidUsn", std::int64_t{0});
    c.max_size = j.value("maxSize", std::uint64_t{0});
    if (const auto t = from_iso8601(j.value("takenAt", std::string{}))) {
        c.taken_at = *t;
    }
    return c;
}

Result<UsnJournal> UsnJournal::open(const VolumeInfo& volume) {
    if (volume.mount_points.empty()) {
        return fail(Errc::unsupported, "volume has no mount point");
    }
    UsnJournal j;
    j.volume_ = volume;
    // Device path: "\\.\C:" for drive letters, "\\?\Volume{...}" (no trailing '\') otherwise.
    std::wstring device;
    const auto& mp = volume.mount_points.front();
    if (mp.size() == 3 && mp[1] == L':') {
        device = L"\\\\.\\" + mp.substr(0, 2);
    } else {
        device = volume.guid_path;
        if (!device.empty() && device.back() == L'\\') {
            device.pop_back();
        }
    }
    j.device_.reset(::CreateFileW(device.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_EXISTING, 0, nullptr));
    if (!j.device_) {
        return fail_win32("open volume " + str::to_utf8(device) + " (administrator rights required)");
    }
    j.root_dir_.reset(::CreateFileW(mp.c_str(), FILE_READ_ATTRIBUTES,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!j.root_dir_) {
        return fail_win32("open volume root " + str::to_utf8(mp));
    }
    return j;
}

Result<UsnCursor> UsnJournal::query(bool create_if_inactive) {
    USN_JOURNAL_DATA_V2 data{};
    DWORD bytes = 0;
    if (!::DeviceIoControl(device_.get(), FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &data, sizeof(data), &bytes, nullptr)) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_JOURNAL_NOT_ACTIVE && create_if_inactive) {
            CREATE_USN_JOURNAL_DATA create{32ull * 1024 * 1024, 8ull * 1024 * 1024};
            if (!::DeviceIoControl(device_.get(), FSCTL_CREATE_USN_JOURNAL, &create, sizeof(create), nullptr, 0,
                                   &bytes, nullptr)) {
                return fail_win32("FSCTL_CREATE_USN_JOURNAL");
            }
            return query(false);
        }
        return fail_win32(err, "FSCTL_QUERY_USN_JOURNAL on " + str::to_utf8(volume_.root()));
    }
    UsnCursor c;
    c.volume_guid_path = volume_.guid_path;
    c.root = volume_.root();
    c.volume_serial = volume_.serial;
    c.journal_id = data.UsnJournalID;
    c.next_usn = data.NextUsn;
    c.lowest_valid_usn = data.LowestValidUsn;
    c.max_size = data.MaximumSize;
    c.taken_at = now_filetime();
    return c;
}

namespace {

bool parse_record(const std::byte* p, std::size_t available, RawUsnRecord& out) {
    if (available < sizeof(USN_RECORD_COMMON_HEADER)) {
        return false;
    }
    USN_RECORD_COMMON_HEADER header{};
    std::memcpy(&header, p, sizeof(header));
    if (header.RecordLength < sizeof(header) || header.RecordLength > available) {
        return false;
    }
    out.major_version = header.MajorVersion;
    if (header.MajorVersion == 2) {
        if (header.RecordLength < offsetof(USN_RECORD_V2, FileName)) {
            return false;
        }
        USN_RECORD_V2 r{};
        std::memcpy(&r, p, offsetof(USN_RECORD_V2, FileName));
        out.usn = r.Usn;
        out.timestamp = r.TimeStamp.QuadPart;
        out.reason = r.Reason;
        out.source_info = r.SourceInfo;
        out.attributes = r.FileAttributes;
        out.frn = FileId128::from_u64(r.FileReferenceNumber);
        out.parent_frn = FileId128::from_u64(r.ParentFileReferenceNumber);
        if (static_cast<std::size_t>(r.FileNameOffset) + r.FileNameLength > header.RecordLength) {
            return false;
        }
        out.name.assign(reinterpret_cast<const wchar_t*>(p + r.FileNameOffset), r.FileNameLength / sizeof(wchar_t));
        return true;
    }
    if (header.MajorVersion == 3) {
        if (header.RecordLength < offsetof(USN_RECORD_V3, FileName)) {
            return false;
        }
        USN_RECORD_V3 r{};
        std::memcpy(&r, p, offsetof(USN_RECORD_V3, FileName));
        out.usn = r.Usn;
        out.timestamp = r.TimeStamp.QuadPart;
        out.reason = r.Reason;
        out.source_info = r.SourceInfo;
        out.attributes = r.FileAttributes;
        std::memcpy(out.frn.bytes.data(), r.FileReferenceNumber.Identifier, 16);
        std::memcpy(out.parent_frn.bytes.data(), r.ParentFileReferenceNumber.Identifier, 16);
        if (static_cast<std::size_t>(r.FileNameOffset) + r.FileNameLength > header.RecordLength) {
            return false;
        }
        out.name.assign(reinterpret_cast<const wchar_t*>(p + r.FileNameOffset), r.FileNameLength / sizeof(wchar_t));
        return true;
    }
    return false;  // V4 range records carry no names; not used.
}

}  // namespace

Result<UsnReadResult> UsnJournal::read_range(const UsnCursor& from, std::int64_t until_usn, std::size_t max_records) {
    UsnReadResult result;
    UM_TRY_ASSIGN(const auto current, query(false));
    if (current.journal_id != from.journal_id) {
        result.journal_reset = true;
        result.end_usn = current.next_usn;
        return result;
    }
    std::int64_t start = from.next_usn;
    if (start < current.lowest_valid_usn) {
        result.truncated = true;
        start = current.lowest_valid_usn;
    }

    std::vector<std::byte> buffer(1u << 20);
    while (start < until_usn) {
        READ_USN_JOURNAL_DATA_V1 rd{};
        rd.StartUsn = start;
        rd.ReasonMask = 0xFFFFFFFF;
        rd.ReturnOnlyOnClose = FALSE;
        rd.Timeout = 0;
        rd.BytesToWaitFor = 0;
        rd.UsnJournalID = from.journal_id;
        rd.MinMajorVersion = 2;
        rd.MaxMajorVersion = 3;
        DWORD bytes = 0;
        if (!::DeviceIoControl(device_.get(), FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd), buffer.data(),
                               static_cast<DWORD>(buffer.size()), &bytes, nullptr)) {
            const DWORD err = ::GetLastError();
            if (err == ERROR_JOURNAL_ENTRY_DELETED) {
                UM_TRY_ASSIGN(const auto again, query(false));
                result.truncated = true;
                if (again.lowest_valid_usn <= start) {
                    return fail_win32(err, "FSCTL_READ_USN_JOURNAL");
                }
                start = again.lowest_valid_usn;
                continue;
            }
            if (err == ERROR_JOURNAL_DELETE_IN_PROGRESS || err == ERROR_JOURNAL_NOT_ACTIVE) {
                result.journal_reset = true;
                break;
            }
            return fail_win32(err, "FSCTL_READ_USN_JOURNAL");
        }
        if (bytes < sizeof(USN)) {
            break;
        }
        USN next = 0;
        std::memcpy(&next, buffer.data(), sizeof(USN));
        std::size_t offset = sizeof(USN);
        bool stop = false;
        while (offset < bytes) {
            if (bytes - offset < sizeof(USN_RECORD_COMMON_HEADER)) {
                break;
            }
            RawUsnRecord rec;
            const auto* p = buffer.data() + offset;
            USN_RECORD_COMMON_HEADER header{};
            std::memcpy(&header, p, sizeof(header));
            if (header.RecordLength == 0) {
                break;
            }
            if (parse_record(p, bytes - offset, rec)) {
                if (rec.usn >= until_usn) {
                    stop = true;
                    break;
                }
                result.records.push_back(std::move(rec));
                if (result.records.size() >= max_records) {
                    result.record_limit_hit = true;
                    stop = true;
                    break;
                }
            }
            offset += header.RecordLength;
        }
        if (stop || next <= start) {
            break;
        }
        start = next;
    }
    result.end_usn = until_usn;
    return result;
}

Result<std::optional<std::wstring>> UsnJournal::path_from_id(const FileId128& id) {
    FILE_ID_DESCRIPTOR desc{};
    desc.dwSize = sizeof(desc);
    desc.Type = ExtendedFileIdType;
    std::memcpy(desc.ExtendedFileId.Identifier, id.bytes.data(), 16);
    wil::unique_hfile h(::OpenFileById(root_dir_.get(), &desc, FILE_READ_ATTRIBUTES,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT));
    if (!h) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_INVALID_PARAMETER || err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND ||
            err == ERROR_CANT_ACCESS_FILE || err == ERROR_DELETE_PENDING) {
            return std::optional<std::wstring>{};
        }
        return fail_win32(err, "OpenFileById " + id.hex());
    }
    std::wstring buffer(1024, L'\0');
    for (int attempt = 0; attempt < 2; ++attempt) {
        DWORD n = ::GetFinalPathNameByHandleW(h.get(), buffer.data(), static_cast<DWORD>(buffer.size()),
                                              FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n == 0) {
            n = ::GetFinalPathNameByHandleW(h.get(), buffer.data(), static_cast<DWORD>(buffer.size()),
                                            FILE_NAME_NORMALIZED | VOLUME_NAME_GUID);
        }
        if (n == 0) {
            return fail_win32("GetFinalPathNameByHandle " + id.hex());
        }
        if (n < buffer.size()) {
            buffer.resize(n);
            return std::optional<std::wstring>(path::normalize(buffer));
        }
        buffer.assign(n + 1, L'\0');
    }
    return fail(Errc::internal, "GetFinalPathNameByHandle size race");
}

}  // namespace unmark::snapshot
