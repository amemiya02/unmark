#pragma once
// Core domain model shared by the tracker, the persistence layer, the uninstaller and IPC.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "unmark/core/enum_names.hpp"
#include "unmark/core/time.hpp"

namespace unmark {

using SessionId = std::int64_t;
using RunId = std::int64_t;

// Net effect of an install session on one artifact.
enum class OpType : std::uint8_t { created = 1, modified = 2, deleted = 3 };

// How an artifact was linked to the install session.
enum class Attribution : std::uint8_t {
    process = 1,       // written by a process of the tracked installer tree (ETW)
    broker = 2,        // written by a system broker (msiexec, TrustedInstaller, services, ...) and correlated
    correlated = 3,    // seen in the snapshot/USN delta and matched by install-location/name heuristics
    unattributed = 4,  // changed inside the install window without supporting evidence
};

enum class Confidence : std::uint8_t { low = 1, medium = 2, high = 3 };

enum class SessionState : std::uint8_t {
    tracking = 1,
    reconciling,
    completed,
    failed,
    cancelled,
    uninstalling,
    uninstalled,
    partially_uninstalled,
};

enum class RegistryArtifactKind : std::uint8_t { key = 1, value = 2 };

enum class SystemArtifactType : std::uint8_t {
    service = 1,
    scheduled_task,
    environment_variable,
    firewall_rule,
    font,
    root_certificate,
    wmi_subscription,
    com_class,
    prog_id,
    file_association,
    shell_extension,
    uninstall_entry,
    startup_entry,
};

template <>
struct EnumNames<OpType> {
    static constexpr std::array entries{
        std::pair{OpType::created, std::string_view{"created"}},
        std::pair{OpType::modified, std::string_view{"modified"}},
        std::pair{OpType::deleted, std::string_view{"deleted"}},
    };
};

template <>
struct EnumNames<Attribution> {
    static constexpr std::array entries{
        std::pair{Attribution::process, std::string_view{"process"}},
        std::pair{Attribution::broker, std::string_view{"broker"}},
        std::pair{Attribution::correlated, std::string_view{"correlated"}},
        std::pair{Attribution::unattributed, std::string_view{"unattributed"}},
    };
};

template <>
struct EnumNames<Confidence> {
    static constexpr std::array entries{
        std::pair{Confidence::low, std::string_view{"low"}},
        std::pair{Confidence::medium, std::string_view{"medium"}},
        std::pair{Confidence::high, std::string_view{"high"}},
    };
};

template <>
struct EnumNames<SessionState> {
    static constexpr std::array entries{
        std::pair{SessionState::tracking, std::string_view{"tracking"}},
        std::pair{SessionState::reconciling, std::string_view{"reconciling"}},
        std::pair{SessionState::completed, std::string_view{"completed"}},
        std::pair{SessionState::failed, std::string_view{"failed"}},
        std::pair{SessionState::cancelled, std::string_view{"cancelled"}},
        std::pair{SessionState::uninstalling, std::string_view{"uninstalling"}},
        std::pair{SessionState::uninstalled, std::string_view{"uninstalled"}},
        std::pair{SessionState::partially_uninstalled, std::string_view{"partially_uninstalled"}},
    };
};

template <>
struct EnumNames<RegistryArtifactKind> {
    static constexpr std::array entries{
        std::pair{RegistryArtifactKind::key, std::string_view{"key"}},
        std::pair{RegistryArtifactKind::value, std::string_view{"value"}},
    };
};

template <>
struct EnumNames<SystemArtifactType> {
    static constexpr std::array entries{
        std::pair{SystemArtifactType::service, std::string_view{"service"}},
        std::pair{SystemArtifactType::scheduled_task, std::string_view{"scheduled_task"}},
        std::pair{SystemArtifactType::environment_variable, std::string_view{"environment_variable"}},
        std::pair{SystemArtifactType::firewall_rule, std::string_view{"firewall_rule"}},
        std::pair{SystemArtifactType::font, std::string_view{"font"}},
        std::pair{SystemArtifactType::root_certificate, std::string_view{"root_certificate"}},
        std::pair{SystemArtifactType::wmi_subscription, std::string_view{"wmi_subscription"}},
        std::pair{SystemArtifactType::com_class, std::string_view{"com_class"}},
        std::pair{SystemArtifactType::prog_id, std::string_view{"prog_id"}},
        std::pair{SystemArtifactType::file_association, std::string_view{"file_association"}},
        std::pair{SystemArtifactType::shell_extension, std::string_view{"shell_extension"}},
        std::pair{SystemArtifactType::uninstall_entry, std::string_view{"uninstall_entry"}},
        std::pair{SystemArtifactType::startup_entry, std::string_view{"startup_entry"}},
    };
};

// Raw registry value payload exactly as returned by RegQueryValueExW.
struct RegistryValueData {
    std::uint32_t type = 0;          // REG_SZ, REG_DWORD, ...
    std::vector<std::byte> data;

    friend bool operator==(const RegistryValueData&, const RegistryValueData&) = default;
};

struct ArtifactProvenance {
    Attribution attribution = Attribution::unattributed;
    Confidence confidence = Confidence::low;
    std::optional<std::uint32_t> pid;     // most relevant writer process, if known
    bool excluded = false;                // kept for review, excluded from default uninstall
    std::string exclusion_reason;         // rule id / heuristic name
    FileTime first_seen = 0;
    FileTime last_seen = 0;
};

struct FileArtifact {
    std::int64_t id = 0;
    SessionId session_id = 0;
    std::wstring path;                         // display path (no stream suffix)
    std::wstring stream_name;                  // empty = default data stream
    OpType op = OpType::created;
    bool is_directory = false;
    std::optional<std::string> post_install_sha256;  // lowercase hex
    std::optional<std::uint64_t> post_install_size;
    std::optional<FileTime> post_install_mtime;
    std::optional<std::uint32_t> file_attributes;
    bool is_reparse_point = false;
    std::optional<std::uint32_t> reparse_tag;
    std::optional<std::wstring> reparse_target;
    std::optional<std::uint32_t> hard_link_count;
    std::optional<std::uint32_t> volume_serial;
    std::optional<std::string> file_reference;  // hex FRN (64 or 128 bit)
    std::optional<std::wstring> renamed_from;
    bool renamed_origin_modified = false;      // moved pre-existing content had been rewritten first
    std::optional<std::wstring> quarantine_path;
    ArtifactProvenance provenance;
};

struct RegistryArtifact {
    std::int64_t id = 0;
    SessionId session_id = 0;
    std::wstring hive;                         // "HKLM" or "HKU"
    std::wstring subkey;                       // path below the hive (HKU: starts with the SID)
    RegistryArtifactKind kind = RegistryArtifactKind::value;
    std::optional<std::wstring> value_name;    // set for kind == value ("" = default value)
    int wow64_view = 64;                       // 32 when inside a WOW6432Node subtree
    OpType op = OpType::created;
    std::optional<RegistryValueData> before;   // modified / deleted values: exact Before-State
    std::optional<RegistryValueData> after;    // created / modified values
    ArtifactProvenance provenance;

    [[nodiscard]] std::wstring full_key_path() const { return hive + L"\\" + subkey; }
};

struct SystemArtifact {
    std::int64_t id = 0;
    SessionId session_id = 0;
    SystemArtifactType type = SystemArtifactType::service;
    std::wstring identifier;                   // service name, task path, rule name, thumbprint, ...
    OpType op = OpType::created;
    std::optional<std::string> before_json;    // UTF-8 JSON object
    std::optional<std::string> after_json;
    ArtifactProvenance provenance;
};

struct SessionProcess {
    std::int64_t id = 0;
    SessionId session_id = 0;
    std::uint32_t pid = 0;
    std::optional<std::uint32_t> parent_pid;
    std::wstring image_path;
    std::wstring command_line;
    FileTime started_at = 0;
    std::optional<FileTime> ended_at;
    std::optional<std::uint32_t> exit_code;
    bool is_root = false;
    bool is_broker = false;
};

struct InstallSession {
    SessionId id = 0;
    std::string uuid;
    std::wstring display_name;
    std::wstring product_name;
    std::wstring publisher;
    std::wstring product_version;
    std::wstring msi_product_code;
    std::wstring install_location;
    std::wstring uninstall_string;
    std::wstring quiet_uninstall_string;
    std::wstring uninstall_key_path;
    std::wstring installer_path;
    std::string installer_sha256;
    std::wstring user_sid;
    SessionState state = SessionState::tracking;
    FileTime started_at = 0;
    std::optional<FileTime> ended_at;
    std::uint64_t etw_events_lost = 0;
    std::uint64_t etw_buffers_lost = 0;
    std::string usn_cursors_json;              // JSON array of volume cursors
    std::string stats_json;                    // JSON object (artifact counts, timings)
    std::string error_message;
    FileTime created_at = 0;
    FileTime updated_at = 0;
};

}  // namespace unmark
