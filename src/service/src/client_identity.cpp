#include "client_identity.hpp"

#include <windows.h>
#include <aclapi.h>

#include <format>

#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/fs/file_info.hpp"

namespace unmark::service {

namespace {

// "X:\..." on a local fixed disk; no UNC, device, network-mapped or removable path.
bool is_local_fixed_path(const std::wstring& normalized) {
    if (normalized.size() < 3 || normalized[1] != L':' || normalized[2] != L'\\') return false;
    const wchar_t drive = normalized[0];
    if (!((drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z'))) return false;
    const wchar_t root[4] = {drive, L':', L'\\', L'\0'};
    return ::GetDriveTypeW(root) == DRIVE_FIXED;
}

}  // namespace

Result<VerifiedClient> identify_pipe_client(HANDLE pipe) {
    VerifiedClient out;
    ULONG pid = 0;
    if (!::GetNamedPipeClientProcessId(pipe, &pid)) {
        return fail_win32("GetNamedPipeClientProcessId");
    }
    ULONG session = 0;
    if (::GetNamedPipeClientSessionId(pipe, &session)) {
        out.identity.session_id = session;
    }
    out.identity.pid = pid;

    // The client's token, at the impersonation level it granted. Never keep impersonating:
    // revert immediately, and fail fast if the thread cannot return to the service identity.
    if (!::ImpersonateNamedPipeClient(pipe)) {
        return fail_win32("ImpersonateNamedPipeClient");
    }
    HANDLE token = nullptr;
    const BOOL opened = ::OpenThreadToken(::GetCurrentThread(), TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token);
    const DWORD open_error = ::GetLastError();
    if (!::RevertToSelf()) {
        ::RaiseFailFastException(nullptr, nullptr, 0);  // never continue as the client
    }
    if (!opened) {
        return fail_win32(open_error, "OpenThreadToken(client)");  // anonymous clients end here
    }
    wil::unique_handle granted(token);
    // Keep only an identification-level copy, even if the client offered impersonation.
    HANDLE identification = nullptr;
    if (!::DuplicateTokenEx(granted.get(), TOKEN_QUERY, nullptr, SecurityIdentification, TokenImpersonation,
                            &identification)) {
        return fail_win32("DuplicateTokenEx(client)");
    }
    out.token.reset(identification);
    granted.reset();

    UM_TRY_ASSIGN(out.identity.user_sid, security::token_user_sid(out.token.get()));
    out.identity.local_system = out.identity.user_sid == L"S-1-5-18";
    DWORD size = 0;
    DWORD is_app_container = 0;
    if (::GetTokenInformation(out.token.get(), TokenIsAppContainer, &is_app_container, sizeof(is_app_container), &size) &&
        is_app_container != 0) {
        return fail(Errc::access_denied, "AppContainer processes may not use the service");
    }
    alignas(TOKEN_MANDATORY_LABEL) std::byte label_buf[128]{};
    if (!::GetTokenInformation(out.token.get(), TokenIntegrityLevel, label_buf, sizeof(label_buf), &size)) {
        return fail_win32("GetTokenInformation(TokenIntegrityLevel)");
    }
    const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(label_buf);
    const DWORD rid = *::GetSidSubAuthority(label->Label.Sid, *::GetSidSubAuthorityCount(label->Label.Sid) - 1);
    if (rid < SECURITY_MANDATORY_MEDIUM_RID) {
        return fail(Errc::access_denied, "processes below Medium integrity may not use the service");
    }
    TOKEN_ELEVATION elevation{};
    if (::GetTokenInformation(out.token.get(), TokenElevation, &elevation, sizeof(elevation), &size)) {
        out.identity.elevated = elevation.TokenIsElevated != 0;
    }
    out.identity.admin_capable = security::token_is_admin_capable(out.token.get()).value_or(false);

    wil::unique_handle process(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) {
        return fail_win32(std::format("OpenProcess(client {})", pid));
    }
    std::wstring image(32768, L'\0');
    DWORD len = static_cast<DWORD>(image.size());
    if (!::QueryFullProcessImageNameW(process.get(), 0, image.data(), &len)) {
        return fail_win32("QueryFullProcessImageNameW(client)");
    }
    image.resize(len);
    out.identity.image_path = std::move(image);
    // The process token must belong to the same user as the pipe token (a process cannot
    // present someone else's identity on the pipe unless it impersonates them).
    wil::unique_handle process_token;
    if (!::OpenProcessToken(process.get(), TOKEN_QUERY, &process_token)) {
        return fail_win32("OpenProcessToken(client)");
    }
    UM_TRY_ASSIGN(const auto process_sid, security::token_user_sid(process_token.get()));
    if (!str::iequals(process_sid, out.identity.user_sid) && !out.identity.local_system) {
        return fail(Errc::access_denied, "the pipe client impersonates another user");
    }
    return out;
}

Status check_client_location(const ClientIdentity& client, const ClientPolicy& policy) {
    const auto image = path::normalize(client.image_path);
    if (!is_local_fixed_path(image)) {
        return fail(Errc::access_denied, "client image is not on a local fixed volume: " + str::to_utf8(client.image_path));
    }
    const auto image_key = path::key(image);
    for (const auto& dir : policy.trusted_directories) {
        if (path::is_under(image_key, path::key(path::normalize(dir)))) {
            return {};
        }
    }
    return fail(Errc::access_denied, "client image is outside the trusted installation directories: " +
                                         str::to_utf8(client.image_path));
}

void verify_client_signature(ClientIdentity& client) {
    const auto image = path::normalize(client.image_path);
    wil::unique_hfile h(::CreateFileW(path::to_extended(image).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                                      nullptr));
    if (!h) {
        client.signature = SignatureInfo{true, false, {}, {}, "cannot open the client image"};
        return;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(h.get(), &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !fs::handle_refers_to(h.get(), image)) {
        client.signature = SignatureInfo{true, false, {}, {}, "the client image path is redirected"};
        return;
    }
    client.signature = verify_authenticode(image, h.get());
}

Status authorize_client(const ClientIdentity& client, const ClientPolicy& policy) {
    if (client.local_system) {
        return {};  // another SYSTEM component; it could do everything the service does anyway
    }
    UM_TRY(check_client_location(client, policy));
    if (!policy.require_signature) {
        return {};  // unsigned build (UNMARK_ALLOW_UNSIGNED_CLIENTS): the install location is the only check
    }
    if (policy.expected_signer_sha256.empty()) {
        return fail(Errc::access_denied, "the service binary is not signed, so no client can be authenticated");
    }
    if (!client.signature.trusted) {
        return fail(Errc::access_denied, "client image signature is not valid: " + client.signature.status);
    }
    if (!str::iequals_ascii(client.signature.signer_sha256, policy.expected_signer_sha256)) {
        return fail(Errc::access_denied, "client image is signed by a different publisher (" +
                                             client.signature.signer_subject + ")");
    }
    return {};
}

Result<bool> token_can_read(HANDLE token, HANDLE file) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD rc = ::GetSecurityInfo(file, SE_FILE_OBJECT,
                                       OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                           DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                                       nullptr, nullptr, nullptr, nullptr, &sd);
    if (rc != ERROR_SUCCESS) {
        return fail_win32(rc, "GetSecurityInfo");
    }
    auto free_sd = wil::scope_exit([&] { ::LocalFree(sd); });
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    PRIVILEGE_SET privileges{};
    DWORD privileges_size = sizeof(privileges);
    DWORD granted = 0;
    BOOL status = FALSE;
    if (!::AccessCheck(sd, token, FILE_READ_DATA, &mapping, &privileges, &privileges_size, &granted, &status)) {
        return fail_win32("AccessCheck");
    }
    return status != FALSE;
}

}  // namespace unmark::service
