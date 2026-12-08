#pragma once
// Who is on the other end of the pipe, and may they talk to the service?
//
// Identification happens once per connection, after the first frame was read:
//   GetNamedPipeClientProcessId -> process image (QueryFullProcessImageNameW)
//   ImpersonateNamedPipeClient  -> the client's token (user SID, elevation, admin membership,
//                                  integrity level, AppContainer), kept at identification level
// Authorization then requires, in this order (LocalSystem clients are exempt):
//   1. the image is on a local fixed volume inside a trusted (administrator-only) directory:
//      nothing outside them is ever opened, so a client started from a UNC/WebDAV path
//      cannot make SYSTEM authenticate to a remote host. Always enforced, also by builds
//      that accept unsigned clients (UNMARK_ALLOW_UNSIGNED_CLIENTS);
//   2. when signatures are required (production builds): a valid Authenticode signature,
//      verified through a handle that does not follow links, by the same certificate that
//      signed the service.
// A same-user attacker therefore cannot sideload DLLs into a copied, genuinely signed client.

#include <windows.h>

#include <wil/resource.h>

#include <cstdint>
#include <string>
#include <vector>

#include "unmark/core/error.hpp"
#include "unmark/crypto/authenticode.hpp"

namespace unmark::service {

// Authenticode verification lives in the engine (shared with unmark-setup).
using crypto::SignatureInfo;
using crypto::verify_authenticode;

struct ClientIdentity {
    std::uint32_t pid = 0;
    std::uint32_t session_id = 0;   // terminal services session
    std::wstring image_path;
    std::wstring user_sid;
    bool admin_capable = false;     // member of BUILTIN\Administrators (incl. UAC-filtered)
    bool elevated = false;
    bool local_system = false;
    SignatureInfo signature;
};

struct VerifiedClient {
    ClientIdentity identity;
    // Identification-level impersonation token of the client: usable for AccessCheck and
    // token queries, never to act as the client.
    wil::unique_handle token;
};

// Must be called after at least one frame was read from `pipe`. Rejects anonymous clients,
// AppContainer processes and tokens below Medium integrity.
[[nodiscard]] Result<VerifiedClient> identify_pipe_client(HANDLE pipe);

struct ClientPolicy {
    bool require_signature = true;                 // forced on unless UNMARK_ALLOW_UNSIGNED_CLIENTS
    std::string expected_signer_sha256;            // the service's own signer
    std::vector<std::wstring> trusted_directories; // client images must be inside one of these
};

// Step 1: local fixed volume + trusted directory (no file is opened).
[[nodiscard]] Status check_client_location(const ClientIdentity& client, const ClientPolicy& policy);
// Step 2: fills client.signature by verifying the image through a no-follow handle.
void verify_client_signature(ClientIdentity& client);
// Decision over the identity: location always; signature and signer pin when required.
[[nodiscard]] Status authorize_client(const ClientIdentity& client, const ClientPolicy& policy);

// May `token` read `file` (FILE_READ_DATA)? Used to make sure the service never reads a file
// on behalf of a client that could not read it itself. Works with identification tokens.
[[nodiscard]] Result<bool> token_can_read(HANDLE token, HANDLE file);

}  // namespace unmark::service
