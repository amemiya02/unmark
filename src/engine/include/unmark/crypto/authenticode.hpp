#pragma once
// Authenticode verification (WinVerifyTrust) shared by the service (client pinning) and
// unmark-setup (update signer continuity).

#include <string>

namespace unmark::crypto {

struct SignatureInfo {
    bool checked = false;        // verification was attempted
    bool trusted = false;        // WinVerifyTrust: valid embedded signature, chain to a trusted root
    std::string signer_sha256;   // leaf signer certificate SHA-256 thumbprint (lower-case hex)
    std::string signer_subject;
    std::string status;          // human readable verification result
};

// Verifies `file` through `handle` when given (opened without following links). Revocation
// is not checked online; callers pin the signer thumbprint instead.
[[nodiscard]] SignatureInfo verify_authenticode(const std::wstring& file, void* handle = nullptr);

}  // namespace unmark::crypto
