#include "unmark/crypto/authenticode.hpp"

#include <windows.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <cstdint>
#include <format>
#include <span>

#include "unmark/core/strings.hpp"

namespace unmark::crypto {

namespace {

std::string hex(const BYTE* data, DWORD size) {
    return str::hex_encode(std::span<const std::uint8_t>(data, size));
}

}  // namespace

SignatureInfo verify_authenticode(const std::wstring& file, void* handle) {
    SignatureInfo info;
    info.checked = true;
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = file.c_str();
    fi.hFile = static_cast<HANDLE>(handle);  // when set, the content is read through this (verified) handle

    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    // Revocation is not checked online (the service must not block on the network); the
    // signer is pinned to the service's own certificate instead.
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG rc = ::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    info.trusted = rc == ERROR_SUCCESS;
    info.status = info.trusted ? "valid" : std::format("WinVerifyTrust 0x{:08X}", static_cast<std::uint32_t>(rc));

    if (wd.hWVTStateData != nullptr) {
        if (info.trusted) {
            CRYPT_PROVIDER_DATA* pd = ::WTHelperProvDataFromStateData(wd.hWVTStateData);
            CRYPT_PROVIDER_SGNR* signer = pd != nullptr ? ::WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : nullptr;
            CRYPT_PROVIDER_CERT* cert = signer != nullptr ? ::WTHelperGetProvCertFromChain(signer, 0) : nullptr;
            if (cert != nullptr && cert->pCert != nullptr) {
                BYTE thumb[32];
                DWORD size = sizeof(thumb);
                if (::CertGetCertificateContextProperty(cert->pCert, CERT_SHA256_HASH_PROP_ID, thumb, &size)) {
                    info.signer_sha256 = hex(thumb, size);
                }
                wchar_t subject[512];
                if (::CertGetNameStringW(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, subject, 512) > 1) {
                    info.signer_subject = str::to_utf8(subject);
                }
            }
            if (info.signer_sha256.empty()) {
                info.trusted = false;
                info.status = "signer certificate unavailable";
            }
        }
        wd.dwStateAction = WTD_STATEACTION_CLOSE;
        ::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    }
    return info;
}

}  // namespace unmark::crypto
