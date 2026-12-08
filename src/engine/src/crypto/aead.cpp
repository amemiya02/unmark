#include "unmark/crypto/aead.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>

#include <wil/resource.h>

#include "unmark/crypto/hash.hpp"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace unmark::crypto {

namespace {

constexpr NTSTATUS k_status_auth_tag_mismatch = static_cast<NTSTATUS>(0xC000A002L);  // ntstatus.h

Error nt_error(NTSTATUS status, std::string context, std::source_location loc = std::source_location::current()) {
    auto e = Error::from_hresult(static_cast<std::int32_t>(HRESULT_FROM_NT(status)), std::move(context), loc);
    e.code = Errc::crypto;
    return e;
}

BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO mode_info(const GcmNonce& nonce, std::span<const std::byte> aad, GcmTag& tag) {
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = reinterpret_cast<PUCHAR>(const_cast<std::byte*>(nonce.data()));
    info.cbNonce = static_cast<ULONG>(nonce.size());
    info.pbAuthData = aad.empty() ? nullptr : reinterpret_cast<PUCHAR>(const_cast<std::byte*>(aad.data()));
    info.cbAuthData = static_cast<ULONG>(aad.size());
    info.pbTag = reinterpret_cast<PUCHAR>(tag.data());
    info.cbTag = static_cast<ULONG>(tag.size());
    return info;
}

}  // namespace

Result<Aes256Gcm> Aes256Gcm::create(std::span<const std::byte> key) {
    if (key.size() != k_aes256_key_bytes) {
        return fail(Errc::invalid_argument, "AES-256 requires a 32-byte key");
    }
    Aes256Gcm a;
    BCRYPT_KEY_HANDLE handle = nullptr;
    const NTSTATUS st = ::BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &handle, nullptr, 0,
                                                     reinterpret_cast<PUCHAR>(const_cast<std::byte*>(key.data())),
                                                     static_cast<ULONG>(key.size()), 0);
    if (!BCRYPT_SUCCESS(st)) {
        return std::unexpected(nt_error(st, "BCryptGenerateSymmetricKey(AES-GCM)"));
    }
    a.key_ = handle;
    return a;
}

Aes256Gcm::Aes256Gcm(Aes256Gcm&& other) noexcept : key_(std::exchange(other.key_, nullptr)) {}

Aes256Gcm& Aes256Gcm::operator=(Aes256Gcm&& other) noexcept {
    if (this != &other) {
        if (key_ != nullptr) {
            ::BCryptDestroyKey(static_cast<BCRYPT_KEY_HANDLE>(key_));
        }
        key_ = std::exchange(other.key_, nullptr);
    }
    return *this;
}

Aes256Gcm::~Aes256Gcm() {
    if (key_ != nullptr) {
        ::BCryptDestroyKey(static_cast<BCRYPT_KEY_HANDLE>(key_));
    }
}

Status Aes256Gcm::encrypt(const GcmNonce& nonce, std::span<const std::byte> aad, std::span<const std::byte> plaintext,
                          std::span<std::byte> ciphertext, GcmTag& tag) const {
    if (ciphertext.size() != plaintext.size()) {
        return fail(Errc::invalid_argument, "ciphertext buffer size mismatch");
    }
    auto info = mode_info(nonce, aad, tag);
    ULONG written = 0;
    const NTSTATUS st = ::BCryptEncrypt(static_cast<BCRYPT_KEY_HANDLE>(key_),
                                        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(plaintext.data())),
                                        static_cast<ULONG>(plaintext.size()), &info, nullptr, 0,
                                        reinterpret_cast<PUCHAR>(ciphertext.data()),
                                        static_cast<ULONG>(ciphertext.size()), &written, 0);
    if (!BCRYPT_SUCCESS(st)) {
        return std::unexpected(nt_error(st, "BCryptEncrypt(AES-GCM)"));
    }
    return {};
}

Status Aes256Gcm::decrypt(const GcmNonce& nonce, std::span<const std::byte> aad, std::span<const std::byte> ciphertext,
                          const GcmTag& tag, std::span<std::byte> plaintext) const {
    if (ciphertext.size() != plaintext.size()) {
        return fail(Errc::invalid_argument, "plaintext buffer size mismatch");
    }
    GcmTag tag_copy = tag;
    auto info = mode_info(nonce, aad, tag_copy);
    ULONG written = 0;
    const NTSTATUS st = ::BCryptDecrypt(static_cast<BCRYPT_KEY_HANDLE>(key_),
                                        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(ciphertext.data())),
                                        static_cast<ULONG>(ciphertext.size()), &info, nullptr, 0,
                                        reinterpret_cast<PUCHAR>(plaintext.data()),
                                        static_cast<ULONG>(plaintext.size()), &written, 0);
    if (st == k_status_auth_tag_mismatch) {
        secure_zero(plaintext);
        return fail(Errc::integrity_violation, "authentication tag mismatch (wrong key or tampered data)");
    }
    if (!BCRYPT_SUCCESS(st)) {
        secure_zero(plaintext);
        return std::unexpected(nt_error(st, "BCryptDecrypt(AES-GCM)"));
    }
    return {};
}

Result<std::vector<std::byte>> dpapi_protect(std::span<const std::byte> plaintext, std::span<const std::byte> entropy,
                                             DpapiScope scope) {
    DATA_BLOB in{static_cast<DWORD>(plaintext.size()), reinterpret_cast<BYTE*>(const_cast<std::byte*>(plaintext.data()))};
    DATA_BLOB ent{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(const_cast<std::byte*>(entropy.data()))};
    DATA_BLOB out{};
    const DWORD flags = CRYPTPROTECT_UI_FORBIDDEN | (scope == DpapiScope::local_machine ? CRYPTPROTECT_LOCAL_MACHINE : 0);
    if (!::CryptProtectData(&in, L"Unmark vault key", entropy.empty() ? nullptr : &ent, nullptr, nullptr, flags,
                            &out)) {
        return fail_win32("CryptProtectData");
    }
    std::vector<std::byte> blob(reinterpret_cast<std::byte*>(out.pbData),
                                reinterpret_cast<std::byte*>(out.pbData) + out.cbData);
    ::LocalFree(out.pbData);
    return blob;
}

Result<std::vector<std::byte>> dpapi_unprotect(std::span<const std::byte> blob, std::span<const std::byte> entropy) {
    DATA_BLOB in{static_cast<DWORD>(blob.size()), reinterpret_cast<BYTE*>(const_cast<std::byte*>(blob.data()))};
    DATA_BLOB ent{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(const_cast<std::byte*>(entropy.data()))};
    DATA_BLOB out{};
    if (!::CryptUnprotectData(&in, nullptr, entropy.empty() ? nullptr : &ent, nullptr, nullptr,
                              CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        auto e = Error::last_win32("CryptUnprotectData");
        e.code = Errc::integrity_violation;
        return std::unexpected(std::move(e));
    }
    std::vector<std::byte> plain(reinterpret_cast<std::byte*>(out.pbData),
                                 reinterpret_cast<std::byte*>(out.pbData) + out.cbData);
    ::SecureZeroMemory(out.pbData, out.cbData);
    ::LocalFree(out.pbData);
    return plain;
}

}  // namespace unmark::crypto
