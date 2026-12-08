#pragma once
// AES-256-GCM (Windows CNG, BCRYPT_AES_GCM_ALG_HANDLE) and DPAPI key protection.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "unmark/core/error.hpp"

namespace unmark::crypto {

inline constexpr std::size_t k_aes256_key_bytes = 32;
inline constexpr std::size_t k_gcm_nonce_bytes = 12;
inline constexpr std::size_t k_gcm_tag_bytes = 16;

using GcmNonce = std::array<std::byte, k_gcm_nonce_bytes>;
using GcmTag = std::array<std::byte, k_gcm_tag_bytes>;

class Aes256Gcm {
public:
    [[nodiscard]] static Result<Aes256Gcm> create(std::span<const std::byte> key);

    Aes256Gcm(Aes256Gcm&& other) noexcept;
    Aes256Gcm& operator=(Aes256Gcm&& other) noexcept;
    Aes256Gcm(const Aes256Gcm&) = delete;
    Aes256Gcm& operator=(const Aes256Gcm&) = delete;
    ~Aes256Gcm();

    // `ciphertext` must be plaintext.size() bytes. A nonce must never repeat under one key.
    [[nodiscard]] Status encrypt(const GcmNonce& nonce, std::span<const std::byte> aad,
                                 std::span<const std::byte> plaintext, std::span<std::byte> ciphertext,
                                 GcmTag& tag) const;
    // Fails with integrity_violation when the tag does not authenticate (wrong key, tampered
    // ciphertext/AAD); `plaintext` must then be discarded.
    [[nodiscard]] Status decrypt(const GcmNonce& nonce, std::span<const std::byte> aad,
                                 std::span<const std::byte> ciphertext, const GcmTag& tag,
                                 std::span<std::byte> plaintext) const;

private:
    Aes256Gcm() = default;
    void* key_ = nullptr;  // BCRYPT_KEY_HANDLE
};

enum class DpapiScope : std::uint8_t {
    current_user,   // only the same account can decrypt (the service uses LocalSystem)
    local_machine,  // any process on this machine can decrypt
};

[[nodiscard]] Result<std::vector<std::byte>> dpapi_protect(std::span<const std::byte> plaintext,
                                                           std::span<const std::byte> entropy,
                                                           DpapiScope scope = DpapiScope::current_user);
[[nodiscard]] Result<std::vector<std::byte>> dpapi_unprotect(std::span<const std::byte> blob,
                                                             std::span<const std::byte> entropy);

}  // namespace unmark::crypto
