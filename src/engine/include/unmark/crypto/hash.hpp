#pragma once
// SHA-256 and secure random numbers on top of Windows CNG (BCrypt).

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "unmark/core/error.hpp"

namespace unmark::crypto {

using Sha256Digest = std::array<std::uint8_t, 32>;

class Sha256 {
public:
    [[nodiscard]] static Result<Sha256> create();

    Sha256(Sha256&& other) noexcept;
    Sha256& operator=(Sha256&& other) noexcept;
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    ~Sha256();

    [[nodiscard]] Status update(std::span<const std::byte> data);
    [[nodiscard]] Status update(std::string_view data);
    // Finalizes the digest; the object must not be updated afterwards.
    [[nodiscard]] Result<Sha256Digest> finish();

private:
    Sha256() = default;
    void* handle_ = nullptr;  // BCRYPT_HASH_HANDLE
};

// HMAC-SHA-256 (BCRYPT_HMAC_SHA256_ALG_HANDLE).
[[nodiscard]] Result<Sha256Digest> hmac_sha256(std::span<const std::byte> key, std::span<const std::byte> data);

[[nodiscard]] Result<Sha256Digest> sha256(std::span<const std::byte> data);
[[nodiscard]] Result<Sha256Digest> sha256(std::string_view data);
[[nodiscard]] Result<std::string> sha256_hex(std::string_view data);
[[nodiscard]] std::string to_hex(const Sha256Digest& digest);

// Cryptographically secure random bytes (BCryptGenRandom, system preferred RNG).
[[nodiscard]] Status random_bytes(std::span<std::byte> out);

// Constant-time comparison for authentication tags and digests.
[[nodiscard]] bool constant_time_equals(std::span<const std::byte> a, std::span<const std::byte> b) noexcept;

// Best-effort secure wipe that the optimizer cannot remove (SecureZeroMemory).
void secure_zero(std::span<std::byte> buffer) noexcept;

}  // namespace unmark::crypto
