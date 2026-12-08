#include "unmark/crypto/hash.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <limits>

#include <wil/resource.h>

#include "unmark/core/strings.hpp"

#pragma comment(lib, "bcrypt.lib")

namespace unmark::crypto {

namespace {

Error nt_error(NTSTATUS status, std::string context,
               std::source_location loc = std::source_location::current()) {
    auto e = Error::from_hresult(static_cast<std::int32_t>(HRESULT_FROM_NT(status)), std::move(context), loc);
    e.code = Errc::crypto;
    return e;
}

}  // namespace

Result<Sha256> Sha256::create() {
    Sha256 h;
    BCRYPT_HASH_HANDLE handle = nullptr;
    const NTSTATUS status = ::BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &handle, nullptr, 0, nullptr, 0, 0);
    if (!BCRYPT_SUCCESS(status)) {
        return std::unexpected(nt_error(status, "BCryptCreateHash(SHA256)"));
    }
    h.handle_ = handle;
    return h;
}

Sha256::Sha256(Sha256&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}

Sha256& Sha256::operator=(Sha256&& other) noexcept {
    if (this != &other) {
        if (handle_ != nullptr) {
            ::BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(handle_));
        }
        handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
}

Sha256::~Sha256() {
    if (handle_ != nullptr) {
        ::BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(handle_));
    }
}

Status Sha256::update(std::span<const std::byte> data) {
    if (handle_ == nullptr) {
        return fail(Errc::crypto, "hash already finalized");
    }
    while (!data.empty()) {
        const auto chunk = static_cast<ULONG>(std::min<std::size_t>(data.size(), std::numeric_limits<ULONG>::max()));
        const NTSTATUS status = ::BCryptHashData(static_cast<BCRYPT_HASH_HANDLE>(handle_),
                                                 reinterpret_cast<PUCHAR>(const_cast<std::byte*>(data.data())), chunk,
                                                 0);
        if (!BCRYPT_SUCCESS(status)) {
            return std::unexpected(nt_error(status, "BCryptHashData"));
        }
        data = data.subspan(chunk);
    }
    return {};
}

Status Sha256::update(std::string_view data) {
    return update(std::as_bytes(std::span<const char>(data.data(), data.size())));
}

Result<Sha256Digest> Sha256::finish() {
    if (handle_ == nullptr) {
        return fail(Errc::crypto, "hash already finalized");
    }
    Sha256Digest digest{};
    const NTSTATUS status = ::BCryptFinishHash(static_cast<BCRYPT_HASH_HANDLE>(handle_), digest.data(),
                                               static_cast<ULONG>(digest.size()), 0);
    ::BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(handle_));
    handle_ = nullptr;
    if (!BCRYPT_SUCCESS(status)) {
        return std::unexpected(nt_error(status, "BCryptFinishHash"));
    }
    return digest;
}

Result<Sha256Digest> hmac_sha256(std::span<const std::byte> key, std::span<const std::byte> data) {
    if (key.empty()) {
        return fail(Errc::invalid_argument, "HMAC key must not be empty");
    }
    BCRYPT_HASH_HANDLE handle = nullptr;
    NTSTATUS status = ::BCryptCreateHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, &handle, nullptr, 0,
                                         reinterpret_cast<PUCHAR>(const_cast<std::byte*>(key.data())),
                                         static_cast<ULONG>(key.size()), 0);
    if (!BCRYPT_SUCCESS(status)) {
        return std::unexpected(nt_error(status, "BCryptCreateHash(HMAC-SHA256)"));
    }
    auto destroy = wil::scope_exit([&] { ::BCryptDestroyHash(handle); });
    while (!data.empty()) {
        const auto chunk = static_cast<ULONG>(std::min<std::size_t>(data.size(), std::numeric_limits<ULONG>::max()));
        status = ::BCryptHashData(handle, reinterpret_cast<PUCHAR>(const_cast<std::byte*>(data.data())), chunk, 0);
        if (!BCRYPT_SUCCESS(status)) {
            return std::unexpected(nt_error(status, "BCryptHashData(HMAC)"));
        }
        data = data.subspan(chunk);
    }
    Sha256Digest digest{};
    status = ::BCryptFinishHash(handle, digest.data(), static_cast<ULONG>(digest.size()), 0);
    if (!BCRYPT_SUCCESS(status)) {
        return std::unexpected(nt_error(status, "BCryptFinishHash(HMAC)"));
    }
    return digest;
}

Result<Sha256Digest> sha256(std::span<const std::byte> data) {
    UM_TRY_ASSIGN(auto h, Sha256::create());
    UM_TRY(h.update(data));
    return h.finish();
}

Result<Sha256Digest> sha256(std::string_view data) {
    return sha256(std::as_bytes(std::span<const char>(data.data(), data.size())));
}

Result<std::string> sha256_hex(std::string_view data) {
    UM_TRY_ASSIGN(const auto digest, sha256(data));
    return to_hex(digest);
}

std::string to_hex(const Sha256Digest& digest) { return str::hex_encode(std::span<const std::uint8_t>(digest)); }

Status random_bytes(std::span<std::byte> out) {
    while (!out.empty()) {
        const auto chunk = static_cast<ULONG>(std::min<std::size_t>(out.size(), std::numeric_limits<ULONG>::max()));
        const NTSTATUS status =
            ::BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(out.data()), chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            return std::unexpected(nt_error(status, "BCryptGenRandom"));
        }
        out = out.subspan(chunk);
    }
    return {};
}

bool constant_time_equals(std::span<const std::byte> a, std::span<const std::byte> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    volatile std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<std::uint8_t>(diff | (static_cast<std::uint8_t>(a[i]) ^ static_cast<std::uint8_t>(b[i])));
    }
    return diff == 0;
}

void secure_zero(std::span<std::byte> buffer) noexcept {
    if (!buffer.empty()) {
        ::SecureZeroMemory(buffer.data(), buffer.size());
    }
}

}  // namespace unmark::crypto
