#include <catch2/catch_test_macros.hpp>

#include <array>

#include "unmark/crypto/aead.hpp"
#include "unmark/crypto/hash.hpp"

using namespace unmark;
using namespace unmark::crypto;

namespace {
std::vector<std::byte> bytes(std::string_view s) {
    const auto* p = reinterpret_cast<const std::byte*>(s.data());
    return {p, p + s.size()};
}
}  // namespace

TEST_CASE("AES-256-GCM authenticates ciphertext, nonce and AAD", "[crypto][aead]") {
    std::array<std::byte, 32> key{};
    REQUIRE(random_bytes(key));
    auto gcm = Aes256Gcm::create(key);
    REQUIRE(gcm);
    GcmNonce nonce{};
    REQUIRE(random_bytes(nonce));
    const auto plain = bytes("quarantined registry export");
    const auto aad = bytes("header|chunk0|final");
    std::vector<std::byte> ct(plain.size());
    GcmTag tag{};
    REQUIRE(gcm->encrypt(nonce, aad, plain, ct, tag));
    CHECK(ct != plain);

    std::vector<std::byte> out(ct.size());
    REQUIRE(gcm->decrypt(nonce, aad, ct, tag, out));
    CHECK(out == plain);

    SECTION("tampered ciphertext") {
        ct[0] ^= std::byte{1};
        CHECK(gcm->decrypt(nonce, aad, ct, tag, out).error().code == Errc::integrity_violation);
    }
    SECTION("tampered AAD (e.g. chunk index or final flag)") {
        auto bad = aad;
        bad.back() ^= std::byte{1};
        CHECK(gcm->decrypt(nonce, bad, ct, tag, out).error().code == Errc::integrity_violation);
    }
    SECTION("wrong key") {
        std::array<std::byte, 32> other{};
        REQUIRE(random_bytes(other));
        auto g2 = Aes256Gcm::create(other);
        REQUIRE(g2);
        CHECK(g2->decrypt(nonce, aad, ct, tag, out).error().code == Errc::integrity_violation);
    }
    SECTION("tampered tag") {
        tag[3] ^= std::byte{0x80};
        CHECK_FALSE(gcm->decrypt(nonce, aad, ct, tag, out));
    }
    CHECK_FALSE(Aes256Gcm::create(std::span<const std::byte>(key).first(16)));
}

TEST_CASE("empty plaintexts still authenticate", "[crypto][aead]") {
    std::array<std::byte, 32> key{};
    REQUIRE(random_bytes(key));
    auto gcm = Aes256Gcm::create(key);
    REQUIRE(gcm);
    GcmNonce nonce{};
    GcmTag tag{};
    REQUIRE(gcm->encrypt(nonce, {}, {}, {}, tag));
    REQUIRE(gcm->decrypt(nonce, {}, {}, tag, {}));
    tag[0] ^= std::byte{1};
    CHECK_FALSE(gcm->decrypt(nonce, {}, {}, tag, {}));
}

TEST_CASE("DPAPI protects key material for the current user", "[crypto][dpapi]") {
    const auto secret = bytes("0123456789abcdef0123456789abcdef");
    const auto entropy = bytes("Unmark.Vault.MasterKey.v1");
    const auto blob = dpapi_protect(secret, entropy);
    REQUIRE(blob);
    CHECK(blob->size() > secret.size());
    const auto back = dpapi_unprotect(*blob, entropy);
    REQUIRE(back);
    CHECK(*back == secret);
    CHECK(dpapi_unprotect(*blob, bytes("other entropy")).error().code == Errc::integrity_violation);
    auto corrupt = *blob;
    corrupt[corrupt.size() / 2] ^= std::byte{0xFF};
    CHECK_FALSE(dpapi_unprotect(corrupt, entropy));
}

TEST_CASE("HMAC-SHA-256 matches RFC 4231 test case 2", "[crypto]") {
    const auto key = bytes("Jefe");
    const auto data = bytes("what do ya want for nothing?");
    const auto mac = hmac_sha256(key, data);
    REQUIRE(mac);
    CHECK(to_hex(*mac) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    CHECK_FALSE(hmac_sha256({}, data));
}
