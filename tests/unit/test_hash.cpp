#include <catch2/catch_test_macros.hpp>

#include <array>

#include "unmark/crypto/hash.hpp"

using namespace unmark;

TEST_CASE("SHA-256 matches FIPS 180-2 test vectors", "[crypto]") {
    CHECK(crypto::sha256_hex("abc").value() ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(crypto::sha256_hex("").value() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(crypto::sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").value() ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST_CASE("incremental hashing equals one-shot hashing", "[crypto]") {
    auto h = crypto::Sha256::create();
    REQUIRE(h);
    REQUIRE(h->update("abcdbcdecdefdefgefghfghighij"));
    REQUIRE(h->update("hijkijkljklmklmnlmnomnopnopq"));
    const auto digest = h->finish();
    REQUIRE(digest);
    CHECK(crypto::to_hex(*digest) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    // A finalized hash refuses further use.
    CHECK_FALSE(h->update("x"));
    CHECK_FALSE(h->finish());
}

TEST_CASE("random bytes and constant-time comparison", "[crypto]") {
    std::array<std::byte, 64> a{};
    std::array<std::byte, 64> b{};
    REQUIRE(crypto::random_bytes(a));
    REQUIRE(crypto::random_bytes(b));
    CHECK_FALSE(crypto::constant_time_equals(a, b));
    CHECK(crypto::constant_time_equals(a, a));
    CHECK_FALSE(crypto::constant_time_equals(std::span<const std::byte>(a).first(3), a));

    crypto::secure_zero(a);
    for (const auto byte : a) {
        CHECK(byte == std::byte{0});
    }
}
