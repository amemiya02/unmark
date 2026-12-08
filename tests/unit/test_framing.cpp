#include <catch2/catch_test_macros.hpp>

#include "unmark/ipc/framing.hpp"

using namespace unmark;
using namespace unmark::ipc;

TEST_CASE("frames round-trip through arbitrary chunking", "[ipc][framing]") {
    const auto f1 = encode_frame(R"({"jsonrpc":"2.0","method":"system.ping","id":1})");
    const auto f2 = encode_frame("x");
    REQUIRE(f1);
    REQUIRE(f2);
    CHECK(f2->size() == 5);
    CHECK((*f2)[0] == '\x01');
    CHECK((*f2)[1] == '\x00');

    const std::string stream = *f1 + *f2 + *f1;
    SECTION("byte by byte") {
        FrameDecoder d;
        std::vector<std::string> out;
        for (const char c : stream) {
            REQUIRE(d.feed(std::string_view(&c, 1), out));
        }
        REQUIRE(out.size() == 3);
        CHECK(out[1] == "x");
        CHECK(d.buffered() == 0);
    }
    SECTION("all at once") {
        FrameDecoder d;
        std::vector<std::string> out;
        REQUIRE(d.feed(stream, out));
        REQUIRE(out.size() == 3);
        CHECK(out[0] == out[2]);
    }
    SECTION("partial header is buffered") {
        FrameDecoder d;
        std::vector<std::string> out;
        REQUIRE(d.feed(std::string_view(stream).substr(0, 3), out));
        CHECK(out.empty());
        CHECK(d.buffered() == 3);
    }
}

TEST_CASE("invalid frame lengths poison the decoder", "[ipc][framing]") {
    SECTION("zero length") {
        FrameDecoder d;
        std::vector<std::string> out;
        const std::string zero("\0\0\0\0", 4);
        CHECK(d.feed(zero, out).error().code == Errc::protocol);
        CHECK(d.poisoned());
        CHECK_FALSE(d.feed(*encode_frame("ok"), out));
    }
    SECTION("over the limit") {
        FrameDecoder d(16);
        std::vector<std::string> out;
        const std::string big("\x11\0\0\0", 4);  // 17 bytes
        CHECK_FALSE(d.feed(big, out));
        CHECK(d.poisoned());
    }
    SECTION("exactly at the limit is accepted") {
        FrameDecoder d(16);
        std::vector<std::string> out;
        const auto f = encode_frame(std::string(16, 'a'), 16);
        REQUIRE(f);
        REQUIRE(d.feed(*f, out));
        CHECK(out.size() == 1);
    }
    CHECK_FALSE(encode_frame(""));
    CHECK_FALSE(encode_frame(std::string(17, 'a'), 16));
}
