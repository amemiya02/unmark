#include <catch2/catch_test_macros.hpp>

#include <set>

#include "unmark/core/time.hpp"
#include "unmark/core/uuid.hpp"

using namespace unmark;

TEST_CASE("ISO-8601 formatting keeps full FILETIME precision", "[time]") {
    const FileTime ft = 133'800'000'001'234'567LL;
    const auto iso = to_iso8601(ft);
    CHECK(iso.size() == 28);
    CHECK(iso.back() == 'Z');
    CHECK(from_iso8601(iso) == ft);

    CHECK(to_iso8601(116'444'736'000'000'000LL) == "1970-01-01T00:00:00.0000000Z");
    CHECK(from_iso8601("1970-01-01T00:00:00Z") == 116'444'736'000'000'000LL);
    CHECK(from_iso8601("1970-01-01T00:00:00.5Z") == 116'444'736'005'000'000LL);
    CHECK_FALSE(from_iso8601("1970-01-01 00:00:00Z").has_value());
    CHECK_FALSE(from_iso8601("1970-01-01T00:00:00.12345678Z").has_value());
    CHECK_FALSE(from_iso8601("garbage").has_value());
}

TEST_CASE("time_point conversions are inverse", "[time]") {
    const auto now = now_filetime();
    CHECK(from_time_point(to_time_point(now)) == now);
    CHECK(now > 133'000'000'000'000'000LL);  // after 2022
}

TEST_CASE("UUIDs are random version-4 identifiers", "[uuid]") {
    std::set<std::string> seen;
    for (int i = 0; i < 1000; ++i) {
        const auto u = new_uuid();
        REQUIRE(is_uuid(u));
        CHECK(u[14] == '4');
        CHECK((u[19] == '8' || u[19] == '9' || u[19] == 'a' || u[19] == 'b'));
        seen.insert(u);
    }
    CHECK(seen.size() == 1000);
    CHECK_FALSE(is_uuid("not-a-uuid"));
}
