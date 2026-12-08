#include <catch2/catch_test_macros.hpp>

#include <cstring>

#include "unmark/etw/event_parser.hpp"

using namespace unmark::etw;

namespace {

struct Buffer {
    std::vector<std::byte> bytes;
    template <class T>
    void put(const T& v) {
        const auto* p = reinterpret_cast<const std::byte*>(&v);
        bytes.insert(bytes.end(), p, p + sizeof(T));
    }
    void wstr(std::wstring_view s, bool terminate = true) {
        const auto* p = reinterpret_cast<const std::byte*>(s.data());
        bytes.insert(bytes.end(), p, p + s.size() * sizeof(wchar_t));
        if (terminate) put(L'\0');
    }
    void str(std::string_view s) {
        const auto* p = reinterpret_cast<const std::byte*>(s.data());
        bytes.insert(bytes.end(), p, p + s.size());
        bytes.push_back(std::byte{0});
    }
};

PropertyDef prop(std::wstring name, InType t) {
    PropertyDef p;
    p.name = std::move(name);
    p.in_type = static_cast<std::uint16_t>(t);
    return p;
}

}  // namespace

TEST_CASE("Kernel-File Create layout decodes on 64-bit headers", "[etw]") {
    EventSchema s;
    s.properties = {prop(L"Irp", InType::pointer),          prop(L"FileObject", InType::pointer),
                    prop(L"IssuingThreadId", InType::uint32), prop(L"CreateOptions", InType::uint32),
                    prop(L"CreateAttributes", InType::uint32), prop(L"ShareAccess", InType::uint32),
                    prop(L"FileName", InType::unicode_string)};
    Buffer b;
    b.put(std::uint64_t{0x1111});
    b.put(std::uint64_t{0xFFFF8000DEADBEEF});
    b.put(std::uint32_t{42});
    b.put(std::uint32_t{(5u << 24) | 0x40u});  // FILE_OVERWRITE_IF
    b.put(std::uint32_t{0x80});
    b.put(std::uint32_t{7});
    b.wstr(L"\\Device\\HarddiskVolume3\\Program Files\\App\\a.exe");

    const auto props = decode_properties(s, b.bytes, 8);
    REQUIRE(props.size() == 7);
    CHECK(find_property(props, L"FileObject")->number == 0xFFFF8000DEADBEEF);
    CHECK((find_property(props, L"CreateOptions")->number >> 24) == 5);
    CHECK(find_property(props, L"FileName")->text == L"\\Device\\HarddiskVolume3\\Program Files\\App\\a.exe");
    CHECK(find_property(props, L"Missing") == nullptr);
}

TEST_CASE("32-bit pointers, ANSI strings and length-prefixed binaries", "[etw]") {
    EventSchema s;
    auto len = prop(L"DataSize", InType::uint32);
    auto bin = prop(L"Data", InType::binary);
    bin.length_from_property = 2;
    s.properties = {prop(L"KeyObject", InType::pointer), prop(L"Name", InType::ansi_string), len, bin,
                    prop(L"After", InType::uint16)};
    Buffer b;
    b.put(std::uint32_t{0xABCD});
    b.str("msiexec.exe");
    b.put(std::uint32_t{3});
    b.bytes.insert(b.bytes.end(), {std::byte{1}, std::byte{2}, std::byte{3}});
    b.put(std::uint16_t{9});
    const auto props = decode_properties(s, b.bytes, 4);
    REQUIRE(props.size() == 5);
    CHECK(find_property(props, L"KeyObject")->number == 0xABCD);
    CHECK(find_property(props, L"Name")->text == L"msiexec.exe");
    CHECK(find_property(props, L"After")->number == 9);
}

TEST_CASE("decoding stops at unsupported or truncated properties", "[etw]") {
    EventSchema s;
    auto unsupported = prop(L"Struct", InType::uint32);
    unsupported.unsupported = true;
    s.properties = {prop(L"A", InType::uint32), unsupported, prop(L"B", InType::uint32)};
    Buffer b;
    b.put(std::uint32_t{1});
    b.put(std::uint32_t{2});
    b.put(std::uint32_t{3});
    CHECK(decode_properties(s, b.bytes, 8).size() == 1);

    EventSchema t;
    t.properties = {prop(L"A", InType::uint64), prop(L"B", InType::uint64)};
    Buffer short_buf;
    short_buf.put(std::uint64_t{1});
    short_buf.put(std::uint32_t{2});  // 4 of 8 bytes
    CHECK(decode_properties(t, short_buf.bytes, 8).size() == 1);

    // An unterminated trailing string is taken as-is instead of reading past the buffer.
    EventSchema u;
    u.properties = {prop(L"S", InType::unicode_string)};
    Buffer tail;
    tail.wstr(L"abc", false);
    const auto props = decode_properties(u, tail.bytes, 8);
    REQUIRE(props.size() == 1);
    CHECK(props[0].second.text == L"abc");
}
