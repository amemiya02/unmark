#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <fstream>

#include "test_support.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/fs/file_info.hpp"

using namespace unmark;

namespace {
void write_file(const std::filesystem::path& p, std::string_view content) {
    std::ofstream out(p, std::ios::binary);
    out << content;
}
}  // namespace

TEST_CASE("query_file_state reports metadata and content hash", "[fs]") {
    test::TempDir dir;
    const auto file = dir / L"payload.bin";
    write_file(file, "hello unmark");

    fs::QueryOptions opts;
    opts.compute_hash = true;
    const auto st = fs::query_file_state(file.wstring(), opts);
    REQUIRE(st);
    CHECK(st->exists);
    CHECK_FALSE(st->is_directory);
    CHECK_FALSE(st->is_reparse_point);
    CHECK(st->size == 12);
    CHECK(st->link_count == 1);
    CHECK(st->file_id.size() == 32);
    CHECK(st->last_write_time > 0);
    REQUIRE(st->sha256.has_value());
    CHECK(*st->sha256 == crypto::sha256_hex("hello unmark").value());
    CHECK(fs::sha256_file(file.wstring()).value() == *st->sha256);

    opts.max_hash_bytes = 4;
    CHECK_FALSE(fs::query_file_state(file.wstring(), opts)->sha256.has_value());

    const auto missing = fs::query_file_state((dir / L"nope.txt").wstring());
    REQUIRE(missing);
    CHECK_FALSE(missing->exists);
    const auto missing_parent = fs::query_file_state((dir / L"no\\such\\dir.txt").wstring());
    REQUIRE(missing_parent);
    CHECK_FALSE(missing_parent->exists);

    const auto d = fs::query_file_state(dir.wstr(), opts);
    REQUIRE(d);
    CHECK(d->is_directory);
    CHECK_FALSE(d->sha256.has_value());
}

TEST_CASE("junctions are inspected as reparse points and never followed", "[fs][reparse]") {
    test::TempDir dir;
    const auto target = dir / L"target";
    std::filesystem::create_directories(target);
    write_file(target / L"inside.txt", "x");
    const auto link = dir / L"link";
    REQUIRE(fs::create_junction(link.wstring(), target.wstring()));

    const auto st = fs::query_file_state(link.wstring());
    REQUIRE(st);
    CHECK(st->is_reparse_point);
    CHECK(st->is_directory);
    CHECK(st->reparse_tag == IO_REPARSE_TAG_MOUNT_POINT);
    REQUIRE(st->reparse.has_value());
    CHECK(st->reparse->kind == fs::ReparseKind::mount_point);
    CHECK(st->reparse->target() == target.wstring());
    CHECK(st->reparse->substitute_name == L"\\??\\" + target.wstring());

    const auto rp = fs::read_reparse_point(link.wstring());
    REQUIRE(rp);
    CHECK(rp->target() == target.wstring());

    // Creating over an existing path fails and leaves it intact.
    CHECK_FALSE(fs::create_junction(link.wstring(), target.wstring()));
    CHECK_FALSE(fs::create_junction((dir / L"rel").wstring(), L"relative\\path"));
}

TEST_CASE("hard links and alternate data streams are visible", "[fs]") {
    test::TempDir dir;
    const auto file = dir / L"doc.txt";
    write_file(file, "content");
    write_file(dir / L"doc.txt:Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
    write_file(dir / L"doc.txt:extra", "x");
    REQUIRE(::CreateHardLinkW((dir / L"doc-link.txt").c_str(), file.c_str(), nullptr));

    const auto st = fs::query_file_state(file.wstring());
    REQUIRE(st);
    CHECK(st->link_count == 2);

    const auto streams = fs::list_streams(file.wstring());
    REQUIRE(streams);
    REQUIRE(streams->size() == 2);
    CHECK(std::find(streams->begin(), streams->end(), L"Zone.Identifier") != streams->end());
    CHECK(std::find(streams->begin(), streams->end(), L"extra") != streams->end());

    const auto dir_streams = fs::list_streams(dir.wstr());
    REQUIRE(dir_streams);
    CHECK(dir_streams->empty());
}

TEST_CASE("ensure_directory creates trees and refuses reparse points", "[fs][reparse]") {
    test::TempDir dir;
    const auto nested = dir / L"a\\b\\c";
    REQUIRE(fs::ensure_directory(nested.wstring()));
    CHECK(std::filesystem::is_directory(nested));
    REQUIRE(fs::ensure_directory(nested.wstring()));  // idempotent

    const auto link = dir / L"planted";
    REQUIRE(fs::create_junction(link.wstring(), nested.wstring()));
    const auto r = fs::ensure_directory(link.wstring());
    REQUIRE_FALSE(r);
    CHECK(r.error().code == Errc::precondition_failed);
    CHECK_FALSE(fs::ensure_directory(L"relative\\dir"));
}

TEST_CASE("hashing refuses to read through a reparse point", "[fs][reparse]") {
    test::TempDir dir;
    std::filesystem::create_directories(dir / L"t");
    REQUIRE(fs::create_junction((dir / L"j").wstring(), (dir / L"t").wstring()));
    const auto r = fs::sha256_file((dir / L"j").wstring());
    REQUIRE_FALSE(r);
    CHECK(r.error().code == Errc::precondition_failed);
}
