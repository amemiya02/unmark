#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <cstring>
#include <set>
#include <utility>

#include "test_support.hpp"
#include "unmark/crypto/hash.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/persist/migrations.hpp"
#include "unmark/vault/registry_archive.hpp"
#include "unmark/vault/vault.hpp"

using namespace unmark;
using namespace unmark::vault;

namespace {
db::Database open_db() {
    auto db = db::Database::open_memory();
    REQUIRE(db);
    REQUIRE(db::apply_embedded_migrations(*db));
    return std::move(*db);
}

std::vector<std::byte> bytes_of(std::string_view s) {
    const auto* p = reinterpret_cast<const std::byte*>(s.data());
    return {p, p + s.size()};
}

std::filesystem::path container_of(const VaultConfig& cfg, const db::QuarantineEntry& e) {
    return cfg.root / e.vault_file;
}
}  // namespace

TEST_CASE("vault round-trips payloads with integrity checks", "[vault]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);

    StoreOptions o;
    o.kind = db::QuarantineKind::registry_value;
    o.original_identifier = L"HKLM\\SOFTWARE\\Contoso\\InstallDir";
    o.metadata = {{"key", "HKLM\\SOFTWARE\\Contoso"}, {"value", "InstallDir"}};
    const auto payload = bytes_of("C:\\Program Files\\Contoso");
    const auto entry = (*vault)->store_bytes(payload, o);
    REQUIRE(entry);
    CHECK(entry->id > 0);
    CHECK(entry->plaintext_size == payload.size());
    CHECK(entry->expires_at - entry->created_at == 21 * k_filetime_ticks_per_day);
    CHECK(std::filesystem::exists(container_of(cfg, *entry)));

    const auto loaded = (*vault)->load(*entry);
    REQUIRE(loaded);
    CHECK(loaded->payload == payload);
    CHECK(loaded->metadata["value"] == "InstallDir");

    // Nothing of the plaintext is visible in the container.
    const auto raw = test::read_text(container_of(cfg, *entry));
    CHECK(raw.find("Contoso") == std::string::npos);

    SECTION("a flipped ciphertext byte is detected") {
        auto data = raw;
        data[data.size() - 20] ^= 0x5A;
        std::filesystem::remove(container_of(cfg, *entry));
        test::write_text(container_of(cfg, *entry), data);
        CHECK((*vault)->load(*entry).error().code == Errc::integrity_violation);
    }
    SECTION("truncation is detected") {
        std::filesystem::resize_file(container_of(cfg, *entry), 64);
        CHECK((*vault)->load(*entry).error().code == Errc::integrity_violation);
    }
    SECTION("a container cannot be replayed under another entry") {
        auto other = *entry;
        other.uuid = "00000000-0000-4000-8000-000000000000";
        CHECK((*vault)->load(other).error().code == Errc::integrity_violation);
    }
    SECTION("a new master key cannot read old entries") {
        vault->reset();
        std::filesystem::remove(cfg.root / L"vault.key");
        auto fresh = Vault::open(db, cfg);
        REQUIRE(fresh);
        CHECK((*fresh)->load(*entry).error().code == Errc::integrity_violation);
    }
    SECTION("reopening with the same key works") {
        vault->reset();
        auto again = Vault::open(db, cfg);
        REQUIRE(again);
        CHECK((*again)->load(*entry)->payload == payload);
    }
}

TEST_CASE("files are archived with metadata and restored in place", "[vault]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);

    const auto file = dir / L"app\\settings.json";
    std::string big(3 * 1024 * 1024 + 17, 'x');  // spans several 1 MiB chunks
    big.replace(0, 7, "{\"a\":1}");
    test::write_text(file, big);
    ::SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_READONLY);
    const auto before = fs::query_file_state(file.wstring());
    REQUIRE(before);

    const auto entry = (*vault)->store_file(file.wstring(), StoreOptions{});
    REQUIRE(entry);
    CHECK(entry->kind == db::QuarantineKind::file);
    CHECK(entry->plaintext_sha256 == crypto::sha256_hex(big).value());
    CHECK(entry->original_identifier == file.wstring());

    // Restoring over an existing file needs explicit overwrite.
    CHECK((*vault)->restore_file(*entry, false).error().code == Errc::conflict);
    ::SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_NORMAL);
    std::filesystem::remove_all(dir / L"app");
    REQUIRE((*vault)->restore_file(*entry, false));
    CHECK(test::read_text(file).size() == big.size());
    const auto after = fs::query_file_state(file.wstring(), fs::QueryOptions{true});
    REQUIRE(after);
    CHECK(*after->sha256 == entry->plaintext_sha256);
    CHECK(after->last_write_time == before->last_write_time);
    CHECK((after->attributes & FILE_ATTRIBUTE_READONLY) != 0);
    ::SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_NORMAL);

    db::QuarantineRepository repo(db);
    CHECK(repo.find(entry->id)->value().state == db::QuarantineState::restored);

    cfg.max_file_bytes = 10;
    auto small = Vault::open(db, cfg);
    REQUIRE(small);
    CHECK((*small)->store_file(file.wstring(), StoreOptions{}).error().code == Errc::precondition_failed);
}

TEST_CASE("junctions are archived as links and recreated as links", "[vault][reparse]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);
    std::filesystem::create_directories(dir / L"target");
    test::write_text(dir / L"target\\keep.txt", "untouched");
    const auto link = (dir / L"link").wstring();
    REQUIRE(fs::create_junction(link, (dir / L"target").wstring()));

    const auto entry = (*vault)->store_file(link, StoreOptions{});
    REQUIRE(entry);
    CHECK(entry->plaintext_size == 0);  // the target's contents are never read
    REQUIRE(::RemoveDirectoryW(link.c_str()));
    REQUIRE((*vault)->restore_file(*entry, false));
    const auto st = fs::query_file_state(link);
    REQUIRE(st);
    CHECK(st->is_reparse_point);
    CHECK(st->reparse->target() == (dir / L"target").wstring());
}

TEST_CASE("retention, purge and configuration validation", "[vault]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    cfg.retention_days = 7;
    CHECK(Vault::open(db, cfg).error().code == Errc::invalid_argument);
    cfg.retention_days = 14;
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);
    StoreOptions o;
    o.original_identifier = L"x";
    const auto e1 = (*vault)->store_bytes(bytes_of("one"), o);
    const auto e2 = (*vault)->store_bytes(bytes_of("two"), o);
    REQUIRE(e1);
    REQUIRE(e2);
    REQUIRE((*vault)->purge(*e1));
    CHECK_FALSE(std::filesystem::exists(container_of(cfg, *e1)));
    db::QuarantineRepository repo(db);
    CHECK(repo.find(e1->id)->value().state == db::QuarantineState::purged);

    const auto none = (*vault)->purge_expired(now_filetime());
    REQUIRE(none);
    CHECK(none->first == 0);
    const auto later = (*vault)->purge_expired(now_filetime() + 15 * k_filetime_ticks_per_day);
    REQUIRE(later);
    CHECK(later->first == 1);
    CHECK_FALSE(std::filesystem::exists(container_of(cfg, *e2)));
}

TEST_CASE("registry subtrees archive and restore byte-exactly", "[vault][registry]") {
    test::RegKeySandbox box;
    box.set_sz(L"App", L"Name", L"Contoso");
    const std::vector<std::byte> blob{std::byte{0}, std::byte{1}, std::byte{0xFE}};
    box.set(L"App\\Deep", L"Blob", REG_BINARY, blob.data(), 3);
    box.set_dword(L"App\\Deep", L"Count", 7);
    const auto key = box.hkcu_path() + L"\\App";

    const auto tree = read_registry_tree(key);
    REQUIRE(tree);
    const auto data = serialize_registry_tree(*tree);
    const auto back = deserialize_registry_tree(data);
    REQUIRE(back);
    CHECK(back->children.size() == 1);
    CHECK(back->children[0].values.size() == 2);

    REQUIRE(::RegDeleteTreeW(HKEY_CURRENT_USER, (box.subkey() + L"\\App").c_str()) == ERROR_SUCCESS);
    CHECK_FALSE(box.key_exists(L"App"));
    REQUIRE(write_registry_tree(key, *back, false));
    CHECK(box.get_sz(L"App", L"Name") == L"Contoso");
    const auto restored = read_registry_tree(key);
    REQUIRE(restored);
    CHECK(serialize_registry_tree(*restored).size() == data.size());
    const auto& deep = restored->children.at(0);
    const auto it = std::find_if(deep.values.begin(), deep.values.end(), [](const auto& v) { return v.name == L"Blob"; });
    REQUIRE(it != deep.values.end());
    CHECK(it->value.data == blob);

    CHECK_FALSE(deserialize_registry_tree(std::span<const std::byte>(data).first(data.size() - 1)));
    CHECK_FALSE(write_registry_tree(L"HKCU", *back, false));  // never over a hive root
}

namespace {
struct Chunk {
    std::size_t offset = 0;
    std::size_t size = 0;  // length field + ciphertext + tag
};

std::vector<Chunk> chunks_of(const std::string& container) {
    std::vector<Chunk> out;
    std::size_t off = 64;
    while (off + 4 <= container.size()) {
        std::uint32_t len = 0;
        std::memcpy(&len, container.data() + off, 4);
        out.push_back({off, 4 + static_cast<std::size_t>(len) + 16});
        off += 4 + static_cast<std::size_t>(len) + 16;
    }
    return out;
}
}  // namespace

TEST_CASE("chunk truncation, reordering and appending are detected", "[vault]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);
    StoreOptions o;
    o.original_identifier = L"x";
    std::string payload(3 * 1024 * 1024 + 100, 'p');  // 3 full 1 MiB chunks and a short last one
    for (std::size_t i = 0; i < payload.size(); i += 4096) payload[i] = static_cast<char>('a' + (i / 4096) % 26);
    const auto entry = (*vault)->store_bytes(bytes_of(payload), o);
    REQUIRE(entry);
    const auto file = container_of(cfg, *entry);
    const auto raw = test::read_text(file);
    const auto chunks = chunks_of(raw);
    REQUIRE(chunks.size() == 4);
    REQUIRE(chunks.back().offset + chunks.back().size == raw.size());
    REQUIRE((*vault)->load(*entry));

    auto rewrite = [&](const std::string& data) {
        std::filesystem::remove(file);
        test::write_text(file, data);
    };
    SECTION("truncated exactly at a chunk boundary") {
        rewrite(raw.substr(0, chunks.back().offset));
        CHECK((*vault)->load(*entry).error().code == Errc::integrity_violation);
    }
    SECTION("two full chunks swapped") {
        auto data = raw;
        std::memcpy(data.data() + chunks[1].offset, raw.data() + chunks[2].offset, chunks[2].size);
        std::memcpy(data.data() + chunks[2].offset, raw.data() + chunks[1].offset, chunks[1].size);
        rewrite(data);
        CHECK((*vault)->load(*entry).error().code == Errc::integrity_violation);
    }
    SECTION("a valid chunk appended") {
        rewrite(raw + raw.substr(chunks.back().offset));
        CHECK((*vault)->load(*entry).error().code == Errc::integrity_violation);
    }
    SECTION("a chunk duplicated in the middle") {
        rewrite(raw.substr(0, chunks[2].offset) + raw.substr(chunks[1].offset, chunks[1].size) +
                raw.substr(chunks[2].offset));
        CHECK((*vault)->load(*entry).error().code == Errc::integrity_violation);
    }
    SECTION("trailing garbage") {
        rewrite(raw + std::string(7, '\0'));
        CHECK((*vault)->load(*entry).error().code == Errc::integrity_violation);
    }
}

TEST_CASE("a restore never writes through a parent swapped for a junction", "[vault][reparse][safety]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);
    std::filesystem::create_directories(dir / L"victim");
    std::filesystem::create_directories(dir / L"victim2");

    SECTION("an ancestor above missing folders") {
        const auto file = dir / L"app\\sub\\deep\\settings.ini";
        test::write_text(file, "archived");
        const auto entry = (*vault)->store_file(file.wstring(), StoreOptions{});
        REQUIRE(entry);
        std::filesystem::remove_all(dir / L"app");
        REQUIRE(fs::create_junction((dir / L"app").wstring(), (dir / L"victim").wstring()));
        const auto st = (*vault)->restore_file(*entry, true);
        REQUIRE_FALSE(st);
        CHECK(st.error().code == Errc::precondition_failed);
        // Not even the missing folders were created through the junction.
        CHECK(std::filesystem::is_empty(dir / L"victim"));
    }
    SECTION("the immediate parent") {
        const auto file = dir / L"app2\\settings.ini";
        test::write_text(file, "archived");
        test::write_text(file.wstring() + L":meta", "stream");
        const auto entry = (*vault)->store_file(file.wstring(), StoreOptions{});
        const auto stream = (*vault)->store_file(file.wstring() + L":meta", StoreOptions{});
        REQUIRE(entry);
        REQUIRE(stream);
        std::filesystem::remove_all(dir / L"app2");
        REQUIRE(fs::create_junction((dir / L"app2").wstring(), (dir / L"victim2").wstring()));
        CHECK((*vault)->restore_file(*entry, true).error().code == Errc::precondition_failed);
        CHECK((*vault)->restore_file(*stream, true).error().code == Errc::precondition_failed);
        CHECK(std::filesystem::is_empty(dir / L"victim2"));
    }
}

TEST_CASE("alternate streams are restored onto their base file", "[vault]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);
    const auto file = (dir / L"doc.txt").wstring();
    test::write_text(file, "base");
    test::write_text(file + L":Zone.Identifier", "[ZoneTransfer]");
    const auto entry = (*vault)->store_file(file + L":Zone.Identifier", StoreOptions{});
    REQUIRE(entry);
    CHECK((*vault)->restore_file(*entry, false).error().code == Errc::conflict);
    REQUIRE(::DeleteFileW((file + L":Zone.Identifier").c_str()));
    REQUIRE((*vault)->restore_file(*entry, false));
    CHECK(test::read_text(file + L":Zone.Identifier") == "[ZoneTransfer]");
    CHECK(test::read_text(file) == "base");
}

TEST_CASE("a base file restored after its stream fills the empty base the stream created", "[vault]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);
    const auto file = (dir / L"doc.txt").wstring();
    test::write_text(file, "base content");
    test::write_text(file + L":meta", "stream content");
    const auto base = (*vault)->store_file(file, StoreOptions{});
    const auto stream = (*vault)->store_file(file + L":meta", StoreOptions{});
    REQUIRE(base);
    REQUIRE(stream);
    REQUIRE(::DeleteFileW(file.c_str()));

    // The stream first: its base is missing, so an empty one is created for it.
    REQUIRE((*vault)->restore_file(*stream, false));
    CHECK(test::read_text(file).empty());
    // The base then goes into that very file, without overwrite, and the stream stays.
    const auto st = (*vault)->restore_file(*base, false);
    INFO((st ? std::string("ok") : st.error().message));
    REQUIRE(st);
    CHECK(test::read_text(file) == "base content");
    CHECK(test::read_text(file + L":meta") == "stream content");

    // Any other existing file is still a conflict.
    REQUIRE(::DeleteFileW(file.c_str()));
    test::write_text(file, "");
    CHECK((*vault)->restore_file(*base, false).error().code == Errc::conflict);
}

TEST_CASE("an overwriting restore archives what it replaces first", "[vault]") {
    test::TempDir dir;
    auto db = open_db();
    VaultConfig cfg;
    cfg.root = dir.path() / L"vault";
    auto vault = Vault::open(db, cfg);
    REQUIRE(vault);
    const auto file = (dir / L"settings.ini").wstring();
    test::write_text(file, "archived");
    test::write_text(file + L":meta", "archived stream");
    InstallSession session;
    session.display_name = L"Probe";
    session.state = SessionState::completed;
    REQUIRE(db::SessionRepository(db).insert(session));
    StoreOptions o;
    o.session_id = session.id;
    const auto entry = (*vault)->store_file(file, o);
    const auto stream = (*vault)->store_file(file + L":meta", o);
    REQUIRE(entry);
    REQUIRE(stream);
    // Live content written since the archive, with an alternate stream of its own.
    REQUIRE(::DeleteFileW(file.c_str()));
    test::write_text(file, "live edit");
    test::write_text(file + L":live", "live stream");
    test::write_text(file + L":meta", "live meta");

    REQUIRE((*vault)->restore_file(*entry, true));
    CHECK(test::read_text(file) == "archived");
    test::write_text(file + L":meta", "second live meta");  // a stream that the next restore replaces
    REQUIRE((*vault)->restore_file(*stream, true));
    CHECK(test::read_text(file + L":meta") == "archived stream");

    // Everything replaced is in the vault, linked to the restore that replaced it.
    db::QuarantineRepository repo(db);
    db::QuarantineFilter f;
    f.state = db::QuarantineState::stored;
    f.page = {0, -1};
    const auto stored = repo.list(f);
    REQUIRE(stored);
    std::set<std::pair<std::wstring, std::string>> replaced;  // identifier, payload
    for (const auto& e : *stored) {
        const auto loaded = (*vault)->load(e);
        REQUIRE(loaded);
        if (!loaded->metadata.contains("replacedByRestoreOf")) continue;
        CHECK(e.session_id == std::optional<SessionId>(session.id));
        CHECK_FALSE(e.run_id);
        const auto of = loaded->metadata["replacedByRestoreOf"].get<std::int64_t>();
        CHECK((of == entry->id || of == stream->id));
        replaced.emplace(e.original_identifier,
                         std::string(reinterpret_cast<const char*>(loaded->payload.data()), loaded->payload.size()));
    }
    CHECK(replaced.size() == 4);
    CHECK(replaced.contains({file, "live edit"}));
    CHECK(replaced.contains({file + L":live", "live stream"}));
    CHECK(replaced.contains({file + L":meta", "live meta"}));
    CHECK(replaced.contains({file + L":meta", "second live meta"}));
}

TEST_CASE("a registry tree restore without overwrite reports the values it keeps", "[vault][registry]") {
    test::RegKeySandbox box;
    box.set_sz(L"App", L"Name", L"Contoso");
    box.set_sz(L"App\\Deep", L"Mode", L"installed");
    box.set_dword(L"App\\Deep", L"Count", 7);
    const auto key = box.hkcu_path() + L"\\App";
    const auto tree = read_registry_tree(key);
    REQUIRE(tree);

    // Unchanged values are no conflict.
    REQUIRE(write_registry_tree(key, *tree, false));

    // One value changed since, one deleted.
    box.set_sz(L"App\\Deep", L"Mode", L"user choice");
    REQUIRE(::RegDeleteKeyValueW(HKEY_CURRENT_USER, (box.subkey() + L"\\App").c_str(), L"Name") == ERROR_SUCCESS);
    const auto st = write_registry_tree(key, *tree, false);
    REQUIRE_FALSE(st);
    CHECK(st.error().code == Errc::conflict);
    CHECK(st.error().message.starts_with("skipped: exists"));
    CHECK(st.error().message.find("\\Deep\\Mode") != std::string::npos);
    CHECK(box.get_sz(L"App\\Deep", L"Mode") == L"user choice");  // kept
    CHECK(box.get_sz(L"App", L"Name") == L"Contoso");             // the rest is restored

    REQUIRE(write_registry_tree(key, *tree, true));
    CHECK(box.get_sz(L"App\\Deep", L"Mode") == L"installed");
}
