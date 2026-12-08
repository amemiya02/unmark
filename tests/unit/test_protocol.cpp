#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <fstream>
#include <sstream>

#include "unmark/ipc/protocol.hpp"
#include "unmark/persist/repositories.hpp"

using namespace unmark;
using namespace unmark::ipc;

TEST_CASE("ParamReader validates types, ranges and unknown members", "[ipc][protocol]") {
    const Json p = {{"sessionId", 5},   {"limit", 5000},        {"flag", true},   {"name", "x"},
                    {"ids", {1, 2, 3}}, {"names", {"a", "b"}}, {"opt", nullptr}, {"bad", std::string("nul\0x", 5)}};
    ParamReader r(p);
    CHECK(r.required_int("sessionId").value() == 5);
    CHECK(r.required_int("missing").error().code == Errc::invalid_argument);
    CHECK(r.required_int("name").error().message == "params.name: expected integer");
    CHECK_FALSE(r.optional_int("opt").value().has_value());  // null == absent
    CHECK(r.int_or("offset", 0, 0, 10).value() == 0);
    CHECK_FALSE(r.int_or("limit", 200, 1, 1000));
    CHECK(r.bool_or("flag", false).value());
    CHECK_FALSE(r.bool_or("name", false));
    CHECK(r.required_string("name").value() == "x");
    CHECK_FALSE(r.required_string("name", 0));
    CHECK_FALSE(r.required_string("bad"));
    CHECK(r.int_array("ids", true).value() == std::vector<std::int64_t>{1, 2, 3});
    CHECK(r.int_array("none", false).value().empty());
    CHECK_FALSE(r.int_array("names", true));
    CHECK(r.string_array("names", true).value().size() == 2);
    CHECK_FALSE(r.string_array("ids", true, 1));

    CHECK(ParamReader(Json{{"a", 1}}).allow_only({"a", "b"}));
    CHECK(ParamReader(Json{{"c", 1}}).allow_only({"a", "b"}).error().message == "params.c: unknown member");
    CHECK_FALSE(ParamReader(Json::array()).require_object());
}

TEST_CASE("privileged methods are classified", "[ipc][protocol]") {
    CHECK(is_privileged_method(method::uninstall_execute));
    CHECK(is_privileged_method(method::tracking_begin));
    CHECK(is_privileged_method(method::quarantine_restore));
    CHECK(is_privileged_method(method::uninstall_plan));
    CHECK_FALSE(is_privileged_method(method::sessions_list));
    CHECK_FALSE(is_privileged_method(method::system_ping));
    // Fail closed: a method nobody classified is privileged.
    CHECK(is_privileged_method("unknown.method"));
}

TEST_CASE("ParamReader rejects array params instead of silently defaulting", "[ipc][protocol]") {
    const Json arr = Json::array({1, 2});
    ParamReader r(arr);
    CHECK_FALSE(r.bool_or("flag", true));
    CHECK_FALSE(r.optional_int("x"));
    CHECK_FALSE(r.int_or("offset", 0, 0, 10));
    CHECK_FALSE(r.optional_string("s"));
    CHECK_FALSE(r.int_array("ids", false));
    const Json absent;  // null params behave like {}
    CHECK(ParamReader(absent).bool_or("flag", true).value());

    const Json bad_items = {{"names", {std::string("a\0b", 3)}}};
    CHECK_FALSE(ParamReader(bad_items).string_array("names", true));
}

TEST_CASE("registry values render for humans and keep raw bytes", "[ipc][protocol]") {
    const std::wstring text = L"C:\\App";
    RegistryValueData sz{REG_SZ, {}};
    const auto* p = reinterpret_cast<const std::byte*>(text.c_str());
    sz.data.assign(p, p + (text.size() + 1) * 2);
    auto j = registry_value_json(sz);
    CHECK(j["type"] == "REG_SZ");
    CHECK(j["display"] == "C:\\App");
    CHECK(j["size"] == 14);

    RegistryValueData dword{REG_DWORD, {std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}}};
    j = registry_value_json(dword);
    CHECK(j["display"] == "0x00000001 (1)");
    CHECK(j["number"] == 1);
    CHECK(j["data"] == "AQAAAA==");

    const std::wstring multi(L"a\0b\0\0", 5);
    RegistryValueData msz{REG_MULTI_SZ, {}};
    const auto* m = reinterpret_cast<const std::byte*>(multi.data());
    msz.data.assign(m, m + multi.size() * 2);
    j = registry_value_json(msz);
    CHECK(j["items"].size() == 2);
    CHECK(j["display"] == "a | b");

    RegistryValueData bin{REG_BINARY, std::vector<std::byte>(100, std::byte{0xAB})};
    j = registry_value_json(bin);
    CHECK(j["display"].get<std::string>().ends_with("..."));
    CHECK(registry_type_name(99) == "REG_UNKNOWN");
}

TEST_CASE("domain objects serialize to the documented shapes", "[ipc][protocol]") {
    FileArtifact f;
    f.id = 3;
    f.path = L"C:\\Program Files\\\u5b89\u88c5\\a.exe";
    f.op = OpType::created;
    f.post_install_sha256 = std::string(64, 'f');
    f.post_install_size = 10;
    f.provenance.attribution = Attribution::broker;
    f.provenance.confidence = Confidence::medium;
    const auto j = to_json(f);
    CHECK(j["path"] == "C:\\Program Files\\\xE5\xAE\x89\xE8\xA3\x85\\a.exe");
    CHECK(j["op"] == "created");
    CHECK(j["stream"].is_null());
    CHECK(j["quarantined"] == false);
    CHECK(j["provenance"]["attribution"] == "broker");
    CHECK(j["provenance"]["firstSeen"].is_null());

    InstallSession s;
    s.id = 1;
    s.uuid = "00000000-0000-4000-8000-000000000000";
    s.display_name = L"App";
    s.state = SessionState::completed;
    s.started_at = 116'444'736'000'000'000LL;
    s.stats_json = R"({"files":1})";
    db::ArtifactCounts counts;
    counts.files = 4;
    const auto d = session_detail_json(s, &counts, {});
    CHECK(d["state"] == "completed");
    CHECK(d["startedAt"] == "1970-01-01T00:00:00.0000000Z");
    CHECK(d["endedAt"].is_null());
    CHECK(d["counts"]["files"] == 4);
    CHECK(d["stats"]["files"] == 1);
    CHECK(d["processes"].is_array());

    SystemArtifact sys;
    sys.type = SystemArtifactType::firewall_rule;
    sys.identifier = L"Contoso Inbound";
    sys.after_json = R"({"direction":"in"})";
    CHECK(to_json(sys)["after"]["direction"] == "in");
}

TEST_CASE("every method constant is documented in the JSON schema", "[ipc][protocol][schema]") {
    std::ifstream in(std::string(UNMARK_SOURCE_DIR) + "/schemas/ipc/unmark-rpc.v1.schema.json", std::ios::binary);
    REQUIRE(in.good());
    std::stringstream buffer;
    buffer << in.rdbuf();
    const auto schema = Json::parse(buffer.str(), nullptr, false);
    REQUIRE_FALSE(schema.is_discarded());
    REQUIRE(schema.contains("methods"));
    const auto& methods = schema["methods"];

    const std::string_view all[] = {
        method::system_ping,         method::system_status,     method::events_subscribe,
        method::tracking_begin,      method::tracking_attach_process, method::tracking_end,
        method::tracking_cancel,     method::sessions_list,     method::sessions_get,
        method::sessions_artifacts,  method::sessions_delete,   method::uninstall_plan,
        method::uninstall_execute,   method::uninstall_status,  method::uninstall_respond,
        method::uninstall_cancel,    method::leftovers_scan,    method::leftovers_remove,
        method::quarantine_list,     method::quarantine_restore, method::quarantine_purge,
        method::audit_query,         method::locks_query,
    };
    CHECK(methods.size() == std::size(all));
    for (const auto m : all) {
        INFO("method " << m);
        REQUIRE(methods.contains(std::string(m)));
        CHECK(methods[std::string(m)]["privileged"].get<bool>() == is_privileged_method(m));
    }
    for (const auto n : {notification::tracking_progress, notification::uninstall_progress, notification::prompt,
                         notification::run_completed}) {
        CHECK(schema["notifications"].contains(std::string(n)));
    }
    CHECK(schema["x-protocol-version"] == k_protocol_version);
}
