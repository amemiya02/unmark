#include <catch2/catch_test_macros.hpp>

#include "unmark/ipc/jsonrpc.hpp"

using namespace unmark;
using namespace unmark::ipc;

TEST_CASE("requests, notifications and ids are parsed per JSON-RPC 2.0", "[ipc][jsonrpc]") {
    auto in = parse_message(R"({"jsonrpc":"2.0","method":"sessions.get","params":{"sessionId":5},"id":7})");
    REQUIRE(in);
    REQUIRE(in->requests.size() == 1);
    CHECK(in->errors.empty());
    CHECK(in->requests[0].method == "sessions.get");
    CHECK(std::get<std::int64_t>(in->requests[0].id) == 7);
    CHECK(in->requests[0].params["sessionId"] == 5);
    CHECK_FALSE(in->requests[0].is_notification);

    in = parse_message(R"({"jsonrpc":"2.0","method":"events.subscribe"})");
    REQUIRE(in->requests.size() == 1);
    CHECK(in->requests[0].is_notification);
    CHECK(in->requests[0].params.is_object());

    in = parse_message(R"({"jsonrpc":"2.0","method":"m","params":[1,2],"id":"abc"})");
    CHECK(std::get<std::string>(in->requests[0].id) == "abc");
    CHECK(in->requests[0].params.is_array());

    in = parse_message(R"({"jsonrpc":"2.0","method":"m","id":null})");
    REQUIRE(in->requests.size() == 1);
    CHECK_FALSE(in->requests[0].is_notification);
    CHECK(std::holds_alternative<std::monostate>(in->requests[0].id));
}

TEST_CASE("malformed messages produce spec-mandated errors", "[ipc][jsonrpc]") {
    auto in = parse_message("{not json");
    REQUIRE(in->errors.size() == 1);
    CHECK(in->errors[0].error->code == rpc_error::parse_error);

    in = parse_message(R"({"jsonrpc":"1.0","method":"m","id":1})");
    REQUIRE(in->errors.size() == 1);
    CHECK(in->errors[0].error->code == rpc_error::invalid_request);
    CHECK(std::get<std::int64_t>(in->errors[0].id) == 1);

    in = parse_message(R"({"jsonrpc":"2.0","method":"m","id":1.5})");
    CHECK(in->errors.at(0).error->code == rpc_error::invalid_request);

    in = parse_message(R"({"jsonrpc":"2.0","method":"m","params":"x","id":2})");
    CHECK(in->errors.at(0).error->code == rpc_error::invalid_request);

    // A notification with invalid params still gets an error, addressed to id null.
    in = parse_message(R"({"jsonrpc":"2.0","method":"m","params":"x"})");
    REQUIRE(in->errors.size() == 1);
    CHECK(std::holds_alternative<std::monostate>(in->errors[0].id));

    in = parse_message("[]");
    CHECK(in->errors.at(0).error->code == rpc_error::invalid_request);

    in = parse_message("42");
    CHECK(in->errors.at(0).error->code == rpc_error::invalid_request);
}

TEST_CASE("deeply nested documents are rejected before parsing", "[ipc][jsonrpc][safety]") {
    std::string deep = R"({"jsonrpc":"2.0","method":"x","id":1,"params":)";
    deep += std::string(100'000, '[') + std::string(100'000, ']') + "}";
    const auto in = parse_message(deep);
    REQUIRE(in);
    REQUIRE(in->errors.size() == 1);
    CHECK(in->errors[0].error->code == rpc_error::invalid_request);
    CHECK(in->requests.empty());

    CHECK(json_nesting_depth(R"({"a":"[[[[[[","b":[1,{"c":2}]})") == 3);
    CHECK(json_nesting_depth(R"("\"[[[")") == 0);
    const std::string ok = R"({"jsonrpc":"2.0","method":"x","id":1,"params":)" + std::string(60, '[') +
                           std::string(60, ']') + "}";
    CHECK(parse_message(ok)->requests.size() == 1);
}

TEST_CASE("batches mix valid and invalid entries", "[ipc][jsonrpc]") {
    const auto in = parse_message(
        R"([{"jsonrpc":"2.0","method":"a","id":1},{"foo":"bar"},{"jsonrpc":"2.0","method":"b"},1])");
    REQUIRE(in);
    CHECK(in->is_batch);
    CHECK(in->requests.size() == 2);
    CHECK(in->errors.size() == 2);

    std::string big = "[";
    for (int i = 0; i < 65; ++i) {
        big += std::string(i ? "," : "") + R"({"jsonrpc":"2.0","method":"a","id":1})";
    }
    big += "]";
    CHECK(parse_message(big)->errors.size() == 1);
}

TEST_CASE("responses are parsed on the client side", "[ipc][jsonrpc]") {
    auto in = parse_message(R"({"jsonrpc":"2.0","result":{"ok":true},"id":3})");
    REQUIRE(in->responses.size() == 1);
    CHECK((*in->responses[0].result)["ok"] == true);

    in = parse_message(R"({"jsonrpc":"2.0","error":{"code":-32002,"message":"nope","data":{"x":1}},"id":"z"})");
    REQUIRE(in->responses.size() == 1);
    CHECK(in->responses[0].error->code == rpc_error::not_found);
    CHECK((*in->responses[0].error->data)["x"] == 1);

    in = parse_message(R"({"jsonrpc":"2.0","result":1,"error":{"code":1,"message":"m"},"id":1})");
    CHECK(in->errors.size() == 1);
}

TEST_CASE("serialization produces compliant envelopes", "[ipc][jsonrpc]") {
    const auto req = serialize(make_request(std::int64_t{9}, "system.ping"));
    const auto j = Json::parse(req);
    CHECK(j["jsonrpc"] == "2.0");
    CHECK(j["id"] == 9);
    CHECK(j["method"] == "system.ping");

    const auto note = Json::parse(serialize(make_notification("event.prompt", {{"runId", 1}})));
    CHECK_FALSE(note.contains("id"));

    const auto ok = Json::parse(serialize(make_result(std::string("a"), Json::array())));
    CHECK(ok["result"].is_array());
    CHECK_FALSE(ok.contains("error"));

    const auto err = Json::parse(serialize(make_error(std::monostate{}, Error::from_win32(5, "open"))));
    CHECK(err["id"].is_null());
    CHECK(err["error"]["code"] == rpc_error::unauthorized);
    CHECK(err["error"]["data"]["errc"] == "access_denied");
    CHECK(err["error"]["data"]["hresult"] == "0x80070005");

    const auto batch = Json::parse(serialize_batch({make_result(std::int64_t{1}, 1), make_result(std::int64_t{2}, 2)}));
    CHECK(batch.size() == 2);

    // Ill-formed UTF-8 never throws during serialization.
    CHECK_NOTHROW(serialize(make_result(std::int64_t{1}, Json(std::string("bad\xFF")))));
}

TEST_CASE("engine errors map onto JSON-RPC codes", "[ipc][jsonrpc]") {
    CHECK(to_rpc_code(Errc::invalid_argument) == rpc_error::invalid_params);
    CHECK(to_rpc_code(Errc::requires_confirmation) == rpc_error::requires_confirmation);
    CHECK(to_rpc_code(Errc::integrity_violation) == rpc_error::integrity_violation);
    CHECK(to_rpc_code(Errc::win32) == rpc_error::server_error);
    CHECK(to_rpc_code(Errc::internal) == rpc_error::internal_error);
}
