#pragma once
// JSON-RPC 2.0 message model (https://www.jsonrpc.org/specification), including batches.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/error.hpp"

namespace unmark::ipc {

using Json = nlohmann::json;

// JSON-RPC ids are strings, numbers or null. Fractional ids are rejected.
using RequestId = std::variant<std::monostate, std::int64_t, std::string>;

[[nodiscard]] Json id_to_json(const RequestId& id);

namespace rpc_error {
// Standard codes.
inline constexpr int parse_error = -32700;
inline constexpr int invalid_request = -32600;
inline constexpr int method_not_found = -32601;
inline constexpr int invalid_params = -32602;
inline constexpr int internal_error = -32603;
// Application codes (-32000 .. -32099 are reserved for implementation-defined errors).
inline constexpr int server_error = -32000;
inline constexpr int unauthorized = -32001;
inline constexpr int not_found = -32002;
inline constexpr int conflict = -32003;
inline constexpr int precondition_failed = -32004;
inline constexpr int cancelled = -32005;
inline constexpr int requires_confirmation = -32006;
inline constexpr int unsupported = -32007;
inline constexpr int busy = -32008;
inline constexpr int integrity_violation = -32009;
inline constexpr int timeout = -32010;
}  // namespace rpc_error

// Maps an engine error to the closest JSON-RPC error code.
[[nodiscard]] int to_rpc_code(Errc code) noexcept;

struct RpcError {
    int code = rpc_error::internal_error;
    std::string message;
    std::optional<Json> data;
};

struct Request {
    RequestId id;              // monostate for notifications
    bool is_notification = false;
    std::string method;
    Json params = Json::object();   // object or array; defaults to {}
};

struct Response {
    RequestId id;
    std::optional<Json> result;     // exactly one of result/error is set
    std::optional<RpcError> error;
};

// One decoded frame. A batch may contain invalid entries, reported as immediate error
// responses in `errors` (in the order they appeared).
struct Incoming {
    bool is_batch = false;
    std::vector<Request> requests;
    std::vector<Response> responses;  // when the peer sent responses (client side)
    std::vector<Response> errors;     // protocol errors to send back immediately
};

// Parses a frame payload. Malformed input never fails the call: it is reported through
// Incoming::errors (parse_error / invalid_request responses that must be sent back).
// A server may additionally drop connections that keep sending unparseable frames.
[[nodiscard]] Result<Incoming> parse_message(std::string_view payload, std::size_t max_batch = 64);

inline constexpr std::size_t k_max_json_depth = 64;
// Maximum [ / { nesting depth of a JSON text (strings are skipped). Linear, no allocation.
[[nodiscard]] std::size_t json_nesting_depth(std::string_view text) noexcept;

[[nodiscard]] Json to_json(const Request& request);
[[nodiscard]] Json to_json(const Response& response);
[[nodiscard]] std::string serialize(const Request& request);
[[nodiscard]] std::string serialize(const Response& response);
[[nodiscard]] std::string serialize_batch(const std::vector<Response>& responses);

[[nodiscard]] Response make_result(RequestId id, Json result);
[[nodiscard]] Response make_error(RequestId id, int code, std::string message, std::optional<Json> data = std::nullopt);
[[nodiscard]] Response make_error(RequestId id, const Error& error);
[[nodiscard]] Request make_request(RequestId id, std::string method, Json params = Json::object());
[[nodiscard]] Request make_notification(std::string method, Json params = Json::object());

// Serialization never throws on ill-formed UTF-8: invalid sequences are replaced (U+FFFD).
[[nodiscard]] std::string dump_json(const Json& j);

}  // namespace unmark::ipc
