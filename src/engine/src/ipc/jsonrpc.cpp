#include "unmark/ipc/jsonrpc.hpp"

#include <cmath>
#include <format>

namespace unmark::ipc {

Json id_to_json(const RequestId& id) {
    if (const auto* n = std::get_if<std::int64_t>(&id)) {
        return *n;
    }
    if (const auto* s = std::get_if<std::string>(&id)) {
        return *s;
    }
    return nullptr;
}

int to_rpc_code(Errc code) noexcept {
    switch (code) {
        case Errc::invalid_argument: return rpc_error::invalid_params;
        case Errc::not_found: return rpc_error::not_found;
        case Errc::access_denied: return rpc_error::unauthorized;
        case Errc::already_exists:
        case Errc::conflict: return rpc_error::conflict;
        case Errc::precondition_failed: return rpc_error::precondition_failed;
        case Errc::cancelled: return rpc_error::cancelled;
        case Errc::requires_confirmation: return rpc_error::requires_confirmation;
        case Errc::unsupported: return rpc_error::unsupported;
        case Errc::busy: return rpc_error::busy;
        case Errc::integrity_violation: return rpc_error::integrity_violation;
        case Errc::timeout: return rpc_error::timeout;
        case Errc::protocol: return rpc_error::invalid_request;
        case Errc::internal: return rpc_error::internal_error;
        default: return rpc_error::server_error;
    }
}

namespace {

enum class IdParse { absent, ok, invalid };

IdParse parse_id(const Json& obj, RequestId& out) {
    const auto it = obj.find("id");
    if (it == obj.end()) {
        return IdParse::absent;
    }
    if (it->is_null()) {
        out = std::monostate{};
        return IdParse::ok;
    }
    if (it->is_string()) {
        out = it->get<std::string>();
        return IdParse::ok;
    }
    if (it->is_number_integer()) {
        if (it->is_number_unsigned() && it->get<std::uint64_t>() > static_cast<std::uint64_t>(INT64_MAX)) {
            return IdParse::invalid;
        }
        out = it->get<std::int64_t>();
        return IdParse::ok;
    }
    return IdParse::invalid;  // fractional numbers, objects, arrays, booleans
}

// Parses one element of a message (or batch). Appends to `in`.
void parse_element(const Json& j, Incoming& in) {
    if (!j.is_object()) {
        in.errors.push_back(make_error(std::monostate{}, rpc_error::invalid_request, "message must be an object"));
        return;
    }
    RequestId id;
    const IdParse id_state = parse_id(j, id);
    if (id_state == IdParse::invalid) {
        in.errors.push_back(make_error(std::monostate{}, rpc_error::invalid_request, "invalid id"));
        return;
    }
    const auto version = j.find("jsonrpc");
    if (version == j.end() || !version->is_string() || version->get<std::string>() != "2.0") {
        in.errors.push_back(make_error(id, rpc_error::invalid_request, "jsonrpc must be \"2.0\""));
        return;
    }

    if (const auto method = j.find("method"); method != j.end()) {
        if (!method->is_string() || method->get<std::string>().empty()) {
            in.errors.push_back(make_error(id, rpc_error::invalid_request, "method must be a non-empty string"));
            return;
        }
        Request r;
        r.id = id;
        r.is_notification = id_state == IdParse::absent;
        r.method = method->get<std::string>();
        if (const auto params = j.find("params"); params != j.end()) {
            if (!params->is_object() && !params->is_array()) {
                // Structurally invalid even as a notification: reply with id null (spec 5.1).
                in.errors.push_back(make_error(r.is_notification ? RequestId{} : id, rpc_error::invalid_request,
                                               "params must be an object or array"));
                return;
            }
            r.params = *params;
        }
        in.requests.push_back(std::move(r));
        return;
    }

    const auto result = j.find("result");
    const auto error = j.find("error");
    if ((result != j.end()) == (error != j.end()) || id_state == IdParse::absent) {
        in.errors.push_back(make_error(id, rpc_error::invalid_request, "not a valid request or response"));
        return;
    }
    Response resp;
    resp.id = id;
    if (result != j.end()) {
        resp.result = *result;
    } else {
        if (!error->is_object() || !error->contains("code") || !(*error)["code"].is_number_integer() ||
            !error->contains("message") || !(*error)["message"].is_string()) {
            in.errors.push_back(make_error(id, rpc_error::invalid_request, "malformed error object"));
            return;
        }
        RpcError e;
        e.code = (*error)["code"].get<int>();
        e.message = (*error)["message"].get<std::string>();
        if (error->contains("data")) {
            e.data = (*error)["data"];
        }
        resp.error = std::move(e);
    }
    in.responses.push_back(std::move(resp));
}

}  // namespace

std::size_t json_nesting_depth(std::string_view text) noexcept {
    std::size_t depth = 0, max_depth = 0;
    bool in_string = false, escaped = false;
    for (const char c : text) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }
        switch (c) {
            case '"': in_string = true; break;
            case '[':
            case '{':
                max_depth = std::max(max_depth, ++depth);
                break;
            case ']':
            case '}':
                if (depth > 0) --depth;
                break;
            default: break;
        }
    }
    return max_depth;
}

Result<Incoming> parse_message(std::string_view payload, std::size_t max_batch) {
    Incoming in;
    // Deeply nested input is rejected before parsing: recursive copies/serialization of a
    // pathological document could otherwise exhaust the service's stack.
    if (json_nesting_depth(payload) > k_max_json_depth) {
        in.errors.push_back(make_error(std::monostate{}, rpc_error::invalid_request,
                                       std::format("JSON nesting exceeds {} levels", k_max_json_depth)));
        return in;
    }
    const Json j = Json::parse(payload, nullptr, /*allow_exceptions=*/false);
    if (j.is_discarded()) {
        in.errors.push_back(make_error(std::monostate{}, rpc_error::parse_error, "invalid JSON"));
        return in;
    }
    if (j.is_array()) {
        if (j.empty()) {
            in.errors.push_back(make_error(std::monostate{}, rpc_error::invalid_request, "empty batch"));
            return in;
        }
        if (j.size() > max_batch) {
            in.errors.push_back(make_error(std::monostate{}, rpc_error::invalid_request,
                                           std::format("batch exceeds {} entries", max_batch)));
            return in;
        }
        in.is_batch = true;
        for (const auto& e : j) {
            parse_element(e, in);
        }
        return in;
    }
    parse_element(j, in);
    return in;
}

Json to_json(const Request& r) {
    Json j = {{"jsonrpc", "2.0"}, {"method", r.method}};
    if (!r.params.is_null()) {
        j["params"] = r.params;
    }
    if (!r.is_notification) {
        j["id"] = id_to_json(r.id);
    }
    return j;
}

Json to_json(const Response& r) {
    Json j = {{"jsonrpc", "2.0"}, {"id", id_to_json(r.id)}};
    if (r.error) {
        Json e = {{"code", r.error->code}, {"message", r.error->message}};
        if (r.error->data) {
            e["data"] = *r.error->data;
        }
        j["error"] = std::move(e);
    } else {
        j["result"] = r.result.value_or(Json(nullptr));
    }
    return j;
}

std::string dump_json(const Json& j) { return j.dump(-1, ' ', false, Json::error_handler_t::replace); }

std::string serialize(const Request& r) { return dump_json(to_json(r)); }
std::string serialize(const Response& r) { return dump_json(to_json(r)); }

std::string serialize_batch(const std::vector<Response>& responses) {
    Json arr = Json::array();
    for (const auto& r : responses) {
        arr.push_back(to_json(r));
    }
    return dump_json(arr);
}

Response make_result(RequestId id, Json result) {
    Response r;
    r.id = std::move(id);
    r.result = std::move(result);
    return r;
}

Response make_error(RequestId id, int code, std::string message, std::optional<Json> data) {
    Response r;
    r.id = std::move(id);
    r.error = RpcError{code, std::move(message), std::move(data)};
    return r;
}

Response make_error(RequestId id, const Error& error) {
    Json data = {{"errc", std::string(to_string(error.code))}};
    if (error.hr != 0) {
        data["hresult"] = std::format("0x{:08X}", static_cast<std::uint32_t>(error.hr));
    }
    return make_error(std::move(id), to_rpc_code(error.code), error.message, std::move(data));
}

Request make_request(RequestId id, std::string method, Json params) {
    Request r;
    r.id = std::move(id);
    r.method = std::move(method);
    r.params = std::move(params);
    return r;
}

Request make_notification(std::string method, Json params) {
    Request r;
    r.is_notification = true;
    r.method = std::move(method);
    r.params = std::move(params);
    return r;
}

}  // namespace unmark::ipc
