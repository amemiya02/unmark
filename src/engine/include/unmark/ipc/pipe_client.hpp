#pragma once
// Named pipe transport shared by the service, the CLI and the tests.
//
//  * overlapped_transfer(): one cancellable overlapped ReadFile/WriteFile.
//  * PipeClient: a JSON-RPC 2.0 client over \\.\pipe\unmark-service-v1 that verifies the
//    server's identity before sending anything (anti pipe-squatting), correlates responses
//    by id and delivers notifications on its reader thread.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

#include "unmark/core/error.hpp"
#include "unmark/ipc/jsonrpc.hpp"

namespace unmark::ipc {

// Desired access a client requests: the pipe DACL grants exactly these rights
// (FILE_GENERIC_READ | FILE_WRITE_DATA). FILE_APPEND_DATA is FILE_CREATE_PIPE_INSTANCE on a
// pipe and is never granted, so clients cannot add rogue server instances.
inline constexpr std::uint32_t k_client_pipe_access = 0x0012008B;

// Blocks until the transfer completes, `stop_event` (may be null) is signaled (Errc::cancelled)
// or `timeout` elapses (Errc::timeout); the I/O is cancelled in both cases. Returns the byte count.
[[nodiscard]] Result<std::uint32_t> overlapped_transfer(void* pipe, void* stop_event, bool write, void* buffer,
                                                        std::uint32_t length,
                                                        std::optional<std::chrono::milliseconds> timeout = std::nullopt);
// Writes the whole buffer (loops over partial writes).
[[nodiscard]] Status write_all(void* pipe, void* stop_event, std::string_view data);

// Identity of the process serving a pipe (the client-side anti-squatting check).
struct ServerIdentity {
    std::uint32_t pid = 0;
    std::wstring image_path;               // from the process, or from the SCM configuration
    std::optional<std::wstring> user_sid;  // empty when the token cannot be opened
};

struct ServerVerification {
    // Production defaults: the server must be the registered Unmark service process.
    bool require_registered_service = true;   // server PID == SCM-reported PID of the service
    std::wstring service_name = L"UnmarkSvc";
    std::wstring image_file_name = L"unmark-service.exe";  // compared case-insensitively
    bool require_local_system = true;          // token user, else the SCM account
    std::optional<std::uint32_t> expected_pid; // tests: the in-process server
};

// What a client found out about the pipe server. Windows never lets a standard or UAC-filtered
// token open a service process (not even with PROCESS_QUERY_LIMITED_INFORMATION), so for the
// real service only the SCM facts are available to most callers.
struct ServerFacts {
    std::uint32_t pid = 0;                            // GetNamedPipeServerProcessId
    std::optional<std::wstring> process_image;        // empty: OpenProcess was denied
    std::optional<std::wstring> process_user_sid;     // the process token's user, when readable
    std::optional<std::uint32_t> service_pid;         // SCM: process of the running service
    std::optional<std::wstring> service_binary_path;  // SCM: lpBinaryPathName
    std::optional<std::wstring> service_account;      // SCM: lpServiceStartName
};

// The executable of an SCM lpBinaryPathName: the text inside the first pair of quotes, or
// (unquoted) everything up to the first whitespace. Empty, unterminated, relative or
// otherwise malformed values give nullopt.
[[nodiscard]] std::optional<std::wstring> image_from_service_binary_path(std::wstring_view binary_path);

// The decision (pure). In order: expected PID; the SCM anchor (pipe server PID == registered
// service PID); the image file name, from the process or, when the process could not be
// opened and only then if the SCM anchor holds, from the SCM configuration; LocalSystem, from
// the token or else the SCM account (always required on the SCM-only path).
[[nodiscard]] Result<ServerIdentity> evaluate_server(const ServerFacts& facts, const ServerVerification& policy);

// Gathers the facts about the server of `pipe` and evaluates them.
[[nodiscard]] Result<ServerIdentity> verify_server(void* pipe, const ServerVerification& policy);

struct ClientOptions {
    std::wstring pipe_name;
    std::chrono::milliseconds connect_timeout{5000};
    std::chrono::milliseconds call_timeout{120000};
    ServerVerification verification;
    std::size_t max_frame = 8u * 1024u * 1024u;
    // Invoked on the reader thread for every notification (method, params).
    std::function<void(const std::string&, const Json&)> on_notification;
};

class PipeClient {
public:
    [[nodiscard]] static Result<std::unique_ptr<PipeClient>> connect(ClientOptions options);
    ~PipeClient();
    PipeClient(const PipeClient&) = delete;
    PipeClient& operator=(const PipeClient&) = delete;

    // Sends a request and waits for its response. A JSON-RPC error comes back as an Error
    // whose code is the service's data.errc (or the closest match of the JSON-RPC code),
    // whose message is the server's message and whose `where` is "rpc <code>".
    [[nodiscard]] Result<Json> call(std::string method, Json params = Json::object(),
                                    std::optional<std::chrono::milliseconds> timeout = std::nullopt);
    // Sends raw bytes (tests: malformed frames). Does not wait.
    [[nodiscard]] Status send_raw(std::string_view framed_bytes);
    // Raw response of the next frame that is not a notification (tests).
    [[nodiscard]] Result<std::string> call_raw(std::string_view payload, std::chrono::milliseconds timeout);

    [[nodiscard]] bool connected() const noexcept { return !closed_.load(); }
    [[nodiscard]] const ServerIdentity& server() const noexcept { return server_; }
    void close() noexcept;

private:
    PipeClient() = default;
    void reader_loop();
    void fail_all(const Error& e);

    ClientOptions options_;
    ServerIdentity server_;
    void* pipe_ = nullptr;
    void* stop_ = nullptr;
    std::thread reader_;
    std::atomic<bool> closed_{false};
    std::mutex write_mutex_;

    struct Pending {
        bool done = false;
        std::optional<Response> response;
        std::string raw;
        std::optional<Error> error;
    };
    std::mutex mutex_;
    std::condition_variable cv_;
    std::map<std::int64_t, std::shared_ptr<Pending>> pending_;
    std::shared_ptr<Pending> raw_waiter_;
    std::int64_t next_id_ = 1;
};

// Maps a JSON-RPC error code back to the engine error category.
[[nodiscard]] Errc errc_from_rpc(int code) noexcept;

}  // namespace unmark::ipc
