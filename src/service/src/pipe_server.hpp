#pragma once
// Hardened named pipe server for the JSON-RPC transport.
//
//  * The pipe is created with an explicit SDDL (no default DACL), PIPE_REJECT_REMOTE_CLIENTS
//    and FILE_FLAG_FIRST_PIPE_INSTANCE on the first instance: if anybody created the name
//    before us (pipe squatting) start() fails instead of sharing the name. A listening
//    instance always exists afterwards (instances are reused, never all closed), so the name
//    can never be taken over while the service runs.
//  * Clients must identify themselves (first frame) within a handshake deadline; until then
//    they count against a small pending-connection budget (also per process). Identified
//    clients are limited per user, so one user cannot exhaust the connection table.
//  * Each connection has a reader thread (frames -> worker lanes, bounded in-flight requests
//    and a global inbound byte budget for backpressure) and a writer thread draining a
//    bounded outbound queue: a client that stops reading never blocks a worker or the
//    publisher of a notification; it is disconnected when its queue overflows.
//  * Work runs on separate lanes: control (prompt answers, cancellation, status), privileged
//    clients and standard clients, so standard users cannot starve administrators and a long
//    operation cannot block the answer to a lock prompt.

#include <windows.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "client_identity.hpp"
#include "unmark/core/error.hpp"
#include "unmark/ipc/framing.hpp"

namespace unmark::service {

// Per-connection security context established at connect time.
struct ClientContext {
    VerifiedClient client;
    bool may_call_privileged = false;  // authorization policy result
    bool sees_all_users = false;       // administrators read every user's sessions
    mutable std::mutex topics_mutex;
    std::set<std::string, std::less<>> topics;

    [[nodiscard]] bool subscribed(std::string_view topic) const {
        std::scoped_lock lock(topics_mutex);
        return topics.contains(topic);
    }
};

enum class Lane : std::uint8_t { control = 0, privileged, standard };
inline constexpr std::size_t k_lane_count = 3;

class PipeServer;

class Connection : public std::enable_shared_from_this<Connection> {
public:
    Connection(PipeServer& server, HANDLE pipe, std::uint64_t id, std::uint32_t client_pid,
               std::wstring client_sid_hint);
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    [[nodiscard]] std::uint64_t id() const noexcept { return id_; }
    [[nodiscard]] std::uint32_t client_pid() const noexcept { return client_pid_; }
    [[nodiscard]] const std::wstring& client_sid_hint() const noexcept { return client_sid_hint_; }
    // Null until the client is identified; published once (acquire/release).
    [[nodiscard]] const ClientContext* context() const noexcept { return context_ptr_.load(std::memory_order_acquire); }
    [[nodiscard]] ClientContext* context() noexcept { return context_ptr_.load(std::memory_order_acquire); }

    // Queues one JSON payload (framed here). False when closed or when the outbound queue
    // overflowed (the connection is then closed).
    bool send(std::string_view payload);
    void close() noexcept;
    [[nodiscard]] bool closed() const noexcept { return closed_.load(); }

private:
    friend class PipeServer;
    void start();
    void reader_loop();
    void writer_loop();
    void reject(std::string_view frame, int code, const std::string& message);
    void request_done();
    [[nodiscard]] bool finished() const noexcept { return reader_done_.load() && writer_done_.load(); }
    void join();

    PipeServer& server_;
    HANDLE pipe_;
    std::uint64_t id_;
    std::uint32_t client_pid_;
    std::wstring client_sid_hint_;
    wil::unique_event stop_;
    std::unique_ptr<ClientContext> context_;
    std::atomic<ClientContext*> context_ptr_{nullptr};
    std::thread reader_;
    std::thread writer_;
    std::atomic<bool> closed_{false};
    std::atomic<bool> reader_done_{false};
    std::atomic<bool> writer_done_{false};

    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::string> queue_;
    std::size_t queued_bytes_ = 0;
    bool close_after_drain_ = false;
    std::size_t inflight_ = 0;
};

class RequestHandler {
public:
    virtual ~RequestHandler() = default;
    // Identifies and authorizes the client (reader thread, before its first message is
    // dispatched). An error rejects the connection after an error response is sent.
    [[nodiscard]] virtual Result<std::unique_ptr<ClientContext>> on_connect(HANDLE pipe) = 0;
    // Worker thread. Returns the response payload to send, if any.
    [[nodiscard]] virtual std::optional<std::string> on_message(Connection& connection, std::string_view payload) = 0;
    virtual void on_disconnect(Connection& connection) noexcept = 0;
    // Which worker lane serves this payload (reader thread; must be cheap).
    [[nodiscard]] virtual Lane lane_for(const ClientContext& client, std::string_view payload) {
        (void)payload;
        return client.may_call_privileged ? Lane::privileged : Lane::standard;
    }
};

struct PipeServerConfig {
    std::wstring pipe_name;
    std::wstring sddl;
    std::size_t max_connections = 64;              // all connections
    std::size_t max_pending_connections = 16;      // not yet identified
    std::size_t max_pending_per_process = 2;
    std::size_t max_pending_per_user = 4;
    std::size_t max_unidentified_frame = 1024u * 1024u;
    std::size_t max_connections_per_user = 8;      // identified, per user SID (SYSTEM exempt)
    std::chrono::milliseconds handshake_timeout{5000};
    std::size_t max_inflight_per_connection = 4;
    std::size_t max_inbound_bytes = 64u * 1024u * 1024u;  // queued + executing payloads, all clients
    std::size_t max_frame = ipc::k_default_max_frame;
    std::size_t max_queued_bytes = 32u * 1024u * 1024u;   // outbound, per connection
    std::size_t workers_control = 2;
    std::size_t workers_privileged = 4;
    std::size_t workers_standard = 4;
};

// SDDL of the service pipe:
//   deny network logons and anonymous; SYSTEM full control; Administrators and
//   Authenticated Users read + write data only (no FILE_CREATE_PIPE_INSTANCE);
//   mandatory label: processes below Medium integrity (sandboxes) can neither read nor write.
inline constexpr wchar_t k_service_pipe_sddl[] =
    L"D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;0x0012008B;;;BA)(A;;0x0012008B;;;AU)S:(ML;;NWNR;;;ME)";

// The service SDDL plus full control for the identity the server runs as: creating further
// instances of an existing pipe needs FILE_CREATE_PIPE_INSTANCE, which the base DACL grants
// to SYSTEM only. For the real service (LocalSystem) this adds nothing; for --console runs
// and in-process tests it lets the server, and only processes of its own user, add instances.
[[nodiscard]] std::wstring service_pipe_sddl_for(std::wstring_view server_user_sid);

class PipeServer {
public:
    PipeServer(PipeServerConfig config, RequestHandler& handler);
    ~PipeServer();
    PipeServer(const PipeServer&) = delete;
    PipeServer& operator=(const PipeServer&) = delete;

    [[nodiscard]] Status start();
    void stop() noexcept;

    // Queues `payload` on every identified connection accepted by `filter`.
    void broadcast(const std::function<bool(const ClientContext&)>& filter, std::string_view payload);
    [[nodiscard]] std::size_t connection_count() const;
    [[nodiscard]] const PipeServerConfig& config() const noexcept { return config_; }

private:
    friend class Connection;
    [[nodiscard]] Result<HANDLE> create_instance(bool first);
    void accept_loop(HANDLE first_instance);
    [[nodiscard]] bool admit(std::uint32_t client_pid, const std::wstring& client_sid);
    [[nodiscard]] bool publish_context(Connection& self, std::unique_ptr<ClientContext> ctx);
    void reap(bool all);
    void submit(Lane lane, std::function<void()> job);
    void worker_loop(Lane lane);
    [[nodiscard]] bool acquire_inbound(std::size_t bytes, const Connection& c);
    void release_inbound(std::size_t bytes);

    PipeServerConfig config_;
    RequestHandler& handler_;
    PSECURITY_DESCRIPTOR security_descriptor_ = nullptr;
    wil::unique_event stop_;
    wil::unique_event reap_;
    std::thread acceptor_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> next_id_{1};

    mutable std::mutex connections_mutex_;
    std::vector<std::shared_ptr<Connection>> connections_;

    struct LaneQueue {
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<std::function<void()>> jobs;
        bool stopping = false;
        std::vector<std::thread> workers;
    };
    std::array<LaneQueue, k_lane_count> lanes_;

    std::mutex inbound_mutex_;
    std::condition_variable inbound_cv_;
    std::size_t inbound_bytes_ = 0;
};

}  // namespace unmark::service
