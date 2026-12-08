#include "pipe_server.hpp"

#include <sddl.h>

#include <algorithm>
#include <format>

#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/diag/crash_handler.hpp"
#include "unmark/diag/logging.hpp"
#include "unmark/ipc/jsonrpc.hpp"
#include "unmark/ipc/pipe_client.hpp"

namespace unmark::service {

namespace {
constexpr DWORD k_pipe_buffer = 64 * 1024;

std::shared_ptr<spdlog::logger> log() {
    static auto l = diag::logger("ipc");
    return l;
}
// User of the connecting process, used to share the pending-connection budget fairly before
// the client has identified itself (empty when unknown).
std::wstring process_user_sid(std::uint32_t pid) {
    wil::unique_handle process(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) return {};
    wil::unique_handle token;
    if (!::OpenProcessToken(process.get(), TOKEN_QUERY, &token)) return {};
    return security::token_user_sid(token.get()).value_or(L"");
}
}  // namespace

std::wstring service_pipe_sddl_for(std::wstring_view server_user_sid) {
    std::wstring sddl = k_service_pipe_sddl;
    if (server_user_sid.empty() || server_user_sid == L"S-1-5-18") return sddl;
    const auto label = sddl.find(L"S:");
    sddl.insert(label, L"(A;;GA;;;" + std::wstring(server_user_sid) + L")");
    return sddl;
}

// ======================================================================================
// Connection
// ======================================================================================

Connection::Connection(PipeServer& server, HANDLE pipe, std::uint64_t id, std::uint32_t client_pid,
                       std::wstring client_sid_hint)
    : server_(server), pipe_(pipe), id_(id), client_pid_(client_pid), client_sid_hint_(std::move(client_sid_hint)) {
    stop_.create(wil::EventOptions::ManualReset);
}

Connection::~Connection() {
    close();
    join();
    if (pipe_ != nullptr && pipe_ != INVALID_HANDLE_VALUE) {
        ::DisconnectNamedPipe(pipe_);
        ::CloseHandle(pipe_);
    }
}

void Connection::start() {
    auto self = shared_from_this();
    reader_ = std::thread([self] {
        diag::prepare_thread_for_crash_reporting();
        try {
            self->reader_loop();
        } catch (...) {
            log()->error("connection {}: unexpected exception in reader", self->id_);
            self->close();
        }
        self->reader_done_.store(true);
        ::SetEvent(self->server_.reap_.get());
    });
    writer_ = std::thread([self] {
        diag::prepare_thread_for_crash_reporting();
        try {
            self->writer_loop();
        } catch (...) {
            log()->error("connection {}: unexpected exception in writer", self->id_);
        }
        self->close();
        self->writer_done_.store(true);
        ::SetEvent(self->server_.reap_.get());
    });
}

void Connection::join() {
    // Threads hold a reference to *this; join only from a foreign thread.
    const auto me = std::this_thread::get_id();
    if (reader_.joinable() && reader_.get_id() != me) reader_.join();
    if (writer_.joinable() && writer_.get_id() != me) writer_.join();
    if (reader_.joinable()) reader_.detach();
    if (writer_.joinable()) writer_.detach();
}

bool Connection::send(std::string_view payload) {
    auto frame = ipc::encode_frame(payload, server_.config_.max_frame);
    if (!frame) {
        log()->error("connection {}: payload too large to frame ({} bytes)", id_, payload.size());
        return false;
    }
    bool overflow = false;
    {
        std::scoped_lock lock(mutex_);
        if (closed_.load() || close_after_drain_) return false;
        if (queued_bytes_ + frame->size() > server_.config_.max_queued_bytes) {
            overflow = true;
        } else {
            queued_bytes_ += frame->size();
            queue_.push_back(std::move(*frame));
        }
    }
    if (overflow) {
        log()->warn("connection {}: outbound queue overflow, disconnecting a client that does not read", id_);
        close();
        return false;
    }
    cv_.notify_one();
    return true;
}

void Connection::close() noexcept {
    if (closed_.exchange(true)) return;
    if (stop_) ::SetEvent(stop_.get());
    // Drop the client right away (pending I/O fails); the handle itself is closed once
    // both connection threads have finished.
    if (pipe_ != nullptr && pipe_ != INVALID_HANDLE_VALUE) ::DisconnectNamedPipe(pipe_);
    {
        // Pairs with the predicate checks of the waiters: no lost wakeup.
        std::scoped_lock lock(mutex_);
    }
    cv_.notify_all();
}

void Connection::request_done() {
    {
        std::scoped_lock lock(mutex_);
        --inflight_;
    }
    cv_.notify_all();
}

void Connection::writer_loop() {
    while (true) {
        std::string frame;
        bool drained_rejection = false;
        {
            std::unique_lock lock(mutex_);
            cv_.wait(lock, [&] { return closed_.load() || !queue_.empty() || close_after_drain_; });
            if (closed_.load()) return;
            if (queue_.empty()) {
                drained_rejection = true;  // close_after_drain_ with nothing left to send
            } else {
                frame = std::move(queue_.front());
                queue_.pop_front();
                queued_bytes_ -= frame.size();
            }
        }
        if (drained_rejection) {
            // Give the client a bounded moment to read the rejection before disconnecting
            // (never FlushFileBuffers: it blocks for as long as the client does not read).
            ::WaitForSingleObject(stop_.get(), 500);
            return;
        }
        if (!ipc::write_all(pipe_, stop_.get(), frame)) {
            return;
        }
    }
}

void Connection::reject(std::string_view frame, int code, const std::string& message) {
    // Answer the request that was sent (its id), so the client can report why.
    ipc::RequestId rid = std::monostate{};
    if (auto parsed = ipc::parse_message(frame); parsed && !parsed->is_batch && parsed->requests.size() == 1) {
        rid = parsed->requests.front().id;
    }
    (void)send(ipc::serialize(ipc::make_error(std::move(rid), code, message, ipc::Json{{"errc", "access_denied"}})));
    {
        std::scoped_lock lock(mutex_);
        close_after_drain_ = true;
    }
    cv_.notify_all();
}

void Connection::reader_loop() {
    // Until the client is identified it gets small frames only (no 8 MiB buffering for
    // anonymous connections); the full limit applies afterwards.
    ipc::FrameDecoder decoder(std::min(server_.config_.max_frame, server_.config_.max_unidentified_frame));
    std::vector<char> buffer(k_pipe_buffer);
    std::vector<std::string> frames;
    const auto handshake_deadline = std::chrono::steady_clock::now() + server_.config_.handshake_timeout;
    while (!closed_.load()) {
        std::optional<std::chrono::milliseconds> timeout;
        if (context() == nullptr) {
            // Unidentified clients get a deadline: holding connections without a word is a DoS.
            timeout = std::chrono::duration_cast<std::chrono::milliseconds>(handshake_deadline -
                                                                            std::chrono::steady_clock::now());
            if (timeout->count() <= 0) {
                log()->warn("connection {} (pid {}): no request within the handshake deadline", id_, client_pid_);
                break;
            }
        }
        auto n = ipc::overlapped_transfer(pipe_, stop_.get(), false, buffer.data(),
                                          static_cast<std::uint32_t>(buffer.size()), timeout);
        if (!n || *n == 0) {
            break;  // disconnected, cancelled, timed out or broken pipe
        }
        frames.clear();
        if (!decoder.feed(std::string_view(buffer.data(), *n), frames)) {
            // The stream cannot be resynchronized after a framing error.
            log()->warn("connection {}: framing violation, disconnecting", id_);
            break;
        }
        for (auto& frame : frames) {
            if (context() == nullptr) {
                auto ctx = server_.handler_.on_connect(pipe_);
                if (!ctx) {
                    log()->warn("connection {}: client rejected: {}", id_, ctx.error().message);
                    reject(frame, ipc::rpc_error::unauthorized, "client not authorized: " + ctx.error().message);
                    return;  // the writer delivers the rejection and closes
                }
                if (!server_.publish_context(*this, std::move(*ctx))) {
                    log()->warn("connection {}: too many connections for this user", id_);
                    reject(frame, ipc::rpc_error::busy, "too many connections for this user");
                    return;
                }
                decoder.set_max_frame(server_.config_.max_frame);
            }
            {
                std::unique_lock lock(mutex_);
                cv_.wait(lock, [&] {
                    return closed_.load() || inflight_ < server_.config_.max_inflight_per_connection;
                });
                if (closed_.load()) return;
                ++inflight_;
            }
            const auto bytes = frame.size();
            if (!server_.acquire_inbound(bytes, *this)) {
                request_done();
                return;
            }
            Lane lane = context_->may_call_privileged ? Lane::privileged : Lane::standard;
            try {
                lane = server_.handler_.lane_for(*context_, frame);
            } catch (...) {
            }
            server_.submit(lane, [self = shared_from_this(), payload = std::move(frame), bytes] {
                std::optional<std::string> response;
                try {
                    response = self->server_.handler_.on_message(*self, payload);
                } catch (const std::exception& ex) {
                    log()->error("connection {}: handler exception: {}", self->id_, ex.what());
                    response = ipc::serialize(ipc::make_error(std::monostate{}, ipc::rpc_error::internal_error,
                                                              "internal error"));
                } catch (...) {
                    response = ipc::serialize(ipc::make_error(std::monostate{}, ipc::rpc_error::internal_error,
                                                              "internal error"));
                }
                self->server_.release_inbound(bytes);
                if (response) (void)self->send(*response);
                self->request_done();
            });
        }
    }
    close();
}

// ======================================================================================
// PipeServer
// ======================================================================================

PipeServer::PipeServer(PipeServerConfig config, RequestHandler& handler)
    : config_(std::move(config)), handler_(handler) {
    stop_.create(wil::EventOptions::ManualReset);
    reap_.create(wil::EventOptions::None);
}

PipeServer::~PipeServer() {
    stop();
    if (security_descriptor_ != nullptr) {
        ::LocalFree(security_descriptor_);
    }
}

Result<HANDLE> PipeServer::create_instance(bool first) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = security_descriptor_;
    sa.bInheritHandle = FALSE;
    DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if (first) open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    HANDLE h = ::CreateNamedPipeW(config_.pipe_name.c_str(), open_mode,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                  PIPE_UNLIMITED_INSTANCES, k_pipe_buffer, k_pipe_buffer, 0, &sa);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD err = ::GetLastError();
        if (first && (err == ERROR_ACCESS_DENIED || err == ERROR_PIPE_BUSY)) {
            return fail(Errc::conflict, "pipe " + str::to_utf8(config_.pipe_name) +
                                            " already exists: another process owns the name (pipe squatting?)");
        }
        return fail_win32(err, "CreateNamedPipeW");
    }
    return h;
}

Status PipeServer::start() {
    if (running_.load()) return {};
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(config_.sddl.c_str(), SDDL_REVISION_1,
                                                                &security_descriptor_, nullptr)) {
        return fail_win32("ConvertStringSecurityDescriptorToSecurityDescriptorW");
    }
    UM_TRY_ASSIGN(HANDLE first, create_instance(true));
    ::ResetEvent(stop_.get());
    const std::size_t counts[k_lane_count] = {config_.workers_control, config_.workers_privileged,
                                              config_.workers_standard};
    for (std::size_t l = 0; l < k_lane_count; ++l) {
        auto& lane = lanes_[l];
        {
            std::scoped_lock lock(lane.mutex);
            lane.stopping = false;
        }
        for (std::size_t i = 0; i < std::max<std::size_t>(1, counts[l]); ++i) {
            lane.workers.emplace_back([this, l] { worker_loop(static_cast<Lane>(l)); });
        }
    }
    running_.store(true);
    acceptor_ = std::thread([this, first] {
        diag::prepare_thread_for_crash_reporting();
        accept_loop(first);
    });
    return {};
}

void PipeServer::stop() noexcept {
    if (!running_.exchange(false)) return;
    ::SetEvent(stop_.get());
    if (acceptor_.joinable()) acceptor_.join();
    {
        std::scoped_lock lock(connections_mutex_);
        for (auto& c : connections_) c->close();
    }
    inbound_cv_.notify_all();
    for (auto& lane : lanes_) {
        {
            std::scoped_lock lock(lane.mutex);
            lane.stopping = true;
        }
        lane.cv.notify_all();
    }
    for (auto& lane : lanes_) {
        for (auto& w : lane.workers) {
            if (w.joinable()) w.join();
        }
        lane.workers.clear();
    }
    reap(true);
}

bool PipeServer::admit(std::uint32_t client_pid, const std::wstring& client_sid) {
    std::scoped_lock lock(connections_mutex_);
    std::size_t pending = 0, pending_process = 0, pending_user = 0;
    for (const auto& c : connections_) {
        if (c->context() != nullptr || c->closed()) continue;
        ++pending;
        if (c->client_pid() == client_pid) ++pending_process;
        if (!client_sid.empty() && str::iequals(c->client_sid_hint(), client_sid)) ++pending_user;
    }
    return connections_.size() < config_.max_connections && pending < config_.max_pending_connections &&
           pending_process < config_.max_pending_per_process && pending_user < config_.max_pending_per_user;
}

bool PipeServer::publish_context(Connection& self, std::unique_ptr<ClientContext> ctx) {
    // Count and publish under one lock: concurrent identifications cannot both slip in.
    std::scoped_lock lock(connections_mutex_);
    if (!ctx->client.identity.local_system) {
        std::size_t same_user = 0;
        for (const auto& c : connections_) {
            if (c.get() == &self || c->closed()) continue;
            if (const auto* other = c->context();
                other != nullptr && str::iequals(other->client.identity.user_sid, ctx->client.identity.user_sid)) {
                ++same_user;
            }
        }
        if (same_user >= config_.max_connections_per_user) return false;
    }
    self.context_ = std::move(ctx);
    self.context_ptr_.store(self.context_.get(), std::memory_order_release);
    return true;
}

void PipeServer::accept_loop(HANDLE first_instance) {
    // Invariant: `instance` is always a live pipe instance owned by this server, so the name
    // never becomes free (a squatter could otherwise create it with its own DACL).
    HANDLE instance = first_instance;
    wil::unique_event connected;
    connected.create(wil::EventOptions::ManualReset);
    std::uint32_t consecutive_errors = 0;
    while (true) {
        OVERLAPPED ov{};
        ov.hEvent = connected.get();
        ::ResetEvent(connected.get());
        bool is_connected = false;
        if (!::ConnectNamedPipe(instance, &ov)) {
            const DWORD err = ::GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                is_connected = true;
            } else if (err != ERROR_IO_PENDING) {
                // ERROR_NO_DATA: the client connected and closed before we noticed. Reset the
                // same instance and listen again; never close the last one.
                ::DisconnectNamedPipe(instance);
                if (++consecutive_errors > 3) {
                    if (consecutive_errors == 4) log()->warn("ConnectNamedPipe keeps failing: {}", win32_message(err));
                    if (::WaitForSingleObject(stop_.get(), 100) == WAIT_OBJECT_0) break;
                }
                continue;
            }
        }
        while (!is_connected) {
            HANDLE handles[3] = {connected.get(), stop_.get(), reap_.get()};
            const DWORD w = ::WaitForMultipleObjects(3, handles, FALSE, 5000);
            if (w == WAIT_OBJECT_0 + 1) {
                ::CancelIoEx(instance, &ov);
                DWORD ignored = 0;
                ::GetOverlappedResult(instance, &ov, &ignored, TRUE);
                ::CloseHandle(instance);
                return;
            }
            if (w == WAIT_OBJECT_0) {
                DWORD ignored = 0;
                is_connected = ::GetOverlappedResult(instance, &ov, &ignored, FALSE) != FALSE;
                if (!is_connected) break;  // client vanished before the connect completed
            } else {
                reap(false);
            }
        }
        if (!is_connected) {
            ::DisconnectNamedPipe(instance);
            continue;  // reuse the same instance
        }
        consecutive_errors = 0;
        reap(false);  // finished connections must not count against the limits below
        ULONG client_pid = 0;
        ::GetNamedPipeClientProcessId(instance, &client_pid);
        const auto client_sid = process_user_sid(client_pid);
        if (!admit(client_pid, client_sid)) {
            log()->warn("refusing a connection from pid {}: connection limits reached", client_pid);
            ::DisconnectNamedPipe(instance);
            continue;
        }
        // Hand this instance to the connection only once a replacement listens.
        auto next = create_instance(false);
        if (!next) {
            log()->error("cannot create a pipe instance ({}); refusing the client", next.error().message);
            ::DisconnectNamedPipe(instance);
            if (::WaitForSingleObject(stop_.get(), 1000) == WAIT_OBJECT_0) break;
            continue;
        }
        auto conn = std::make_shared<Connection>(*this, instance, next_id_.fetch_add(1), client_pid, client_sid);
        {
            std::scoped_lock lock(connections_mutex_);
            connections_.push_back(conn);
        }
        conn->start();
        instance = *next;
    }
    ::CloseHandle(instance);
}

void PipeServer::reap(bool all) {
    std::vector<std::shared_ptr<Connection>> dead;
    {
        std::scoped_lock lock(connections_mutex_);
        auto it = std::stable_partition(connections_.begin(), connections_.end(),
                                        [&](const auto& c) { return !(all || c->finished()); });
        dead.assign(std::make_move_iterator(it), std::make_move_iterator(connections_.end()));
        connections_.erase(it, connections_.end());
    }
    for (auto& c : dead) {
        c->close();
        c->join();
        if (c->context()) {
            handler_.on_disconnect(*c);
        }
    }
}

void PipeServer::broadcast(const std::function<bool(const ClientContext&)>& filter, std::string_view payload) {
    std::vector<std::shared_ptr<Connection>> targets;
    {
        std::scoped_lock lock(connections_mutex_);
        targets = connections_;
    }
    for (auto& c : targets) {
        const auto* ctx = c->context();
        if (ctx != nullptr && !c->closed() && filter(*ctx)) {
            (void)c->send(payload);
        }
    }
}

std::size_t PipeServer::connection_count() const {
    std::scoped_lock lock(connections_mutex_);
    return connections_.size();
}

bool PipeServer::acquire_inbound(std::size_t bytes, const Connection& c) {
    std::unique_lock lock(inbound_mutex_);
    inbound_cv_.wait(lock, [&] {
        return c.closed() || !running_.load() || inbound_bytes_ == 0 || inbound_bytes_ + bytes <= config_.max_inbound_bytes;
    });
    if (c.closed() || !running_.load()) return false;
    inbound_bytes_ += bytes;
    return true;
}

void PipeServer::release_inbound(std::size_t bytes) {
    {
        std::scoped_lock lock(inbound_mutex_);
        inbound_bytes_ -= std::min(bytes, inbound_bytes_);
    }
    inbound_cv_.notify_all();
}

void PipeServer::submit(Lane lane, std::function<void()> job) {
    auto& q = lanes_[static_cast<std::size_t>(lane)];
    {
        std::scoped_lock lock(q.mutex);
        if (q.stopping) return;
        q.jobs.push_back(std::move(job));
    }
    q.cv.notify_one();
}

void PipeServer::worker_loop(Lane lane) {
    diag::prepare_thread_for_crash_reporting();
    auto& q = lanes_[static_cast<std::size_t>(lane)];
    while (true) {
        std::function<void()> job;
        {
            std::unique_lock lock(q.mutex);
            q.cv.wait(lock, [&] { return q.stopping || !q.jobs.empty(); });
            if (q.stopping) {
                q.jobs.clear();
                return;
            }
            job = std::move(q.jobs.front());
            q.jobs.pop_front();
        }
        try {
            job();
        } catch (...) {
            log()->error("worker: unexpected exception");
        }
    }
}

}  // namespace unmark::service
