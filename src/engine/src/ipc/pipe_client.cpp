#include "unmark/ipc/pipe_client.hpp"

#include <windows.h>

#include <wil/resource.h>

#include <format>
#include <vector>

#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/ipc/framing.hpp"

namespace unmark::ipc {

Errc errc_from_rpc(int code) noexcept {
    switch (code) {
        case rpc_error::parse_error:
        case rpc_error::invalid_request: return Errc::protocol;
        case rpc_error::method_not_found: return Errc::unsupported;
        case rpc_error::invalid_params: return Errc::invalid_argument;
        case rpc_error::internal_error: return Errc::internal;
        case rpc_error::unauthorized: return Errc::access_denied;
        case rpc_error::not_found: return Errc::not_found;
        case rpc_error::conflict: return Errc::conflict;
        case rpc_error::precondition_failed: return Errc::precondition_failed;
        case rpc_error::cancelled: return Errc::cancelled;
        case rpc_error::requires_confirmation: return Errc::requires_confirmation;
        case rpc_error::unsupported: return Errc::unsupported;
        case rpc_error::busy: return Errc::busy;
        case rpc_error::integrity_violation: return Errc::integrity_violation;
        case rpc_error::timeout: return Errc::timeout;
        default: return Errc::internal;
    }
}

Result<std::uint32_t> overlapped_transfer(void* pipe, void* stop_event, bool write, void* buffer,
                                          std::uint32_t length, std::optional<std::chrono::milliseconds> timeout) {
    wil::unique_event done;
    if (!done.try_create(wil::EventOptions::ManualReset, nullptr)) {
        return fail_win32("CreateEvent");
    }
    OVERLAPPED ov{};
    ov.hEvent = done.get();
    const BOOL ok = write ? ::WriteFile(pipe, buffer, length, nullptr, &ov) : ::ReadFile(pipe, buffer, length, nullptr, &ov);
    if (!ok) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_IO_PENDING) {
            return fail_win32(err, write ? "WriteFile(pipe)" : "ReadFile(pipe)");
        }
        HANDLE handles[2] = {done.get(), stop_event};
        const DWORD count = stop_event != nullptr ? 2 : 1;
        const DWORD wait_ms = timeout ? static_cast<DWORD>(std::max<long long>(0, timeout->count())) : INFINITE;
        const DWORD w = ::WaitForMultipleObjects(count, handles, FALSE, wait_ms);
        if (w != WAIT_OBJECT_0) {
            ::CancelIoEx(pipe, &ov);
            DWORD ignored = 0;
            ::GetOverlappedResult(pipe, &ov, &ignored, TRUE);  // the OVERLAPPED must outlive the I/O
            if (w == WAIT_TIMEOUT) return fail(Errc::timeout, "pipe I/O timed out");
            return fail(Errc::cancelled, "pipe I/O cancelled");
        }
    }
    DWORD n = 0;
    if (!::GetOverlappedResult(pipe, &ov, &n, FALSE)) {
        return fail_win32(write ? "WriteFile(pipe)" : "ReadFile(pipe)");
    }
    return static_cast<std::uint32_t>(n);
}

Status write_all(void* pipe, void* stop_event, std::string_view data) {
    std::size_t off = 0;
    while (off < data.size()) {
        const auto chunk = static_cast<std::uint32_t>(std::min<std::size_t>(data.size() - off, 1u << 20));
        UM_TRY_ASSIGN(const auto n, overlapped_transfer(pipe, stop_event, true, const_cast<char*>(data.data() + off), chunk));
        if (n == 0) {
            return fail(Errc::protocol, "pipe write made no progress");
        }
        off += n;
    }
    return {};
}

Result<ServerIdentity> pipe_server_identity(void* pipe) {
    ServerIdentity id;
    ULONG pid = 0;
    if (!::GetNamedPipeServerProcessId(pipe, &pid)) {
        return fail_win32("GetNamedPipeServerProcessId");
    }
    id.pid = pid;
    wil::unique_handle process(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) {
        return fail_win32(std::format("OpenProcess({})", pid));
    }
    std::wstring image(32768, L'\0');
    DWORD size = static_cast<DWORD>(image.size());
    if (!::QueryFullProcessImageNameW(process.get(), 0, image.data(), &size)) {
        return fail_win32("QueryFullProcessImageNameW");
    }
    image.resize(size);
    id.image_path = std::move(image);
    wil::unique_handle token;
    if (::OpenProcessToken(process.get(), TOKEN_QUERY, &token)) {
        if (auto sid = security::token_user_sid(token.get())) {
            id.user_sid = std::move(*sid);
        }
    }
    return id;
}

namespace {

Result<std::uint32_t> registered_service_pid(const std::wstring& name) {
    wil::unique_schandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) {
        return fail_win32("OpenSCManagerW");
    }
    wil::unique_schandle svc(::OpenServiceW(scm.get(), name.c_str(), SERVICE_QUERY_STATUS));
    if (!svc) {
        return fail_win32("OpenServiceW(" + str::to_utf8(name) + ")");
    }
    SERVICE_STATUS_PROCESS status{};
    DWORD needed = 0;
    if (!::QueryServiceStatusEx(svc.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status),
                                &needed)) {
        return fail_win32("QueryServiceStatusEx");
    }
    if (status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0) {
        return fail(Errc::precondition_failed, "the Unmark service is not running");
    }
    return static_cast<std::uint32_t>(status.dwProcessId);
}

// The account the service is configured to run as ("LocalSystem"); readable by standard
// users, unlike the token of a SYSTEM process.
Result<std::wstring> registered_service_account(const std::wstring& name) {
    wil::unique_schandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return fail_win32("OpenSCManagerW");
    wil::unique_schandle svc(::OpenServiceW(scm.get(), name.c_str(), SERVICE_QUERY_CONFIG));
    if (!svc) return fail_win32("OpenServiceW(" + str::to_utf8(name) + ")");
    DWORD needed = 0;
    ::QueryServiceConfigW(svc.get(), nullptr, 0, &needed);
    if (needed == 0 || needed > 64 * 1024) return fail_win32("QueryServiceConfigW");
    std::vector<std::byte> buf(needed);
    auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
    if (!::QueryServiceConfigW(svc.get(), cfg, needed, &needed)) return fail_win32("QueryServiceConfigW");
    return std::wstring(cfg->lpServiceStartName != nullptr ? cfg->lpServiceStartName : L"");
}

}  // namespace

Status verify_server(void* pipe, const ServerVerification& policy) {
    UM_TRY_ASSIGN(const auto id, pipe_server_identity(pipe));
    if (policy.expected_pid && *policy.expected_pid != id.pid) {
        return fail(Errc::integrity_violation,
                    std::format("pipe server is process {} but {} was expected", id.pid, *policy.expected_pid));
    }
    if (!policy.image_file_name.empty() &&
        !str::iequals(path::filename(path::normalize(id.image_path)), policy.image_file_name)) {
        return fail(Errc::integrity_violation,
                    "pipe server image is not " + str::to_utf8(policy.image_file_name) + ": " + str::to_utf8(id.image_path));
    }
    if (policy.require_registered_service) {
        UM_TRY_ASSIGN(const auto service_pid, registered_service_pid(policy.service_name));
        if (service_pid != id.pid) {
            return fail(Errc::integrity_violation,
                        std::format("pipe server (pid {}) is not the registered service (pid {})", id.pid, service_pid));
        }
    }
    if (policy.require_local_system) {
        if (id.user_sid) {
            if (*id.user_sid != L"S-1-5-18") {
                return fail(Errc::integrity_violation, "pipe server does not run as LocalSystem");
            }
        } else if (policy.require_registered_service) {
            // Token not readable (standard user): the SCM configuration decides.
            UM_TRY_ASSIGN(const auto account, registered_service_account(policy.service_name));
            if (!str::iequals(account, L"LocalSystem") && !str::iequals(account, L".\\LocalSystem") &&
                !str::iequals(account, L"NT AUTHORITY\\SYSTEM")) {
                return fail(Errc::integrity_violation, "the Unmark service is not configured to run as LocalSystem");
            }
        }
    }
    return {};
}

Result<std::unique_ptr<PipeClient>> PipeClient::connect(ClientOptions options) {
    if (options.pipe_name.empty()) {
        return fail(Errc::invalid_argument, "pipe name is required");
    }
    std::unique_ptr<PipeClient> c(new PipeClient());
    c->options_ = std::move(options);
    const auto deadline = std::chrono::steady_clock::now() + c->options_.connect_timeout;
    HANDLE h = INVALID_HANDLE_VALUE;
    while (true) {
        // SECURITY_IDENTIFICATION: the service may identify the caller but never act as it.
        h = ::CreateFileW(c->options_.pipe_name.c_str(), k_client_pipe_access, 0, nullptr, OPEN_EXISTING,
                          FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        const DWORD err = ::GetLastError();
        const auto now = std::chrono::steady_clock::now();
        if ((err != ERROR_PIPE_BUSY && err != ERROR_FILE_NOT_FOUND) || now >= deadline) {
            return fail_win32(err, "connect " + str::to_utf8(c->options_.pipe_name));
        }
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (err == ERROR_PIPE_BUSY) {
            ::WaitNamedPipeW(c->options_.pipe_name.c_str(), static_cast<DWORD>(std::min<long long>(left, 1000)));
        } else {
            ::Sleep(static_cast<DWORD>(std::min<long long>(left, 100)));
        }
    }
    c->pipe_ = h;
    c->stop_ = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (c->stop_ == nullptr) {
        return fail_win32("CreateEvent");
    }
    UM_TRY(verify_server(c->pipe_, c->options_.verification));
    UM_TRY_ASSIGN(c->server_, pipe_server_identity(c->pipe_));
    c->reader_ = std::thread([p = c.get()] { p->reader_loop(); });
    return c;
}

PipeClient::~PipeClient() {
    close();
    if (reader_.joinable()) reader_.join();
    if (pipe_ != nullptr) ::CloseHandle(pipe_);
    if (stop_ != nullptr) ::CloseHandle(stop_);
}

void PipeClient::close() noexcept {
    if (closed_.exchange(true)) return;
    if (stop_ != nullptr) ::SetEvent(stop_);
    fail_all(Error::make(Errc::cancelled, "connection closed"));
}

void PipeClient::fail_all(const Error& e) {
    std::scoped_lock lock(mutex_);
    for (auto& [id, p] : pending_) {
        if (!p->done) {
            p->error = e;
            p->done = true;
        }
    }
    if (raw_waiter_ && !raw_waiter_->done) {
        raw_waiter_->error = e;
        raw_waiter_->done = true;
    }
    cv_.notify_all();
}

void PipeClient::reader_loop() {
    FrameDecoder decoder(options_.max_frame);
    std::vector<char> buf(64 * 1024);
    std::vector<std::string> frames;
    while (!closed_.load()) {
        auto n = overlapped_transfer(pipe_, stop_, false, buf.data(), static_cast<std::uint32_t>(buf.size()));
        if (!n || *n == 0) {
            closed_.store(true);
            fail_all(n ? Error::make(Errc::protocol, "server closed the connection") : n.error());
            return;
        }
        frames.clear();
        if (!decoder.feed(std::string_view(buf.data(), *n), frames)) {
            closed_.store(true);
            fail_all(Error::make(Errc::protocol, "malformed frame from server"));
            return;
        }
        for (auto& frame : frames) {
            auto msg = parse_message(frame);
            if (!msg) continue;
            for (const auto& req : msg->requests) {
                if (req.is_notification && options_.on_notification) {
                    try {
                        options_.on_notification(req.method, req.params);
                    } catch (...) {
                    }
                }
            }
            std::scoped_lock lock(mutex_);
            bool matched = false;
            for (auto& resp : msg->responses) {
                if (const auto* id = std::get_if<std::int64_t>(&resp.id)) {
                    if (auto it = pending_.find(*id); it != pending_.end()) {
                        it->second->response = std::move(resp);
                        it->second->done = true;
                        matched = true;
                    }
                }
            }
            const bool is_response = !msg->responses.empty() || !msg->errors.empty() || msg->is_batch;
            if (!matched && is_response && raw_waiter_ && !raw_waiter_->done) {
                raw_waiter_->raw = frame;
                raw_waiter_->done = true;
            } else if (!matched) {
                // An error the server could not attribute (id null: unparseable request,
                // client rejected at connect) concerns every outstanding call.
                for (const auto& resp : msg->responses) {
                    if (!std::holds_alternative<std::monostate>(resp.id) || !resp.error) continue;
                    auto e = Error::make(errc_from_rpc(resp.error->code), resp.error->message);
                    e.where = std::format("rpc {}", resp.error->code);
                    for (auto& [pid, p] : pending_) {
                        if (!p->done) {
                            p->error = e;
                            p->done = true;
                        }
                    }
                }
            }
            cv_.notify_all();
        }
    }
}

Result<Json> PipeClient::call(std::string method, Json params, std::optional<std::chrono::milliseconds> timeout) {
    if (closed_.load()) {
        return fail(Errc::cancelled, "connection closed");
    }
    auto pending = std::make_shared<Pending>();
    std::int64_t id = 0;
    {
        std::scoped_lock lock(mutex_);
        id = next_id_++;
        pending_[id] = pending;
    }
    auto cleanup = wil::scope_exit([&] {
        std::scoped_lock lock(mutex_);
        pending_.erase(id);
    });
    UM_TRY_ASSIGN(const auto frame, encode_frame(serialize(make_request(id, std::move(method), std::move(params))),
                                                 options_.max_frame));
    {
        std::scoped_lock lock(write_mutex_);
        if (auto st = write_all(pipe_, stop_, frame); !st) {
            close();  // a partial frame would desynchronize the stream: never reuse it
            return std::unexpected(st.error());
        }
    }
    std::unique_lock lock(mutex_);
    if (!cv_.wait_for(lock, timeout.value_or(options_.call_timeout), [&] { return pending->done; })) {
        return fail(Errc::timeout, "no response from the service");
    }
    if (pending->error) {
        return std::unexpected(*pending->error);
    }
    auto& resp = *pending->response;
    if (resp.error) {
        Errc code = errc_from_rpc(resp.error->code);
        // The service reports its precise error category in data.errc.
        if (resp.error->data && resp.error->data->is_object()) {
            const auto name = resp.error->data->value("errc", std::string{});
            for (auto v = static_cast<std::uint16_t>(Errc::win32); v <= static_cast<std::uint16_t>(Errc::internal); ++v) {
                if (to_string(static_cast<Errc>(v)) == name) {
                    code = static_cast<Errc>(v);
                    break;
                }
            }
        }
        auto e = Error::make(code, resp.error->message);
        e.where = std::format("rpc {}", resp.error->code);
        return std::unexpected(std::move(e));
    }
    return resp.result.value_or(Json());
}

Status PipeClient::send_raw(std::string_view framed_bytes) {
    std::scoped_lock lock(write_mutex_);
    return write_all(pipe_, stop_, framed_bytes);
}

Result<std::string> PipeClient::call_raw(std::string_view payload, std::chrono::milliseconds timeout) {
    auto waiter = std::make_shared<Pending>();
    {
        std::scoped_lock lock(mutex_);
        raw_waiter_ = waiter;
    }
    UM_TRY_ASSIGN(const auto frame, encode_frame(payload, options_.max_frame));
    UM_TRY(send_raw(frame));
    std::unique_lock lock(mutex_);
    if (!cv_.wait_for(lock, timeout, [&] { return waiter->done; })) {
        raw_waiter_.reset();
        return fail(Errc::timeout, "no response");
    }
    raw_waiter_.reset();
    if (waiter->error) return std::unexpected(*waiter->error);
    return waiter->raw;
}

}  // namespace unmark::ipc
