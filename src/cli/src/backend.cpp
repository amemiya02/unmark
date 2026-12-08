#include "backend.hpp"

#include <windows.h>

#include <wil/resource.h>

#include <atomic>
#include <thread>

#include "service_core.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/ipc/pipe_client.hpp"

namespace unmark::cli {

std::optional<Notification> Backend::next_notification(std::chrono::milliseconds wait) {
    std::unique_lock lock(mutex_);
    if (!cv_.wait_for(lock, wait, [&] { return !queue_.empty(); })) return std::nullopt;
    auto n = std::move(queue_.front());
    queue_.pop_front();
    return n;
}

void Backend::enqueue(Notification n) {
    {
        std::scoped_lock lock(mutex_);
        if (queue_.size() > 10000) queue_.pop_front();  // a consumer that never reads loses old progress
        queue_.push_back(std::move(n));
    }
    cv_.notify_one();
}

// ---- service over the pipe -------------------------------------------------------------------

namespace {

class PipeBackend final : public Backend {
public:
    Status open(const PipeBackendOptions& o) {
        ipc::ClientOptions co;
        co.pipe_name = o.pipe_name;
        co.connect_timeout = o.connect_timeout;
        if (!o.verify_server) {
            co.verification.require_registered_service = false;
            co.verification.image_file_name.clear();
            co.verification.require_local_system = false;
        }
        co.on_notification = [this](const std::string& method, const ipc::Json& params) {
            enqueue({method, params});
        };
        UM_TRY_ASSIGN(client_, ipc::PipeClient::connect(std::move(co)));
        name_ = o.pipe_name;
        return {};
    }
    Result<ipc::Json> call(const std::string& method, ipc::Json params, std::chrono::milliseconds timeout) override {
        return client_->call(method, std::move(params), timeout);
    }
    std::string describe() const override { return "service (" + str::to_utf8(name_) + ")"; }

private:
    std::unique_ptr<ipc::PipeClient> client_;
    std::wstring name_;
};

// ---- in-process engine -----------------------------------------------------------------------

class LocalBackend final : public Backend, public service::EventSink {
public:
    ~LocalBackend() override {
        stop_.store(true);
        if (ticker_.joinable()) ticker_.join();
        if (core_) {
            core_->set_event_sink(nullptr);
            core_->shutdown();
        }
    }

    Status open(const std::filesystem::path& state_dir) {
        service::CoreConfig cfg;
        cfg.state_dir = state_dir;
        const bool elevated = security::is_process_elevated() || security::is_local_system();
        cfg.restrict_acl = elevated;  // a standard user could not apply the admin-only DACL
        cfg.key_scope = crypto::DpapiScope::current_user;
        cfg.service_version = UNMARK_VERSION_STRING;
        cfg.audit_anchor_key = L"HKCU\\Software\\Unmark\\LocalState";
        UM_TRY_ASSIGN(core_, service::ServiceCore::open(std::move(cfg)));
        core_->set_event_sink(this);

        // This process is the client: identify it the same way the pipe server would.
        auto& id = ctx_.client.identity;
        id.pid = ::GetCurrentProcessId();
        UM_TRY_ASSIGN(id.user_sid, security::current_user_sid());
        id.local_system = security::is_local_system();
        id.elevated = security::is_process_elevated();
        HANDLE primary = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &primary)) {
            return fail_win32("OpenProcessToken");
        }
        wil::unique_handle primary_token(primary);
        HANDLE impersonation = nullptr;
        if (!::DuplicateTokenEx(primary, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityIdentification,
                                TokenImpersonation, &impersonation)) {
            return fail_win32("DuplicateTokenEx");
        }
        ctx_.client.token.reset(impersonation);
        id.admin_capable = security::token_is_admin_capable(primary).value_or(false);
        std::wstring image(32768, L'\0');
        image.resize(::GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
        id.image_path = std::move(image);
        core_->authorize(ctx_);
        ctx_.topics = {"tracking", "uninstall"};
        state_dir_ = state_dir;
        ticker_ = std::thread([this] {
            while (!stop_.load()) {
                ::Sleep(500);
                core_->tick();
            }
        });
        return {};
    }

    Result<ipc::Json> call(const std::string& method, ipc::Json params, std::chrono::milliseconds) override {
        ipc::Request req = ipc::make_request(std::int64_t{1}, method, std::move(params));
        auto resp = core_->handle(req, ctx_);
        if (resp.error) {
            Errc code = ipc::errc_from_rpc(resp.error->code);
            if (resp.error->data && resp.error->data->is_object()) {
                const auto name = resp.error->data->value("errc", std::string{});
                for (auto v = static_cast<std::uint16_t>(Errc::win32); v <= static_cast<std::uint16_t>(Errc::internal); ++v) {
                    if (to_string(static_cast<Errc>(v)) == name) code = static_cast<Errc>(v);
                }
            }
            return fail(code, resp.error->message);
        }
        return resp.result.value_or(ipc::Json());
    }

    std::string describe() const override { return "local engine (" + str::to_utf8(state_dir_.wstring()) + ")"; }

    void publish(std::string_view, const std::wstring&, std::string payload) override {
        auto msg = ipc::parse_message(payload);
        if (!msg) return;
        for (auto& r : msg->requests) enqueue({r.method, r.params});
    }

private:
    std::unique_ptr<service::ServiceCore> core_;
    service::ClientContext ctx_;
    std::filesystem::path state_dir_;
    std::atomic<bool> stop_{false};
    std::thread ticker_;
};

}  // namespace

Result<std::unique_ptr<Backend>> connect_pipe(const PipeBackendOptions& options) {
    auto b = std::make_unique<PipeBackend>();
    UM_TRY(b->open(options));
    return std::unique_ptr<Backend>(std::move(b));
}

Result<std::unique_ptr<Backend>> open_local(const std::filesystem::path& state_dir) {
    auto b = std::make_unique<LocalBackend>();
    UM_TRY(b->open(state_dir));
    return std::unique_ptr<Backend>(std::move(b));
}

}  // namespace unmark::cli
