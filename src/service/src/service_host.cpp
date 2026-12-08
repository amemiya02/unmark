#include "service_host.hpp"

#include <windows.h>
#include <shlobj.h>

#include <wil/resource.h>

#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/diag/crash_handler.hpp"
#include "unmark/diag/logging.hpp"
#include "unmark/ipc/protocol.hpp"

namespace unmark::service {

namespace {

std::shared_ptr<spdlog::logger> log() {
    static auto l = diag::logger("service");
    return l;
}

std::optional<std::wstring> policy_string(const wchar_t* name) {
    wchar_t buf[256]{};
    DWORD size = sizeof(buf);
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, k_policy_key, name, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, buf,
                       &size) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    return std::wstring(buf);
}

std::optional<DWORD> policy_dword(const wchar_t* name) {
    DWORD v = 0;
    DWORD size = sizeof(v);
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, k_policy_key, name, RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &v,
                       &size) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    return v;
}

std::vector<std::wstring> policy_multi_sz(const wchar_t* name) {
    DWORD size = 0;
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, k_policy_key, name, RRF_RT_REG_MULTI_SZ | RRF_SUBKEY_WOW6464KEY, nullptr,
                       nullptr, &size) != ERROR_SUCCESS ||
        size == 0 || size > 64 * 1024) {
        return {};
    }
    std::wstring buf(size / sizeof(wchar_t) + 1, L'\0');
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, k_policy_key, name, RRF_RT_REG_MULTI_SZ | RRF_SUBKEY_WOW6464KEY, nullptr,
                       buf.data(), &size) != ERROR_SUCCESS) {
        return {};
    }
    buf.resize(size / sizeof(wchar_t));
    std::vector<std::wstring> out;
    for (auto& s : str::split_multi_sz(buf)) {
        if (path::is_absolute(s)) out.push_back(path::normalize(s));
    }
    return out;
}

std::wstring own_image_path() {
    std::wstring buf(32768, L'\0');
    const DWORD n = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(n);
    return buf;
}

}  // namespace

std::filesystem::path default_state_directory() {
    PWSTR program_data = nullptr;
    std::filesystem::path out = L"C:\\ProgramData";
    if (SUCCEEDED(::SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &program_data))) {
        out = program_data;
    }
    ::CoTaskMemFree(program_data);
    return out / L"Unmark";
}

Result<HostConfig> production_config() {
    HostConfig c;
    c.core.state_dir = default_state_directory();
    c.core.restrict_acl = true;
    c.core.key_scope = crypto::DpapiScope::current_user;  // LocalSystem
    c.core.audit_anchor_key = k_state_key;
    c.core.service_version = UNMARK_VERSION_STRING;
    if (const auto days = policy_dword(L"RetentionDays"); days && *days >= 14 && *days <= 30) {
        c.core.retention_days = static_cast<int>(*days);
    }
    if (const auto p = policy_string(L"PrivilegedClients"); p && str::iequals(*p, L"elevated")) {
        c.core.privileged_policy = PrivilegePolicy::elevated;
    }

    c.pipe.pipe_name = ipc::k_pipe_name;
    c.pipe.sddl = service_pipe_sddl_for(security::current_user_sid().value_or(L""));

    const auto self = own_image_path();
    const auto own_signature = verify_authenticode(self);
#if defined(UNMARK_ALLOW_UNSIGNED_CLIENTS)
    // Development build: signature enforcement is opt-in through policy.
    c.clients.require_signature = policy_dword(L"RequireSignedClients").value_or(0) != 0;
#else
    c.clients.require_signature = true;
#endif
    c.clients.expected_signer_sha256 = own_signature.trusted ? own_signature.signer_sha256 : std::string{};
    c.clients.trusted_directories.push_back(std::wstring(path::parent(path::normalize(self))));
    for (auto& d : policy_multi_sz(L"TrustedClientDirectories")) c.clients.trusted_directories.push_back(std::move(d));
    if (c.clients.require_signature && c.clients.expected_signer_sha256.empty()) {
        log()->critical("the service binary is not validly signed ({}); clients cannot be authenticated",
                        own_signature.status);
    }
    return c;
}

Result<std::unique_ptr<ServiceHost>> ServiceHost::start(HostConfig config) {
    std::unique_ptr<ServiceHost> host(new ServiceHost(std::move(config)));
    host->stop_.create(wil::EventOptions::ManualReset);
    UM_TRY_ASSIGN(host->core_, ServiceCore::open(host->config_.core));
    host->core_->set_event_sink(host.get());
    host->server_ = std::make_unique<PipeServer>(host->config_.pipe, *host);
    UM_TRY(host->server_->start());
    host->ticker_ = std::thread([h = host.get()] {
        diag::prepare_thread_for_crash_reporting();
        while (::WaitForSingleObject(h->stop_.get(), static_cast<DWORD>(h->config_.tick_interval.count())) == WAIT_TIMEOUT) {
            try {
                h->core_->tick();
            } catch (...) {
                log()->error("maintenance tick: unexpected exception");
            }
        }
    });
    diag::log_event(*log(), spdlog::level::info, "service.started",
                    {{"pipe", str::to_utf8(host->config_.pipe.pipe_name)},
                     {"signedClientsRequired", host->config_.clients.require_signature},
                     {"auditChainValid", host->core_->audit_chain_valid()}});
    return host;
}

ServiceHost::~ServiceHost() { stop(); }

void ServiceHost::stop() noexcept {
    if (stopped_.exchange(true)) return;
    if (stop_) ::SetEvent(stop_.get());
    if (ticker_.joinable()) ticker_.join();
    // Cancel long-running work first so that workers blocked in it can finish.
    if (core_) {
        core_->set_event_sink(nullptr);
        core_->shutdown();
    }
    if (server_) server_->stop();
    diag::log_event(*log(), spdlog::level::info, "service.stopped");
}

Result<std::unique_ptr<ClientContext>> ServiceHost::on_connect(HANDLE pipe) {
    UM_TRY_ASSIGN(auto verified, identify_pipe_client(pipe));
    auto& id = verified.identity;
    Status st;
    if (config_.clients.require_signature && !id.local_system) {
        // Location first: the image is only opened when it lives in a trusted local directory.
        st = check_client_location(id, config_.clients);
        if (st) {
            verify_client_signature(id);
            st = authorize_client(id, config_.clients);
        }
    } else {
        st = authorize_client(id, config_.clients);
    }
    if (!st) {
        diag::log_event(*log(), spdlog::level::warn, "client.rejected",
                        {{"pid", id.pid},
                         {"image", str::to_utf8(id.image_path)},
                         {"user", str::to_utf8(id.user_sid)},
                         {"reason", st.error().message}});
        return std::unexpected(st.error());
    }
    auto ctx = std::make_unique<ClientContext>();
    ctx->client = std::move(verified);
    core_->authorize(*ctx);
    diag::log_event(*log(), spdlog::level::info, "client.connected",
                    {{"pid", ctx->client.identity.pid},
                     {"image", str::to_utf8(ctx->client.identity.image_path)},
                     {"user", str::to_utf8(ctx->client.identity.user_sid)},
                     {"signed", ctx->client.identity.signature.trusted},
                     {"privileged", ctx->may_call_privileged}});
    return ctx;
}

std::optional<std::string> ServiceHost::on_message(Connection& connection, std::string_view payload) {
    auto* ctx = connection.context();
    if (ctx == nullptr) return std::nullopt;
    return core_->handle_payload(payload, *ctx);
}

Lane ServiceHost::lane_for(const ClientContext& client, std::string_view payload) {
    // Answers to prompts, cancellation and status must never queue behind long operations.
    // Only administrators' clients use the control lane: standard users cannot crowd it.
    if (client.may_call_privileged && payload.size() < 16 * 1024) {
        if (auto msg = ipc::parse_message(payload, 1); msg && !msg->is_batch && msg->requests.size() == 1) {
            const auto& m = msg->requests.front().method;
            namespace mm = ipc::method;
            if (m == mm::uninstall_respond || m == mm::uninstall_cancel || m == mm::uninstall_status ||
                m == mm::system_ping || m == mm::system_status || m == mm::events_subscribe) {
                return Lane::control;
            }
        }
    }
    return client.may_call_privileged ? Lane::privileged : Lane::standard;
}

void ServiceHost::on_disconnect(Connection& connection) noexcept {
    if (const auto* ctx = connection.context()) {
        log()->debug("client {} disconnected", ctx->client.identity.pid);
    }
}

void ServiceHost::publish(std::string_view topic, const std::wstring& owner_sid, std::string payload) {
    if (!server_) return;
    server_->broadcast(
        [&](const ClientContext& c) {
            return c.subscribed(topic) &&
                   (c.sees_all_users || str::iequals(c.client.identity.user_sid, owner_sid));
        },
        payload);
}

}  // namespace unmark::service
