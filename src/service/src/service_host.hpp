#pragma once
// Wires the hardened pipe server to the ServiceCore, decides per-connection rights,
// delivers notifications and runs the maintenance timer. Used by the SCM service, the
// --console mode and the in-process IPC tests.

#include <atomic>
#include <filesystem>
#include <memory>
#include <thread>

#include "client_identity.hpp"
#include "pipe_server.hpp"
#include "service_core.hpp"

namespace unmark::service {

inline constexpr wchar_t k_service_name[] = L"UnmarkSvc";
inline constexpr wchar_t k_service_display_name[] = L"Unmark Installation Tracker";
inline constexpr wchar_t k_policy_key[] = L"SOFTWARE\\Unmark\\Policy";      // HKLM
inline constexpr wchar_t k_state_key[] = L"HKLM\\SOFTWARE\\Unmark\\State";  // audit anchor

struct HostConfig {
    CoreConfig core;
    PipeServerConfig pipe;
    ClientPolicy clients;
    std::chrono::milliseconds tick_interval{1000};
};

// Production configuration: %ProgramData%\Unmark, the well-known pipe, HKLM policy
// (PrivilegedClients = "administrators" | "elevated", RetentionDays = 14..30,
// TrustedClientDirectories = REG_MULTI_SZ), the service's own signer as the only trusted
// client signer and the service directory as trusted client location.
[[nodiscard]] Result<HostConfig> production_config();
[[nodiscard]] std::filesystem::path default_state_directory();

class ServiceHost final : public RequestHandler, public EventSink {
public:
    [[nodiscard]] static Result<std::unique_ptr<ServiceHost>> start(HostConfig config);
    ~ServiceHost() override;
    ServiceHost(const ServiceHost&) = delete;
    ServiceHost& operator=(const ServiceHost&) = delete;

    void stop() noexcept;
    [[nodiscard]] ServiceCore& core() noexcept { return *core_; }
    [[nodiscard]] PipeServer& server() noexcept { return *server_; }

    // RequestHandler
    [[nodiscard]] Result<std::unique_ptr<ClientContext>> on_connect(HANDLE pipe) override;
    [[nodiscard]] std::optional<std::string> on_message(Connection& connection, std::string_view payload) override;
    void on_disconnect(Connection& connection) noexcept override;
    [[nodiscard]] Lane lane_for(const ClientContext& client, std::string_view payload) override;

    // EventSink
    void publish(std::string_view topic, const std::wstring& owner_sid, std::string payload) override;

private:
    explicit ServiceHost(HostConfig config) : config_(std::move(config)) {}

    HostConfig config_;
    std::unique_ptr<ServiceCore> core_;
    std::unique_ptr<PipeServer> server_;
    wil::unique_event stop_;
    std::thread ticker_;
    std::atomic<bool> stopped_{false};
};

}  // namespace unmark::service
