#pragma once
// Where CLI requests go:
//   PipeBackend   the installed service over \\.\pipe\unmark-service-v1 (default)
//   LocalBackend  an in-process ServiceCore with its own state directory (--local). Same
//                 dispatcher, same authorization and audit code, no service required:
//                 used for Hyper-V end-to-end runs where the CLI drives a whole install.

#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include "unmark/core/error.hpp"
#include "unmark/ipc/jsonrpc.hpp"

namespace unmark::cli {

struct Notification {
    std::string method;
    ipc::Json params;
};

class Backend {
public:
    virtual ~Backend() = default;
    [[nodiscard]] virtual Result<ipc::Json> call(const std::string& method, ipc::Json params,
                                                 std::chrono::milliseconds timeout) = 0;
    [[nodiscard]] virtual std::string describe() const = 0;

    // Notifications are queued (never handled on a transport thread) and consumed here.
    [[nodiscard]] std::optional<Notification> next_notification(std::chrono::milliseconds wait);

protected:
    void enqueue(Notification n);

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<Notification> queue_;
};

struct PipeBackendOptions {
    std::wstring pipe_name;
    // Only builds with UNMARK_ALLOW_UNSIGNED_CLIENTS (development presets and the unsigned 0.x
    // releases) may turn this off, with the explicit --no-verify-server flag.
    bool verify_server = true;
    std::chrono::milliseconds connect_timeout{5000};
};

[[nodiscard]] Result<std::unique_ptr<Backend>> connect_pipe(const PipeBackendOptions& options);
[[nodiscard]] Result<std::unique_ptr<Backend>> open_local(const std::filesystem::path& state_dir);

}  // namespace unmark::cli
