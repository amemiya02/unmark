#pragma once
// Private real-time ETW session on the manifest kernel providers (Kernel-Process,
// Kernel-File, Kernel-Registry). The NT Kernel Logger is never used, so other tools that
// need it keep working. Requires administrator rights (or Performance Log Users).

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>

#include "unmark/core/error.hpp"
#include "unmark/etw/etw_event.hpp"
#include "unmark/etw/event_parser.hpp"

namespace unmark::etw {

struct EtwOptions {
    std::wstring session_name;   // must be unique; a stale session with the same name is stopped
    bool process_events = true;
    bool file_events = true;
    bool registry_events = true;
    unsigned buffer_kb = 128;
    unsigned min_buffers = 32;
    unsigned max_buffers = 512;
    unsigned flush_seconds = 1;
};

struct EtwStats {
    std::uint64_t events = 0;           // events delivered to the handler
    std::uint64_t ignored = 0;          // events of no interest / undecodable
    std::uint64_t events_lost = 0;      // reported by the session (buffers full)
    std::uint64_t buffers_lost = 0;     // real-time buffers lost
};

class EtwTracer {
public:
    // Called on the consumer thread for every translated event; must be fast and thread-safe
    // with respect to the caller's other threads.
    using Handler = std::function<void(const EtwEvent&)>;

    [[nodiscard]] static Result<std::unique_ptr<EtwTracer>> start(const EtwOptions& options, Handler handler);

    EtwTracer(const EtwTracer&) = delete;
    EtwTracer& operator=(const EtwTracer&) = delete;
    ~EtwTracer();

    // Flushes buffers, stops the session and waits until every delivered event was handled.
    [[nodiscard]] Status stop();
    [[nodiscard]] EtwStats stats() const;
    [[nodiscard]] bool running() const noexcept { return running_.load(); }

private:
    EtwTracer() = default;
    static void __stdcall on_event(struct _EVENT_RECORD* record);
    [[nodiscard]] Status query_loss();

    EtwOptions options_;
    Handler handler_;
    SchemaCache schemas_;
    std::uint64_t session_handle_ = 0;  // TRACEHANDLE
    std::uint64_t consumer_handle_ = 0; // TRACEHANDLE
    std::thread consumer_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> events_{0};
    std::atomic<std::uint64_t> ignored_{0};
    std::atomic<std::uint64_t> events_lost_{0};
    std::atomic<std::uint64_t> buffers_lost_{0};
};

}  // namespace unmark::etw
