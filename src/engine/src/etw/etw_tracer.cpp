#include "unmark/etw/etw_tracer.hpp"

#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

#include <algorithm>
#include <cstring>
#include <vector>

#include <wil/resource.h>

#include "unmark/core/strings.hpp"
#include "unmark/diag/crash_handler.hpp"

#pragma comment(lib, "advapi32.lib")

namespace unmark::etw {

namespace {

std::vector<std::byte> make_properties(const std::wstring& name, const EtwOptions& o) {
    const std::size_t size = sizeof(EVENT_TRACE_PROPERTIES) + (name.size() + 1) * sizeof(wchar_t) + sizeof(wchar_t) * 2;
    std::vector<std::byte> buffer(size);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buffer.data());
    p->Wnode.BufferSize = static_cast<ULONG>(size);
    p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->Wnode.ClientContext = 1;  // QPC clock; consumers receive FILETIME timestamps
    p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p->BufferSize = o.buffer_kb;
    p->MinimumBuffers = o.min_buffers;
    p->MaximumBuffers = o.max_buffers;
    p->FlushTimer = o.flush_seconds;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    p->LogFileNameOffset = 0;
    return buffer;
}

Status enable_provider(TRACEHANDLE session, const GUID& provider, ULONGLONG keywords,
                       std::initializer_list<USHORT> event_ids) {
    // Event-ID scope filter: ETW drops everything else before it reaches a buffer.
    std::vector<std::byte> filter(offsetof(EVENT_FILTER_EVENT_ID, Events) + event_ids.size() * sizeof(USHORT));
    auto* ids = reinterpret_cast<EVENT_FILTER_EVENT_ID*>(filter.data());
    ids->FilterIn = TRUE;
    ids->Count = static_cast<USHORT>(event_ids.size());
    std::size_t i = 0;
    for (const auto id : event_ids) {
        ids->Events[i++] = id;
    }
    EVENT_FILTER_DESCRIPTOR desc{};
    desc.Ptr = reinterpret_cast<ULONGLONG>(filter.data());
    desc.Size = static_cast<ULONG>(filter.size());
    desc.Type = EVENT_FILTER_TYPE_EVENT_ID;

    ENABLE_TRACE_PARAMETERS params{};
    params.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    params.EnableFilterDesc = &desc;
    params.FilterDescCount = 1;

    const ULONG st = ::EnableTraceEx2(session, &provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                                      keywords, 0, 0, &params);
    if (st != ERROR_SUCCESS) {
        return fail_win32(st, "EnableTraceEx2");
    }
    return {};
}

}  // namespace

void __stdcall EtwTracer::on_event(EVENT_RECORD* record) {
    auto* self = static_cast<EtwTracer*>(record->UserContext);
    if (self == nullptr) {
        return;
    }
    try {
        const auto e = translate_record(record, self->schemas_);
        if (e.kind == EventKind::unknown) {
            self->ignored_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        self->handler_(e);
        self->events_.fetch_add(1, std::memory_order_relaxed);
    } catch (...) {
        // Never let an exception unwind into ETW; the event is counted as ignored.
        self->ignored_.fetch_add(1, std::memory_order_relaxed);
    }
}

Result<std::unique_ptr<EtwTracer>> EtwTracer::start(const EtwOptions& options, Handler handler) {
    if (options.session_name.empty() || !handler) {
        return fail(Errc::invalid_argument, "ETW session name and handler are required");
    }
    std::unique_ptr<EtwTracer> t(new EtwTracer());
    t->options_ = options;
    t->handler_ = std::move(handler);

    auto props = make_properties(options.session_name, options);
    TRACEHANDLE session = 0;
    ULONG st = ::StartTraceW(&session, options.session_name.c_str(),
                             reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props.data()));
    if (st == ERROR_ALREADY_EXISTS) {
        // A previous instance crashed without stopping its session: reclaim the name.
        auto stop_props = make_properties(options.session_name, options);
        ::ControlTraceW(0, options.session_name.c_str(), reinterpret_cast<EVENT_TRACE_PROPERTIES*>(stop_props.data()),
                        EVENT_TRACE_CONTROL_STOP);
        props = make_properties(options.session_name, options);
        st = ::StartTraceW(&session, options.session_name.c_str(),
                           reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props.data()));
    }
    if (st != ERROR_SUCCESS) {
        auto e = Error::from_win32(st, "StartTrace (administrator rights required)");
        return std::unexpected(std::move(e));
    }
    t->session_handle_ = session;
    auto stop_on_error = wil::scope_exit([&] {
        auto stop_props = make_properties(options.session_name, options);
        ::ControlTraceW(session, nullptr, reinterpret_cast<EVENT_TRACE_PROPERTIES*>(stop_props.data()),
                        EVENT_TRACE_CONTROL_STOP);
    });

    if (options.process_events) {
        UM_TRY(enable_provider(session, ProviderIds::kernel_process, 0x10 /*WINEVENT_KEYWORD_PROCESS*/, {1, 2}));
    }
    if (options.file_events) {
        // CREATE | WRITE | DELETE_PATH | RENAME_SETLINK_PATH | CREATE_NEW_FILE
        UM_TRY(enable_provider(session, ProviderIds::kernel_file, 0x1E80, {12, 16, 26, 27, 28, 30}));
    }
    if (options.registry_events) {
        UM_TRY(enable_provider(session, ProviderIds::kernel_registry, 0xFFFFFFFFFFFFFFFFull, {1, 3, 5, 6}));
    }

    EVENT_TRACE_LOGFILEW log{};
    log.LoggerName = const_cast<LPWSTR>(t->options_.session_name.c_str());
    log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback = &EtwTracer::on_event;
    log.Context = t.get();
    const TRACEHANDLE consumer = ::OpenTraceW(&log);
    if (consumer == INVALID_PROCESSTRACE_HANDLE) {
        return fail_win32("OpenTrace");
    }
    t->consumer_handle_ = consumer;
    t->running_ = true;
    t->consumer_ = std::thread([consumer] {
        diag::prepare_thread_for_crash_reporting();
        TRACEHANDLE h = consumer;
        ::ProcessTrace(&h, 1, nullptr, nullptr);  // returns once the session stops
    });
    stop_on_error.release();
    return t;
}

Status EtwTracer::query_loss() {
    auto props = make_properties(options_.session_name, options_);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props.data());
    const ULONG st = ::ControlTraceW(session_handle_, nullptr, p, EVENT_TRACE_CONTROL_QUERY);
    if (st != ERROR_SUCCESS) {
        return fail_win32(st, "ControlTrace(QUERY)");
    }
    events_lost_ = p->EventsLost;
    buffers_lost_ = static_cast<std::uint64_t>(p->RealTimeBuffersLost) + p->LogBuffersLost;
    return {};
}

Status EtwTracer::stop() {
    if (!running_.exchange(false)) {
        return {};
    }
    (void)query_loss();
    auto props = make_properties(options_.session_name, options_);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props.data());
    ::ControlTraceW(session_handle_, nullptr, p, EVENT_TRACE_CONTROL_FLUSH);
    props = make_properties(options_.session_name, options_);
    p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props.data());
    const ULONG st = ::ControlTraceW(session_handle_, nullptr, p, EVENT_TRACE_CONTROL_STOP);
    if (st == ERROR_SUCCESS) {
        events_lost_ = std::max<std::uint64_t>(events_lost_, p->EventsLost);
        buffers_lost_ = std::max<std::uint64_t>(buffers_lost_,
                                                static_cast<std::uint64_t>(p->RealTimeBuffersLost) + p->LogBuffersLost);
    }
    if (st != ERROR_SUCCESS) {
        // The session could not be stopped: closing the consumer handle makes ProcessTrace
        // return so the join below cannot hang.
        ::CloseTrace(consumer_handle_);
        consumer_handle_ = INVALID_PROCESSTRACE_HANDLE;
    }
    // ProcessTrace drains the remaining buffers and returns after the session stops.
    if (consumer_.joinable()) {
        consumer_.join();
    }
    if (consumer_handle_ != INVALID_PROCESSTRACE_HANDLE) {
        ::CloseTrace(consumer_handle_);
    }
    if (st != ERROR_SUCCESS && st != ERROR_WMI_INSTANCE_NOT_FOUND) {
        return fail_win32(st, "ControlTrace(STOP)");
    }
    return {};
}

EtwTracer::~EtwTracer() { (void)stop(); }

EtwStats EtwTracer::stats() const {
    return EtwStats{events_.load(), ignored_.load(), events_lost_.load(), buffers_lost_.load()};
}

}  // namespace unmark::etw
