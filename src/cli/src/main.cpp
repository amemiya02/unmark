// unmark.exe: headless command line client for the Unmark service (power users, scripted
// Hyper-V end-to-end tests). Every command maps onto the JSON-RPC contract in
// schemas/ipc/unmark-rpc.v1.schema.json; --json prints the raw results.

#include <windows.h>
#include <shellapi.h>

#include <wil/resource.h>

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "backend.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/strings.hpp"
#include "unmark/ipc/protocol.hpp"

using namespace unmark;
using namespace unmark::cli;
using ipc::Json;

namespace {

constexpr int k_exit_ok = 0;
constexpr int k_exit_usage = 1;
constexpr int k_exit_rpc = 2;
constexpr int k_exit_connect = 3;
constexpr int k_exit_warnings = 4;
constexpr int k_exit_failed = 5;

const char* const k_usage = R"(usage: unmark [global options] <command> [arguments]

global options
  --json                 print raw JSON results
  --local [<dir>]        run the engine in this process (no service); state in <dir>
                         (default %LOCALAPPDATA%\Unmark\local)
  --pipe <name>          service pipe (default \\.\pipe\unmark-service-v1)
  --timeout <seconds>    per-request timeout (default 600)

tracking
  run <installer> [--name N] [--publisher P] [--product P] [--location DIR] [--no-etw]
      [--max-wait S] [--linger S] [-- installer arguments...]
                         track a whole install: begin, launch, wait for the process tree, end
  track begin --name N [--installer PATH] [--publisher P] [--product P] [--location DIR]
      [--no-etw] [--volume C:\ ...]
  track attach <sessionId> <pid>
  track end <sessionId> [--settle MS]
  track cancel <sessionId>

sessions
  status                 service and protocol status
  list [--state S] [--search Q] [--offset N] [--limit N]
  show <sessionId>
  artifacts <sessionId> [--category file|registry|system|process] [--all] [--offset N] [--limit N]
  delete <sessionId>

uninstall
  plan <sessionId> [--no-official] [--loud] [--retention DAYS] [--no-leftovers]
  uninstall <runId> [--confirm ID,...|--confirm-all] [--decline ID,...]
      [--locks prompt|close|never] [--no-reboot-cleanup] [--skip-official] [--timeout-uninstaller S]
  remove <sessionId> [--yes] [plan and uninstall options]      plan + review + uninstall
  run-status <runId>
  cancel-run <runId>
  leftovers scan <sessionId>
  leftovers remove <sessionId> <findingId,...>

quarantine and audit
  quarantine list [--session ID] [--run ID] [--state S] [--offset N] [--limit N]
  quarantine restore (--run ID | --entries ID,...) [--overwrite]
  quarantine purge [--all] [--entries ID,...]
  audit [--session ID] [--run ID] [--verify] [--offset N] [--limit N]
  locks <path> [<path> ...]
)";

// ---- argument parsing ------------------------------------------------------------------------

struct Args {
    std::vector<std::wstring> positional;
    std::map<std::wstring, std::vector<std::wstring>> options;  // --key -> values ("" for flags)
    std::vector<std::wstring> passthrough;                      // after "--"

    [[nodiscard]] bool flag(const std::wstring& k) const { return options.contains(k); }
    [[nodiscard]] std::optional<std::wstring> value(const std::wstring& k) const {
        const auto it = options.find(k);
        if (it == options.end() || it->second.empty() || it->second.back().empty()) return std::nullopt;
        return it->second.back();
    }
    [[nodiscard]] std::vector<std::wstring> values(const std::wstring& k) const {
        const auto it = options.find(k);
        return it == options.end() ? std::vector<std::wstring>{} : it->second;
    }
};

// Options that take a value; every other --x is a flag.
const std::set<std::wstring> k_valued = {L"--pipe", L"--timeout", L"--name", L"--publisher", L"--product",
                                         L"--location", L"--installer", L"--volume", L"--settle", L"--state",
                                         L"--search", L"--offset", L"--limit", L"--category", L"--retention",
                                         L"--confirm", L"--decline", L"--locks", L"--timeout-uninstaller",
                                         L"--session", L"--run", L"--entries", L"--max-wait", L"--linger"};

Args parse(int argc, wchar_t** argv) {
    Args a;
    for (int i = 1; i < argc; ++i) {
        std::wstring s = argv[i];
        if (s == L"--") {
            for (++i; i < argc; ++i) a.passthrough.emplace_back(argv[i]);
            break;
        }
        if (s.starts_with(L"--")) {
            if (const auto eq = s.find(L'='); eq != std::wstring::npos) {
                a.options[s.substr(0, eq)].push_back(s.substr(eq + 1));
            } else if (k_valued.contains(s) && i + 1 < argc) {
                a.options[s].push_back(argv[++i]);
            } else if (s == L"--local" && i + 1 < argc && !std::wstring_view(argv[i + 1]).starts_with(L"-") &&
                       path::is_absolute(argv[i + 1])) {
                a.options[s].push_back(argv[++i]);
            } else {
                a.options[s].push_back(L"");
            }
        } else {
            a.positional.push_back(std::move(s));
        }
    }
    return a;
}

std::string u8(std::wstring_view w) { return str::to_utf8(w); }

std::optional<std::int64_t> to_int(std::wstring_view s) {
    const auto n = u8(s);
    std::int64_t v = 0;
    const auto [p, ec] = std::from_chars(n.data(), n.data() + n.size(), v);
    if (ec != std::errc{} || p != n.data() + n.size()) return std::nullopt;
    return v;
}

std::optional<std::vector<std::int64_t>> to_int_list(std::wstring_view s) {
    std::vector<std::int64_t> out;
    for (const auto part : str::split(s, L',')) {
        if (str::trim(part).empty()) continue;
        const auto v = to_int(str::trim(part));
        if (!v) return std::nullopt;
        out.push_back(*v);
    }
    return out;
}

struct UsageError {
    std::string message;
};

std::int64_t require_id(const Args& a, std::size_t index, const char* what) {
    if (a.positional.size() <= index) throw UsageError{std::string("missing ") + what};
    const auto v = to_int(a.positional[index]);
    if (!v || *v <= 0) throw UsageError{std::string("invalid ") + what};
    return *v;
}

// ---- output ------------------------------------------------------------------------------------

bool g_json = false;

void print_json(const Json& j) { std::cout << ipc::dump_json(j) << "\n"; }

std::string str_of(const Json& j, const char* key, std::string fallback = "") {
    if (!j.is_object() || !j.contains(key) || j[key].is_null()) return fallback;
    if (j[key].is_string()) return j[key].get<std::string>();
    return j[key].dump();
}

std::string fit(std::string s, std::size_t width) {
    if (s.size() > width) {
        s = s.substr(0, width > 1 ? width - 1 : 0) + "~";
    }
    s.resize(width, ' ');
    return s;
}

void print_session_line(const Json& s) {
    std::cout << fit(str_of(s, "sessionId"), 6) << fit(str_of(s, "state"), 22) << fit(str_of(s, "displayName"), 36)
              << fit(str_of(s, "publisher"), 24) << str_of(s, "startedAt") << "\n";
}

void print_plan(const Json& plan) {
    std::cout << "Plan for session " << str_of(plan, "sessionId") << " (run " << str_of(plan, "runId") << ")\n";
    int stage = 0;
    for (const auto& i : plan["items"]) {
        const int s = i.value("stage", 0);
        if (s != stage) {
            stage = s;
            static const char* const names[] = {"", "official uninstaller", "services and locks",
                                                "manifest cleanup (quarantine first)", "reboot cleanup",
                                                "leftover review"};
            std::cout << "\n  Stage " << s << " - " << (s >= 1 && s <= 5 ? names[s] : "") << "\n";
        }
        std::string mark = i.value("requiresConfirmation", false) ? "[confirm]" : i.value("defaultSelected", true) ? "[x]" : "[ ]";
        std::string flags;
        for (const auto& f : i["flags"]) flags += (flags.empty() ? "" : ",") + f.get<std::string>();
        std::cout << "    " << fit(str_of(i, "itemId"), 5) << fit(mark, 10) << fit(str_of(i, "action"), 24)
                  << str_of(i, "target") << (flags.empty() ? "" : "  {" + flags + "}") << "\n";
        if (i.value("requiresConfirmation", false)) {
            std::cout << "          reason: " << str_of(i, "reason") << "\n";
        }
    }
    const auto& sum = plan["summary"];
    std::cout << "\n  " << str_of(sum, "total") << " items, " << str_of(sum, "requiresConfirmation")
              << " need confirmation (--confirm ID,...), about " << str_of(sum, "estimatedQuarantineBytes", "0")
              << " bytes will be quarantined.\n";
}

int report_error(const Error& e) {
    if (g_json) {
        print_json(Json{{"error", {{"errc", std::string(to_string(e.code))}, {"message", e.message}}}});
    } else {
        std::cerr << "error (" << to_string(e.code) << "): " << e.message << "\n";
        if (e.code == Errc::access_denied) {
            std::cerr << "hint: this operation needs an administrator account (or an elevated prompt, depending on "
                         "policy).\n";
        }
    }
    return k_exit_rpc;
}

// ---- commands ----------------------------------------------------------------------------------

class Cli {
public:
    Cli(Backend& b, std::chrono::milliseconds timeout) : b_(b), timeout_(timeout) {}

    Result<Json> call(const std::string& method, Json params = Json::object()) {
        return b_.call(method, std::move(params), timeout_);
    }

    int status() {
        auto ping = call("system.ping", {{"clientVersion", UNMARK_VERSION_STRING}});
        if (!ping) return report_error(ping.error());
        auto st = call("system.status");
        if (!st) return report_error(st.error());
        if (g_json) {
            print_json({{"ping", *ping}, {"status", *st}});
            return k_exit_ok;
        }
        std::cout << "Connected to " << b_.describe() << "\n"
                  << "  service version   " << str_of(*ping, "serviceVersion") << " (protocol "
                  << str_of(*ping, "protocolVersion") << ")\n"
                  << "  administrator     " << (ping->value("clientIsAdmin", false) ? "yes" : "no (read-only)") << "\n"
                  << "  uptime            " << str_of(*st, "uptimeSeconds") << " s\n"
                  << "  ETW available     " << (st->value("etwAvailable", false) ? "yes" : "no") << "\n"
                  << "  audit chain       " << ((*st)["database"].value("auditChainValid", false) ? "valid" : "INVALID")
                  << "\n"
                  << "  quarantine        " << str_of((*st)["vault"], "entries", "?") << " entries, "
                  << str_of((*st)["vault"], "bytes", "?") << " bytes\n";
        if (st->contains("degraded")) std::cout << "  DEGRADED          " << str_of(*st, "degraded") << "\n";
        return k_exit_ok;
    }

    Json begin_params(const Args& a, std::optional<std::wstring> installer) {
        Json p = Json::object();
        p["displayName"] = u8(a.value(L"--name").value_or(installer ? std::wstring(path::filename(*installer)) : L""));
        if (installer) p["installerPath"] = u8(*installer);
        if (auto v = a.value(L"--publisher")) p["expectedPublisher"] = u8(*v);
        if (auto v = a.value(L"--product")) p["expectedProductName"] = u8(*v);
        if (auto v = a.value(L"--location")) p["installLocationHint"] = u8(path::normalize(*v));
        if (a.flag(L"--no-etw")) p["captureEtw"] = false;
        if (const auto vols = a.values(L"--volume"); !vols.empty()) {
            Json arr = Json::array();
            for (const auto& v : vols) arr.push_back(u8(v));
            p["volumes"] = arr;
        }
        return p;
    }

    int track(const Args& a) {
        if (a.positional.size() < 2) throw UsageError{"track: missing subcommand"};
        const auto& sub = a.positional[1];
        Result<Json> r = fail(Errc::internal, "");
        if (sub == L"begin") {
            if (!a.value(L"--name")) throw UsageError{"track begin: --name is required"};
            std::optional<std::wstring> installer;
            if (auto v = a.value(L"--installer")) installer = path::normalize(*v);
            r = call("tracking.begin", begin_params(a, installer));
        } else if (sub == L"attach") {
            r = call("tracking.attachProcess", {{"sessionId", require_id(a, 2, "sessionId")}, {"pid", require_id(a, 3, "pid")}});
        } else if (sub == L"end") {
            Json p{{"sessionId", require_id(a, 2, "sessionId")}};
            if (auto v = a.value(L"--settle")) p["settleMilliseconds"] = to_int(*v).value_or(2000);
            r = call("tracking.end", p);
        } else if (sub == L"cancel") {
            r = call("tracking.cancel", {{"sessionId", require_id(a, 2, "sessionId")}});
        } else {
            throw UsageError{"track: unknown subcommand"};
        }
        if (!r) return report_error(r.error());
        print_json(*r);
        return k_exit_ok;
    }

    // Launches the installer as the calling user: suspended (so that it is attached before it
    // runs), or through the UAC prompt when its manifest requires elevation.
    Result<wil::unique_handle> launch(const std::wstring& exe, const std::vector<std::wstring>& args,
                                      wil::unique_handle& thread) {
        std::wstring cmd = L"\"" + exe + L"\"";
        std::wstring params;
        for (const auto& x : args) {
            params += (params.empty() ? L"" : L" ");
            params += x.find_first_of(L" \t\"") == std::wstring::npos ? x : L"\"" + x + L"\"";
        }
        if (!params.empty()) cmd += L" " + params;
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        if (::CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
            thread.reset(pi.hThread);
            return wil::unique_handle(pi.hProcess);
        }
        if (::GetLastError() != ERROR_ELEVATION_REQUIRED) return fail_win32("CreateProcess " + u8(exe));
        SHELLEXECUTEINFOW sei{sizeof(sei)};
        sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        sei.lpVerb = L"runas";
        sei.lpFile = exe.c_str();
        sei.lpParameters = params.empty() ? nullptr : params.c_str();
        sei.nShow = SW_SHOWNORMAL;
        if (!::ShellExecuteExW(&sei) || sei.hProcess == nullptr) return fail_win32("ShellExecuteEx(runas) " + u8(exe));
        return wil::unique_handle(sei.hProcess);
    }

    int run(const Args& a) {
        if (a.positional.size() < 2) throw UsageError{"run: missing installer path"};
        const auto installer = path::normalize(a.positional[1]);
        (void)call("events.subscribe", {{"topics", {"tracking"}}});
        auto begun = call("tracking.begin", begin_params(a, installer));
        if (!begun) return report_error(begun.error());
        const auto sid = (*begun)["sessionId"].get<std::int64_t>();
        if (!g_json) std::cerr << "tracking session " << sid << " started; launching " << u8(installer) << "\n";

        wil::unique_handle thread;
        auto process = launch(installer, a.passthrough, thread);
        if (!process) {
            (void)call("tracking.cancel", {{"sessionId", sid}});
            return report_error(process.error());
        }
        const auto pid = ::GetProcessId(process->get());
        if (auto r = call("tracking.attachProcess", {{"sessionId", sid}, {"pid", pid}}); !r && !g_json) {
            std::cerr << "warning: attach failed (" << r.error().message << "); relying on auto-attach\n";
        }
        if (thread) ::ResumeThread(thread.get());

        const auto max_wait = std::chrono::seconds(to_int(a.value(L"--max-wait").value_or(L"3600")).value_or(3600));
        const auto linger = std::chrono::seconds(to_int(a.value(L"--linger").value_or(L"5")).value_or(5));
        const auto deadline = std::chrono::steady_clock::now() + max_wait;
        ::WaitForSingleObject(process->get(), static_cast<DWORD>(std::chrono::milliseconds(max_wait).count()));
        DWORD exit_code = 0;
        ::GetExitCodeProcess(process->get(), &exit_code);
        if (!g_json) std::cerr << "installer exited with code " << exit_code << "; waiting for its process tree\n";
        // Delayed children (services, post-install launchers) keep the tracked tree alive.
        // With ETW the service reports whether any tracked process still runs; without it
        // only the installer itself is known, so a fixed linger period follows its exit.
        const bool etw = (*begun).contains("baseline") && (*begun)["baseline"].value("etw", false);
        if (!etw) {
            ::Sleep(static_cast<DWORD>(std::chrono::milliseconds(linger).count()));
        } else {
            std::optional<std::chrono::steady_clock::time_point> idle_since;
            while (std::chrono::steady_clock::now() < deadline) {
                if (auto n = b_.next_notification(std::chrono::milliseconds(500));
                    n && n->method == ipc::notification::tracking_progress &&
                    n->params.value("sessionId", 0ll) == sid && n->params.contains("trackedAlive")) {
                    if (n->params.value("trackedAlive", false)) {
                        idle_since.reset();
                    } else if (!idle_since) {
                        idle_since = std::chrono::steady_clock::now();
                    }
                }
                if (idle_since && std::chrono::steady_clock::now() - *idle_since >= linger) break;
            }
        }
        auto ended = call("tracking.end", {{"sessionId", sid}});
        if (!ended) return report_error(ended.error());
        if (g_json) {
            print_json({{"session", *ended}, {"installerExitCode", exit_code}});
        } else {
            std::cout << "Session " << sid << ": " << str_of(*ended, "displayName") << " "
                      << str_of(*ended, "productVersion") << " by " << str_of(*ended, "publisher") << " -> "
                      << str_of(*ended, "state") << "\n  counts: " << ended->value("counts", Json::object()).dump()
                      << "\n";
        }
        return k_exit_ok;
    }

    int list(const Args& a) {
        Json p = Json::object();
        if (auto v = a.value(L"--state")) p["state"] = u8(*v);
        if (auto v = a.value(L"--search")) p["search"] = u8(*v);
        if (auto v = a.value(L"--offset")) p["offset"] = to_int(*v).value_or(0);
        if (auto v = a.value(L"--limit")) p["limit"] = to_int(*v).value_or(200);
        auto r = call("sessions.list", p);
        if (!r) return report_error(r.error());
        if (g_json) {
            print_json(*r);
            return k_exit_ok;
        }
        std::cout << fit("ID", 6) << fit("STATE", 22) << fit("NAME", 36) << fit("PUBLISHER", 24) << "STARTED\n";
        for (const auto& s : (*r)["items"]) print_session_line(s);
        std::cout << (*r)["total"].get<std::int64_t>() << " session(s)\n";
        return k_exit_ok;
    }

    int simple(const std::string& method, Json params) {
        auto r = call(method, std::move(params));
        if (!r) return report_error(r.error());
        print_json(*r);
        return k_exit_ok;
    }

    int artifacts(const Args& a) {
        Json p{{"sessionId", require_id(a, 1, "sessionId")},
               {"category", u8(a.value(L"--category").value_or(L"file"))},
               {"includeExcluded", a.flag(L"--all")}};
        if (auto v = a.value(L"--offset")) p["offset"] = to_int(*v).value_or(0);
        if (auto v = a.value(L"--limit")) p["limit"] = to_int(*v).value_or(200);
        auto r = call("sessions.artifacts", p);
        if (!r) return report_error(r.error());
        if (g_json) {
            print_json(*r);
            return k_exit_ok;
        }
        for (const auto& i : (*r)["items"]) {
            std::string where = str_of(i, "path");
            if (where.empty()) where = str_of(i, "keyPath") + (i.contains("valueName") ? " :: " + str_of(i, "valueName") : "");
            if (where.empty() || where == " :: ") where = str_of(i, "identifier", str_of(i, "imagePath"));
            std::cout << fit(str_of(i, "opType", str_of(i, "type")), 10) << fit(str_of(i, "confidence"), 8)
                      << (i.value("excluded", false) ? "(excluded) " : "") << where << "\n";
        }
        std::cout << (*r)["total"].get<std::int64_t>() << " item(s)\n";
        return k_exit_ok;
    }

    Result<Json> make_plan(std::int64_t session, const Args& a) {
        Json options = Json::object();
        if (a.flag(L"--no-official")) options["runOfficialUninstaller"] = false;
        if (a.flag(L"--loud")) options["preferQuietUninstall"] = false;
        if (a.flag(L"--no-leftovers")) options["includeLeftoverScan"] = false;
        if (auto v = a.value(L"--retention")) options["retentionDays"] = to_int(*v).value_or(21);
        return call("uninstall.plan", {{"sessionId", session}, {"options", options}});
    }

    int plan(const Args& a) {
        auto r = make_plan(require_id(a, 1, "sessionId"), a);
        if (!r) return report_error(r.error());
        if (g_json) print_json(*r);
        else print_plan(*r);
        return k_exit_ok;
    }

    std::optional<std::string> ask(const std::string& question) {
        if (!::GetConsoleWindow() || !std::cin.good()) return std::nullopt;
        std::cerr << question << " " << std::flush;
        std::string line;
        if (!std::getline(std::cin, line)) return std::nullopt;
        return std::string(str::trim(line));
    }

    int execute(std::int64_t run_id, const Args& a, const Json* plan) {
        Json p{{"runId", run_id}};
        Json confirmed = Json::array();
        if (a.flag(L"--confirm-all") && plan != nullptr) {
            for (const auto& i : (*plan)["items"]) {
                if (i.value("requiresConfirmation", false)) confirmed.push_back(i["itemId"]);
            }
        }
        if (auto v = a.value(L"--confirm")) {
            const auto ids = to_int_list(*v);
            if (!ids) throw UsageError{"--confirm expects a comma-separated list of item ids"};
            for (auto id : *ids) confirmed.push_back(id);
        }
        p["confirmedItemIds"] = confirmed;
        if (auto v = a.value(L"--decline")) {
            const auto ids = to_int_list(*v);
            if (!ids) throw UsageError{"--decline expects a comma-separated list of item ids"};
            p["declinedItemIds"] = *ids;
        }
        Json options = Json::object();
        const auto locks = u8(a.value(L"--locks").value_or(L"prompt"));
        options["lockingApps"] = locks;
        if (a.flag(L"--no-reboot-cleanup")) options["allowRebootCleanup"] = false;
        if (a.flag(L"--skip-official")) options["skipOfficialUninstaller"] = true;
        if (auto v = a.value(L"--timeout-uninstaller")) options["uninstallerTimeoutSeconds"] = to_int(*v).value_or(1800);
        p["options"] = options;

        (void)call("events.subscribe", {{"topics", {"uninstall"}}});
        auto started = call("uninstall.execute", p);
        if (!started) return report_error(started.error());
        auto last_poll = std::chrono::steady_clock::now();
        bool completed = false;
        while (!completed) {
            if (auto n = b_.next_notification(std::chrono::milliseconds(1000))) {
                if (n->params.value("runId", 0ll) != run_id) continue;
                if (n->method == ipc::notification::uninstall_progress && !g_json) {
                    std::cerr << "  [stage " << n->params.value("stage", 0) << "] " << n->params.value("done", 0) << "/"
                              << n->params.value("total", 0) << " " << str_of(n->params, "message") << "\n";
                } else if (n->method == ipc::notification::prompt) {
                    answer_prompt(run_id, n->params, locks);
                } else if (n->method == ipc::notification::run_completed) {
                    completed = true;
                }
            }
            if (std::chrono::steady_clock::now() - last_poll > std::chrono::seconds(5)) {
                last_poll = std::chrono::steady_clock::now();
                auto st = call("uninstall.status", {{"runId", run_id}});
                if (st) {
                    const auto state = str_of(*st, "state");
                    if (state != "running" && state != "awaiting_input" && state != "planned") completed = true;
                    if (state == "awaiting_input" && (*st)["pendingPrompt"].is_object()) {
                        answer_prompt(run_id, (*st)["pendingPrompt"], locks);
                    }
                }
            }
        }
        auto st = call("uninstall.status", {{"runId", run_id}});
        if (!st) return report_error(st.error());
        if (g_json) {
            print_json(*st);
        } else {
            std::map<std::string, int> outcomes;
            for (const auto& r : (*st)["results"]) {
                ++outcomes[str_of(r, "outcome")];
                if (str_of(r, "outcome") != "success") {
                    std::cout << "  item " << str_of(r, "itemId") << ": " << str_of(r, "outcome") << " - "
                              << str_of(r, "message") << "\n";
                }
            }
            std::cout << "Run " << run_id << " " << str_of(*st, "state") << ":";
            for (const auto& [k, v] : outcomes) std::cout << " " << v << " " << k;
            std::cout << "\n";
            if (st->value("rebootRequired", false)) std::cout << "A restart is required to finish the cleanup.\n";
            if (st->contains("leftovers") && !(*st)["leftovers"].empty()) {
                std::cout << "Possible leftovers (review, then: unmark leftovers remove " << str_of(*st, "sessionId")
                          << " ID,...):\n";
                for (const auto& f : (*st)["leftovers"]) {
                    std::cout << "  " << fit(str_of(f, "findingId"), 5) << fit(str_of(f, "confidence"), 8)
                              << str_of(f, "path") << "\n";
                }
            }
            std::cout << "Everything removed is in the quarantine: unmark quarantine restore --run " << run_id << "\n";
        }
        const auto state = str_of(*st, "state");
        return state == "completed" ? k_exit_ok : state == "completed_with_warnings" ? k_exit_warnings : k_exit_failed;
    }

    void answer_prompt(std::int64_t run_id, const Json& prompt, const std::string& policy) {
        const auto prompt_id = prompt.value("promptId", 0);
        if (prompt_id == 0 || answered_.contains(prompt_id)) return;
        answered_.insert(prompt_id);
        std::string decision = policy == "close" ? "close_apps" : policy == "never" ? "schedule_reboot" : "";
        if (decision.empty()) {
            std::cerr << "Files to remove are in use by:\n";
            for (const auto& p : prompt["processes"]) {
                std::cerr << "  " << str_of(p, "pid") << "  " << str_of(p, "name") << "\n";
            }
            const auto answer = ask("[c]lose apps, restart [e]xplorer, [s]kip, schedule for [r]eboot, or [a]bort?");
            const char c = answer && !answer->empty() ? static_cast<char>(std::tolower(answer->front())) : 's';
            decision = c == 'c' ? "close_apps" : c == 'e' ? "restart_explorer" : c == 'r' ? "schedule_reboot"
                       : c == 'a' ? "cancel" : "skip";
        }
        if (auto r = call("uninstall.respond", {{"runId", run_id}, {"promptId", prompt_id}, {"decision", decision}}); !r) {
            std::cerr << "warning: " << r.error().message << "\n";
        }
    }

    int uninstall(const Args& a) { return execute(require_id(a, 1, "runId"), a, nullptr); }

    int remove(const Args& a) {
        const auto session = require_id(a, 1, "sessionId");
        auto plan = make_plan(session, a);
        if (!plan) return report_error(plan.error());
        if (!g_json) print_plan(*plan);
        if (!a.flag(L"--yes")) {
            const auto answer = ask("Proceed with the uninstall? [y/N]");
            if (!answer || (*answer != "y" && *answer != "Y" && *answer != "yes")) {
                (void)call("uninstall.cancel", {{"runId", (*plan)["runId"]}});
                std::cerr << "cancelled\n";
                return k_exit_ok;
            }
        }
        return execute((*plan)["runId"].get<std::int64_t>(), a, &*plan);
    }

    int leftovers(const Args& a) {
        if (a.positional.size() < 2) throw UsageError{"leftovers: missing subcommand"};
        const auto session = require_id(a, 2, "sessionId");
        if (a.positional[1] == L"scan") {
            auto r = call("leftovers.scan", {{"sessionId", session}});
            if (!r) return report_error(r.error());
            if (g_json) {
                print_json(*r);
                return k_exit_ok;
            }
            for (const auto& f : (*r)["findings"]) {
                std::string signals;
                for (const auto& s : f["signals"]) signals += (signals.empty() ? "" : ",") + s.get<std::string>();
                std::cout << fit(str_of(f, "findingId"), 5) << fit(str_of(f, "confidence"), 8) << fit(str_of(f, "kind"), 13)
                          << str_of(f, "path") << "  [" << signals << "]\n";
            }
            return k_exit_ok;
        }
        if (a.positional[1] == L"remove") {
            if (a.positional.size() < 4) throw UsageError{"leftovers remove: missing finding ids"};
            const auto ids = to_int_list(a.positional[3]);
            if (!ids || ids->empty()) throw UsageError{"leftovers remove: invalid finding ids"};
            return simple("leftovers.remove", {{"sessionId", session}, {"findingIds", *ids}});
        }
        throw UsageError{"leftovers: unknown subcommand"};
    }

    int quarantine(const Args& a) {
        if (a.positional.size() < 2) throw UsageError{"quarantine: missing subcommand"};
        const auto& sub = a.positional[1];
        if (sub == L"list") {
            Json p = Json::object();
            if (auto v = a.value(L"--session")) p["sessionId"] = to_int(*v).value_or(0);
            if (auto v = a.value(L"--run")) p["runId"] = to_int(*v).value_or(0);
            if (auto v = a.value(L"--state")) p["state"] = u8(*v);
            if (auto v = a.value(L"--offset")) p["offset"] = to_int(*v).value_or(0);
            if (auto v = a.value(L"--limit")) p["limit"] = to_int(*v).value_or(200);
            auto r = call("quarantine.list", p);
            if (!r) return report_error(r.error());
            if (g_json) {
                print_json(*r);
                return k_exit_ok;
            }
            for (const auto& e : (*r)["items"]) {
                std::cout << fit(str_of(e, "entryId"), 7) << fit(str_of(e, "state"), 10) << fit(str_of(e, "kind"), 16)
                          << fit(str_of(e, "sizeBytes"), 12) << "expires " << str_of(e, "expiresAt").substr(0, 10) << "  "
                          << str_of(e, "originalIdentifier") << "\n";
            }
            std::cout << str_of(*r, "total") << " entr(y/ies), " << str_of(*r, "totalBytes") << " bytes\n";
            return k_exit_ok;
        }
        if (sub == L"restore") {
            Json p{{"overwriteExisting", a.flag(L"--overwrite")}};
            if (auto v = a.value(L"--run")) p["runId"] = to_int(*v).value_or(0);
            if (auto v = a.value(L"--entries")) {
                const auto ids = to_int_list(*v);
                if (!ids) throw UsageError{"--entries expects ids"};
                p["entryIds"] = *ids;
            }
            return simple("quarantine.restore", p);
        }
        if (sub == L"purge") {
            Json p{{"expiredOnly", !a.flag(L"--all")}};
            if (auto v = a.value(L"--entries")) {
                const auto ids = to_int_list(*v);
                if (!ids) throw UsageError{"--entries expects ids"};
                p["entryIds"] = *ids;
            }
            return simple("quarantine.purge", p);
        }
        throw UsageError{"quarantine: unknown subcommand"};
    }

    int audit(const Args& a) {
        Json p{{"verifyChain", a.flag(L"--verify")}};
        if (auto v = a.value(L"--session")) p["sessionId"] = to_int(*v).value_or(0);
        if (auto v = a.value(L"--run")) p["runId"] = to_int(*v).value_or(0);
        if (auto v = a.value(L"--offset")) p["offset"] = to_int(*v).value_or(0);
        if (auto v = a.value(L"--limit")) p["limit"] = to_int(*v).value_or(200);
        auto r = call("audit.query", p);
        if (!r) return report_error(r.error());
        if (g_json) {
            print_json(*r);
            return k_exit_ok;
        }
        for (const auto& e : (*r)["items"]) {
            std::cout << str_of(e, "ts").substr(0, 19) << "  " << fit(str_of(e, "outcome"), 8) << fit(str_of(e, "action"), 36)
                      << str_of(e, "target") << "\n";
        }
        if (!(*r)["chainValid"].is_null()) {
            std::cout << "audit chain: " << ((*r)["chainValid"].get<bool>() ? "valid" : "INVALID " + str_of(*r, "chainError"))
                      << "\n";
        }
        return k_exit_ok;
    }

    int locks(const Args& a) {
        if (a.positional.size() < 2) throw UsageError{"locks: missing path"};
        Json paths = Json::array();
        for (std::size_t i = 1; i < a.positional.size(); ++i) paths.push_back(u8(path::normalize(a.positional[i])));
        return simple("locks.query", {{"paths", paths}});
    }

private:
    Backend& b_;
    std::chrono::milliseconds timeout_;
    std::set<int> answered_;
};

int dispatch(Cli& cli, const Args& a) {
    const auto& cmd = a.positional[0];
    if (cmd == L"status") return cli.status();
    if (cmd == L"run") return cli.run(a);
    if (cmd == L"track") return cli.track(a);
    if (cmd == L"list") return cli.list(a);
    if (cmd == L"show") return cli.simple("sessions.get", {{"sessionId", require_id(a, 1, "sessionId")}});
    if (cmd == L"artifacts") return cli.artifacts(a);
    if (cmd == L"delete") return cli.simple("sessions.delete", {{"sessionId", require_id(a, 1, "sessionId")}});
    if (cmd == L"plan") return cli.plan(a);
    if (cmd == L"uninstall") return cli.uninstall(a);
    if (cmd == L"remove") return cli.remove(a);
    if (cmd == L"run-status") return cli.simple("uninstall.status", {{"runId", require_id(a, 1, "runId")}});
    if (cmd == L"cancel-run") return cli.simple("uninstall.cancel", {{"runId", require_id(a, 1, "runId")}});
    if (cmd == L"leftovers") return cli.leftovers(a);
    if (cmd == L"quarantine") return cli.quarantine(a);
    if (cmd == L"audit") return cli.audit(a);
    if (cmd == L"locks") return cli.locks(a);
    throw UsageError{"unknown command: " + u8(cmd)};
}

std::filesystem::path default_local_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = ::GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
    std::filesystem::path base = n > 0 && n < MAX_PATH ? std::filesystem::path(buf) : std::filesystem::temp_directory_path();
    return base / L"Unmark" / L"local";
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    ::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    ::SetConsoleOutputCP(CP_UTF8);
    const auto a = parse(argc, argv);
    if (a.positional.empty() || a.flag(L"--help") || a.flag(L"-h")) {
        std::cout << k_usage;
        return a.positional.empty() && !a.flag(L"--help") ? k_exit_usage : k_exit_ok;
    }
    if (a.positional[0] == L"version" || a.flag(L"--version")) {
        std::cout << "unmark " << UNMARK_VERSION_STRING << " (protocol " << ipc::k_protocol_version << ")\n";
        return k_exit_ok;
    }
    g_json = a.flag(L"--json");
    const auto timeout = std::chrono::seconds(to_int(a.value(L"--timeout").value_or(L"600")).value_or(600));

    Result<std::unique_ptr<Backend>> backend = fail(Errc::internal, "");
    if (a.flag(L"--local")) {
        const auto dir = a.value(L"--local").transform([](const std::wstring& s) { return std::filesystem::path(s); })
                             .value_or(default_local_dir());
        backend = open_local(dir);
    } else {
        PipeBackendOptions o;
        o.pipe_name = a.value(L"--pipe").value_or(ipc::k_pipe_name);
#if defined(UNMARK_ALLOW_UNSIGNED_CLIENTS)
        // Development builds talk to a service started with --console (no SCM registration).
        o.verify_server = !a.flag(L"--no-verify-server");
#endif
        backend = connect_pipe(o);
    }
    if (!backend) {
        const auto& e = backend.error();
        std::string reason = e.message;
        if (e.hr != 0) {
            if (const auto sys = win32_message(static_cast<std::uint32_t>(e.hr)); !sys.empty()) reason += " (" + sys + ")";
        }
        std::cerr << "cannot reach the Unmark " << (a.flag(L"--local") ? "engine" : "service") << ": " << reason << "\n";
        if (!a.flag(L"--local")) {
            std::cerr << "hint: is the service installed and running? (sc query UnmarkSvc), or use --local\n";
        }
        return k_exit_connect;
    }
    try {
        Cli cli(**backend, timeout);
        return dispatch(cli, a);
    } catch (const UsageError& e) {
        std::cerr << "unmark: " << e.message << "\n\n" << k_usage;
        return k_exit_usage;
    }
}
