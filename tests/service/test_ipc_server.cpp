// In-process tests of the service: the real hardened pipe server, client identification,
// authorization, the JSON-RPC dispatcher and the full track -> plan -> uninstall -> restore
// flow over the pipe, run under the current (non-elevated) user with signature enforcement
// disabled (UNMARK_ALLOW_UNSIGNED_CLIENTS semantics: clients are trusted by location only, here
// the folder of this test executable) and sandboxed tracking roots.

#include <catch2/catch_test_macros.hpp>

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>

#include "service_host.hpp"
#include "test_support.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/fs/file_info.hpp"
#include "unmark/ipc/framing.hpp"
#include "unmark/ipc/pipe_client.hpp"
#include "unmark/ipc/protocol.hpp"
#include "unmark/persist/repositories.hpp"

using namespace unmark;
using namespace unmark::service;
using ipc::Json;

// REQUIRE for a Result<T> that reports the error text when it fails.
#define UM_REQUIRE_OK(expr)                                           \
    do {                                                              \
        const auto& um_require_ok_ = (expr);                          \
        if (!um_require_ok_) FAIL(um_require_ok_.error().describe()); \
    } while (false)

namespace {

// The folder of this test executable: the in-process clients run from here.
std::wstring own_directory() {
    std::wstring buf(32768, L'\0');
    buf.resize(::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size())));
    return std::wstring(path::parent(path::normalize(buf)));
}

struct Fixture {
    test::TempDir dir;
    test::RegKeySandbox reg;
    std::wstring pipe = L"\\\\.\\pipe\\unmark-test-" + str::to_wide(new_uuid());
    std::wstring root = path::normalize(dir.wstr());
    std::wstring install_dir = root + L"\\Program Files\\Contoso\\Tool";
    std::unique_ptr<ServiceHost> host;

    HostConfig config() const {
        HostConfig c;
        c.core.state_dir = dir.path() / L"state";
        c.core.restrict_acl = false;
        c.core.audit_anchor_key = reg.hkcu_path() + L"\\Anchor";
        c.core.tracking.use_usn = false;
        c.core.tracking.capture_etw = false;
        c.core.tracking.scan_roots = {root + L"\\Program Files"};
        const auto sid = security::current_user_sid().value();
        c.core.tracking.registry_roots = {{reg.hkcu_path() + L"\\Box", L"HKU\\" + sid + L"\\" + reg.subkey() + L"\\Box"}};
        c.core.tracking.system = snapshot::CollectorOptions{false, false, false, false, false, {}};
        c.core.tracking.default_settle = std::chrono::milliseconds(0);
        c.core.leftover_file_roots = {root + L"\\AppData"};
        c.core.leftover_registry_roots = {reg.hkcu_path() + L"\\Box\\Software"};
        c.pipe.pipe_name = pipe;
        c.pipe.sddl = service_pipe_sddl_for(sid);
        c.clients.require_signature = false;
        c.clients.trusted_directories = {own_directory()};  // unsigned clients are still checked by location
        c.tick_interval = std::chrono::milliseconds(200);
        return c;
    }

    void start(HostConfig c) {
        std::filesystem::create_directories(root + L"\\Program Files");
        std::filesystem::create_directories(root + L"\\AppData");
        reg.set_sz(L"Box\\Software", L"marker", L"x");
        auto h = ServiceHost::start(std::move(c));
        REQUIRE(h);
        host = std::move(*h);
    }

    ~Fixture() {
        if (host) host->stop();
    }

    std::unique_ptr<ipc::PipeClient> connect(std::function<void(const std::string&, const Json&)> on_note = {}) const {
        ipc::ClientOptions o;
        o.pipe_name = pipe;
        o.call_timeout = std::chrono::seconds(120);
        o.verification.require_registered_service = false;
        o.verification.image_file_name.clear();
        o.verification.require_local_system = false;
        o.verification.expected_pid = ::GetCurrentProcessId();
        o.on_notification = std::move(on_note);
        auto c = ipc::PipeClient::connect(std::move(o));
        REQUIRE(c);
        return std::move(*c);
    }
};

// Collects notifications from the client reader thread.
struct Inbox {
    std::mutex m;
    std::condition_variable cv;
    std::vector<std::pair<std::string, Json>> items;

    auto sink() {
        return [this](const std::string& method, const Json& params) {
            std::scoped_lock lock(m);
            items.emplace_back(method, params);
            cv.notify_all();
        };
    }
    std::optional<Json> wait_for(const std::string& method, std::chrono::seconds timeout) {
        std::unique_lock lock(m);
        std::optional<Json> found;
        cv.wait_for(lock, timeout, [&] {
            for (const auto& [mm, p] : items) {
                if (mm == method) {
                    found = p;
                    return true;
                }
            }
            return false;
        });
        return found;
    }
};

}  // namespace

TEST_CASE("the pipe server refuses a squatted name and verifies its clients", "[service][ipc][security]") {
    Fixture f;
    f.start(f.config());

    // A second server cannot take over (or share) the name: FILE_FLAG_FIRST_PIPE_INSTANCE.
    struct Null final : RequestHandler {
        Result<std::unique_ptr<ClientContext>> on_connect(HANDLE) override { return fail(Errc::access_denied, "x"); }
        std::optional<std::string> on_message(Connection&, std::string_view) override { return std::nullopt; }
        void on_disconnect(Connection&) noexcept override {}
    } null;
    PipeServerConfig pc;
    pc.pipe_name = f.pipe;
    pc.sddl = service_pipe_sddl_for(security::current_user_sid().value());
    PipeServer squatter(pc, null);
    const auto st = squatter.start();
    REQUIRE_FALSE(st);
    CHECK(st.error().code == Errc::conflict);

    // Clients cannot add server instances to the service pipe: its DACL withholds
    // FILE_CREATE_PIPE_INSTANCE from everyone but SYSTEM (and the server's own identity).
    {
        const std::wstring name = L"\\\\.\\pipe\\unmark-dacl-" + str::to_wide(new_uuid());
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(k_service_pipe_sddl, SDDL_REVISION_1, &sd, nullptr));
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        HANDLE first = ::CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE,
                                          PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &sa);
        REQUIRE(first != INVALID_HANDLE_VALUE);
        HANDLE rogue = ::CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 4096,
                                          4096, 0, nullptr);
        const DWORD rogue_error = ::GetLastError();
        if (!security::is_local_system()) {
            CHECK(rogue == INVALID_HANDLE_VALUE);
            CHECK(rogue_error == ERROR_ACCESS_DENIED);
        }
        if (rogue != INVALID_HANDLE_VALUE) ::CloseHandle(rogue);
        ::CloseHandle(first);
        ::LocalFree(sd);
    }

    // The client side refuses a server that is not the registered service.
    ipc::ClientOptions strict;
    strict.pipe_name = f.pipe;
    strict.connect_timeout = std::chrono::milliseconds(2000);
    const auto refused = ipc::PipeClient::connect(strict);
    REQUIRE_FALSE(refused);

    auto client = f.connect();
    const auto ping = client->call("system.ping", {{"clientVersion", "test"}});
    REQUIRE(ping);
    CHECK((*ping)["protocolVersion"] == 1);
    CHECK((*ping)["clientAuthorized"] == true);
    CHECK(client->server().pid == ::GetCurrentProcessId());
}

TEST_CASE("unsigned clients are rejected when signatures are required", "[service][ipc][security]") {
    Fixture f;
    auto cfg = f.config();
    cfg.clients.require_signature = true;
    cfg.clients.expected_signer_sha256 = std::string(64, 'a');
    f.start(std::move(cfg));
    auto client = f.connect();
    const auto r = client->call("system.ping");
    REQUIRE_FALSE(r);
    CHECK(r.error().code == Errc::access_denied);
    // The server closes the connection after the rejection.
    for (int i = 0; i < 50 && client->connected(); ++i) ::Sleep(20);
    CHECK_FALSE(client->connected());
}

TEST_CASE("unsigned clients outside every trusted directory are rejected", "[service][ipc][security]") {
    Fixture f;
    auto cfg = f.config();
    REQUIRE_FALSE(cfg.clients.require_signature);  // UNMARK_ALLOW_UNSIGNED_CLIENTS semantics
    cfg.clients.trusted_directories = {f.root + L"\\Program Files\\Unmark"};  // not where this client runs
    f.start(std::move(cfg));
    auto client = f.connect();
    const auto r = client->call("system.ping");
    REQUIRE_FALSE(r);
    CHECK(r.error().code == Errc::access_denied);
    for (int i = 0; i < 50 && client->connected(); ++i) ::Sleep(20);
    CHECK_FALSE(client->connected());
}

TEST_CASE("client authorization policy", "[service][security]") {
    ClientIdentity id;
    id.image_path = L"C:\\Program Files\\Unmark\\Unmark.exe";
    id.signature.trusted = true;
    id.signature.signer_sha256 = "abcd";
    ClientPolicy policy;
    policy.expected_signer_sha256 = "ABCD";
    policy.trusted_directories = {L"C:\\Program Files\\Unmark"};
    CHECK(authorize_client(id, policy));

    auto other_dir = id;
    other_dir.image_path = L"C:\\Users\\me\\Downloads\\Unmark.exe";  // a copied signed binary + planted DLLs
    CHECK(authorize_client(other_dir, policy).error().code == Errc::access_denied);
    auto other_signer = id;
    other_signer.signature.signer_sha256 = "ffff";
    CHECK_FALSE(authorize_client(other_signer, policy));
    auto unsigned_client = id;
    unsigned_client.signature.trusted = false;
    CHECK_FALSE(authorize_client(unsigned_client, policy));
    auto system = unsigned_client;
    system.local_system = true;
    CHECK(authorize_client(system, policy));
    ClientPolicy unsigned_service;
    CHECK_FALSE(authorize_client(id, unsigned_service));  // no signer to pin: nobody is trusted

    // Unsigned clients allowed (UNMARK_ALLOW_UNSIGNED_CLIENTS): the install location still decides.
    ClientPolicy unsigned_clients;
    unsigned_clients.require_signature = false;
    unsigned_clients.trusted_directories = {L"C:\\Program Files\\Unmark"};
    CHECK(authorize_client(unsigned_client, unsigned_clients));
    auto unsigned_elsewhere = unsigned_client;
    unsigned_elsewhere.image_path = L"C:\\Users\\me\\Downloads\\Unmark.exe";
    CHECK(authorize_client(unsigned_elsewhere, unsigned_clients).error().code == Errc::access_denied);
    auto unsigned_unc = unsigned_client;
    unsigned_unc.image_path = L"\\\\server\\share\\Unmark\\Unmark.exe";
    CHECK(authorize_client(unsigned_unc, unsigned_clients).error().code == Errc::access_denied);
    auto unsigned_system = unsigned_elsewhere;
    unsigned_system.local_system = true;
    CHECK(authorize_client(unsigned_system, unsigned_clients));
    unsigned_clients.trusted_directories.clear();
    CHECK_FALSE(authorize_client(unsigned_client, unsigned_clients));  // no trusted directory: nobody

    const auto self = verify_authenticode(L"C:\\Windows\\System32\\notepad.exe");
    if (self.trusted) {  // catalog-signed binaries have no embedded signature on some builds
        CHECK_FALSE(self.signer_sha256.empty());
    }
}

TEST_CASE("protocol violations are answered or disconnect the client", "[service][ipc]") {
    Fixture f;
    f.start(f.config());
    auto client = f.connect();
    // Unknown method, malformed JSON, invalid params, batches.
    CHECK(client->call("nope.nothing").error().code == Errc::unsupported);
    const auto parse = client->call_raw("{not json", std::chrono::seconds(10));
    REQUIRE(parse);
    CHECK(Json::parse(*parse)["error"]["code"] == ipc::rpc_error::parse_error);
    CHECK(client->call("sessions.get", {{"sessionId", "seven"}}).error().code == Errc::invalid_argument);
    CHECK(client->call("sessions.list", {{"bogus", 1}}).error().code == Errc::invalid_argument);
    const auto batch = client->call_raw(
        R"([{"jsonrpc":"2.0","id":1,"method":"system.ping"},{"jsonrpc":"2.0","id":2,"method":"nope"},{"jsonrpc":"2.0","method":"system.ping"}])",
        std::chrono::seconds(10));
    REQUIRE(batch);
    const auto arr = Json::parse(*batch);
    REQUIRE(arr.is_array());
    CHECK(arr.size() == 2);  // the notification gets no reply
    const auto deep = std::string(100, '[') + std::string(100, ']');
    const auto too_deep = client->call_raw(deep, std::chrono::seconds(10));
    REQUIRE(too_deep);
    CHECK(Json::parse(*too_deep).contains("error"));
    // A frame header announcing more than 8 MiB cannot be resynchronized: disconnect.
    const char header[4] = {'\x00', '\x00', '\x00', '\x10'};  // 256 MiB
    REQUIRE(client->send_raw(std::string_view(header, 4)));
    for (int i = 0; i < 100 && client->connected(); ++i) ::Sleep(20);
    CHECK_FALSE(client->connected());
    // The server is unaffected.
    auto again = f.connect();
    CHECK(again->call("system.ping"));
}

TEST_CASE("standard users are read-only and only see their own sessions", "[service][security]") {
    Fixture f;
    f.start(f.config());
    auto& core = f.host->core();
    // Two sessions: one of the caller, one of another user.
    const auto me = security::current_user_sid().value();
    db::SessionRepository sessions(core.database());
    InstallSession mine;
    mine.display_name = L"Mine";
    mine.user_sid = me;
    mine.state = SessionState::completed;
    mine.started_at = now_filetime();
    REQUIRE(sessions.insert(mine));
    InstallSession theirs = mine;
    theirs.id = 0;
    theirs.uuid.clear();
    theirs.display_name = L"Theirs";
    theirs.user_sid = L"S-1-5-21-1-2-3-1001";
    REQUIRE(sessions.insert(theirs));

    ClientContext user;
    user.client.identity.user_sid = me;
    user.client.identity.admin_capable = false;
    core.authorize(user);
    CHECK_FALSE(user.may_call_privileged);
    CHECK_FALSE(user.sees_all_users);

    auto call = [&](ClientContext& c, const std::string& m, Json p) {
        return core.handle(ipc::make_request(std::int64_t{1}, m, std::move(p)), c);
    };
    const auto listed = call(user, "sessions.list", Json::object());
    REQUIRE(listed.result);
    CHECK((*listed.result)["total"] == 1);
    CHECK((*listed.result)["items"][0]["displayName"] == "Mine");
    CHECK(call(user, "sessions.get", {{"sessionId", theirs.id}}).error->code == ipc::rpc_error::not_found);
    CHECK(call(user, "sessions.get", {{"sessionId", mine.id}}).result);
    // Every state-changing method is refused.
    for (const char* m : {"tracking.begin", "uninstall.plan", "sessions.delete", "quarantine.purge", "leftovers.remove"}) {
        CHECK(call(user, m, Json::object()).error->code == ipc::rpc_error::unauthorized);
    }
    CHECK(call(user, "audit.query", Json::object()).error->code == ipc::rpc_error::unauthorized);
    CHECK(call(user, "audit.query", {{"sessionId", mine.id}}).result);
    CHECK(call(user, "quarantine.list", {{"sessionId", theirs.id}}).error->code == ipc::rpc_error::not_found);

    ClientContext admin;
    admin.client.identity.user_sid = me;
    admin.client.identity.admin_capable = true;
    core.authorize(admin);
    CHECK(admin.may_call_privileged);
    CHECK((*call(admin, "sessions.list", Json::object()).result)["total"] == 2);
}

TEST_CASE("track, plan, uninstall with a lock prompt, restore and audit over the pipe", "[service][ipc][e2e]") {
    Fixture f;
    f.start(f.config());
    Inbox inbox;
    auto client = f.connect(inbox.sink());
    REQUIRE(client->call("events.subscribe", Json::object()));

    // ---- tracked install ----
    const auto begun = client->call("tracking.begin", {{"displayName", "Contoso Tool"}, {"captureEtw", false}});
    UM_REQUIRE_OK(begun);
    const auto sid = (*begun)["sessionId"].get<std::int64_t>();
    CHECK(client->call("tracking.begin", {{"displayName", "second"}}).error().code == Errc::busy);
    test::write_text(f.install_dir + L"\\tool.exe", "MZ tool");
    test::write_text(f.install_dir + L"\\busy.dat", "held open later");
    test::write_text(f.install_dir + L"\\config\\settings.ini", "[a]\nb=1\n");
    f.reg.set_sz(L"Box\\Software\\Contoso\\Tool", L"InstallDir", f.install_dir);
    const std::wstring uninstall_key = L"Box\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ContosoTool";
    f.reg.set_sz(uninstall_key, L"DisplayName", L"Contoso Tool");
    f.reg.set_sz(uninstall_key, L"Publisher", L"Contoso");
    f.reg.set_sz(uninstall_key, L"InstallLocation", f.install_dir);
    const auto ended = client->call("tracking.end", {{"sessionId", sid}});
    REQUIRE(ended);
    CHECK((*ended)["state"] == "completed");

    const auto files = client->call("sessions.artifacts", {{"sessionId", sid}, {"category", "file"}});
    REQUIRE(files);
    CHECK((*files)["total"].get<int>() >= 3);

    // ---- plan ----
    const auto plan = client->call("uninstall.plan", {{"sessionId", sid}});
    REQUIRE(plan);
    const auto run_id = (*plan)["runId"].get<std::int64_t>();
    CHECK((*plan)["items"].size() >= 4);

    // ---- execute while one file is held open: the service asks, the client answers ----
    HANDLE held = ::CreateFileW((f.install_dir + L"\\busy.dat").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    REQUIRE(held != INVALID_HANDLE_VALUE);
    // Without ETW the vendor keys only correlate by name: low confidence, so the user has to
    // confirm them explicitly (nothing low-confidence is ever selected by default).
    Json confirmed = Json::array();
    for (const auto& item : (*plan)["items"]) {
        if (item["category"] == "registry" && item["requiresConfirmation"] == true) {
            CHECK(item["defaultSelected"] == false);
            confirmed.push_back(item["itemId"]);
        }
    }
    CHECK_FALSE(confirmed.empty());
    const auto started = client->call("uninstall.execute",
                                      {{"runId", run_id},
                                       {"confirmedItemIds", confirmed},
                                       {"options", {{"lockingApps", "prompt"}, {"allowRebootCleanup", false}}}});
    REQUIRE(started);
    CHECK((*started)["state"] == "running");
    CHECK(client->call("tracking.begin", {{"displayName", "during uninstall"}}).error().code == Errc::busy);
    const auto prompt = inbox.wait_for("event.prompt", std::chrono::seconds(60));
    REQUIRE(prompt);
    CHECK((*prompt)["runId"] == run_id);
    CHECK((*prompt)["kind"] == "locked_files");
    const auto status = client->call("uninstall.status", {{"runId", run_id}});
    REQUIRE(status);
    CHECK((*status)["state"] == "awaiting_input");
    CHECK(client->call("uninstall.respond", {{"runId", run_id}, {"promptId", 999999}, {"decision", "skip"}})
              .error()
              .code == Errc::conflict);
    REQUIRE(client->call("uninstall.respond",
                         {{"runId", run_id}, {"promptId", (*prompt)["promptId"]}, {"decision", "skip"}}));
    const auto done = inbox.wait_for("event.runCompleted", std::chrono::seconds(120));
    REQUIRE(done);
    ::CloseHandle(held);
    CHECK(inbox.wait_for("event.uninstallProgress", std::chrono::seconds(1)));

    const auto final_status = client->call("uninstall.status", {{"runId", run_id}});
    REQUIRE(final_status);
    const auto state = (*final_status)["state"].get<std::string>();
    INFO("plan: " << ipc::dump_json((*plan)["items"]));
    INFO("results: " << ipc::dump_json((*final_status)["results"]));
    CHECK((state == "completed" || state == "completed_with_warnings"));
    CHECK_FALSE(std::filesystem::exists(f.install_dir + L"\\tool.exe"));
    CHECK(std::filesystem::exists(f.install_dir + L"\\busy.dat"));  // skipped: it was in use
    CHECK_FALSE(f.reg.key_exists(L"Box\\Software\\Contoso\\Tool"));

    // ---- quarantine + 1-click restore ----
    const auto q = client->call("quarantine.list", {{"runId", run_id}});
    REQUIRE(q);
    CHECK((*q)["total"].get<int>() >= 2);
    const auto restored = client->call("quarantine.restore", {{"runId", run_id}});
    REQUIRE(restored);
    for (const auto& r : (*restored)["results"]) CHECK(r["outcome"] != "failure");
    CHECK(test::read_text(f.install_dir + L"\\tool.exe") == "MZ tool");
    CHECK(f.reg.get_sz(L"Box\\Software\\Contoso\\Tool", L"InstallDir") == f.install_dir);

    // ---- audit trail ----
    const auto audit = client->call("audit.query", {{"sessionId", sid}, {"verifyChain", true}, {"limit", 1000}});
    REQUIRE(audit);
    CHECK((*audit)["chainValid"] == true);
    bool saw_execute = false, saw_respond = false;
    for (const auto& e : (*audit)["items"]) {
        saw_execute = saw_execute || e["action"] == "uninstall.execute";
        saw_respond = saw_respond || e["action"] == "uninstall.respond";
    }
    CHECK(saw_execute);
    CHECK(saw_respond);
    const auto st = client->call("system.status");
    REQUIRE(st);
    CHECK((*st)["database"]["auditChainValid"] == true);
}

TEST_CASE("leftover removal only accepts the service's own findings", "[service][ipc][security]") {
    Fixture f;
    f.start(f.config());
    auto client = f.connect();
    const auto begun = client->call("tracking.begin", {{"displayName", "Fabrikam Notes"}, {"captureEtw", false}});
    UM_REQUIRE_OK(begun);
    const auto sid = (*begun)["sessionId"].get<std::int64_t>();
    test::write_text(f.root + L"\\Program Files\\Fabrikam\\Notes\\notes.exe", "MZ");
    REQUIRE(client->call("tracking.end", {{"sessionId", sid}}));
    // The application later creates runtime data the manifest cannot know about.
    test::write_text(f.root + L"\\AppData\\Fabrikam\\Notes\\cache.db", "runtime data");

    CHECK(client->call("leftovers.remove", {{"sessionId", sid}, {"findingIds", {1}}}).error().code ==
          Errc::invalid_argument);  // nothing scanned yet: ids mean nothing
    const auto scan = client->call("leftovers.scan", {{"sessionId", sid}});
    REQUIRE(scan);
    std::optional<std::int64_t> id;
    for (const auto& fnd : (*scan)["findings"]) {
        if (str::icontains(str::to_wide(fnd["path"].get<std::string>()), L"Fabrikam")) id = fnd["findingId"].get<std::int64_t>();
    }
    REQUIRE(id);
    // Clients cannot smuggle paths in: unknown members are rejected outright.
    CHECK(client->call("leftovers.remove", {{"sessionId", sid}, {"findingIds", {*id}}, {"paths", {"C:\\Windows"}}})
              .error()
              .code == Errc::invalid_argument);
    const auto removed = client->call("leftovers.remove", {{"sessionId", sid}, {"findingIds", {*id}}});
    REQUIRE(removed);
    CHECK((*removed)["results"][0]["outcome"] == "success");
    CHECK_FALSE(std::filesystem::exists(f.root + L"\\AppData\\Fabrikam\\Notes\\cache.db"));
}

TEST_CASE("work interrupted by a service stop is recovered at the next start", "[service]") {
    Fixture f;
    auto cfg = f.config();
    f.start(cfg);
    {
        auto client = f.connect();
        UM_REQUIRE_OK(client->call("tracking.begin", {{"displayName", "Interrupted"}, {"captureEtw", false}}));
    }
    // Simulate a crash: the session row stays 'tracking' (stop() would cancel it cleanly).
    {
        db::SessionRepository sessions(f.host->core().database());
        db::SessionFilter flt;
        flt.state = SessionState::tracking;
        REQUIRE(sessions.count(flt).value() == 1);
    }
    f.host->stop();
    f.host.reset();
    {
        auto db = db::Database::open(cfg.core.state_dir / L"db" / L"unmark.db");
        REQUIRE(db);
        db::SessionRepository sessions(*db);
        db::SessionFilter flt;
        flt.state = SessionState::cancelled;
        CHECK(sessions.count(flt).value() == 1);  // a clean stop cancels tracking
    }
    f.start(cfg);
    auto client = f.connect();
    const auto st = client->call("system.status");
    REQUIRE(st);
    CHECK((*st)["database"]["auditChainValid"] == true);  // the anchor matches after restart
}

namespace {
HANDLE raw_connect(const std::wstring& pipe) {
    for (int i = 0; i < 50; ++i) {
        HANDLE h = ::CreateFileW(pipe.c_str(), ipc::k_client_pipe_access, 0, nullptr, OPEN_EXISTING,
                                 SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (h != INVALID_HANDLE_VALUE) return h;
        if (::GetLastError() != ERROR_PIPE_BUSY) return INVALID_HANDLE_VALUE;
        ::WaitNamedPipeW(pipe.c_str(), 100);
    }
    return INVALID_HANDLE_VALUE;
}

// True once the server has dropped the connection (a read fails instead of blocking).
bool dropped_within(HANDLE h, DWORD ms) {
    const auto deadline = ::GetTickCount64() + ms;
    while (::GetTickCount64() < deadline) {
        DWORD avail = 0;
        if (!::PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr)) return true;
        ::Sleep(25);
    }
    return false;
}
}  // namespace

TEST_CASE("silent connections are dropped and pending connections are limited", "[service][ipc][security]") {
    Fixture f;
    auto cfg = f.config();
    cfg.pipe.handshake_timeout = std::chrono::milliseconds(400);
    cfg.pipe.max_pending_per_process = 2;
    f.start(std::move(cfg));

    // A client that connects and never speaks loses its slot at the handshake deadline.
    HANDLE silent = raw_connect(f.pipe);
    REQUIRE(silent != INVALID_HANDLE_VALUE);
    CHECK_FALSE(dropped_within(silent, 100));
    CHECK(dropped_within(silent, 3000));
    ::CloseHandle(silent);

    // One process cannot hold more than two unidentified connections.
    HANDLE a = raw_connect(f.pipe);
    HANDLE b = raw_connect(f.pipe);
    HANDLE c = raw_connect(f.pipe);
    REQUIRE(a != INVALID_HANDLE_VALUE);
    REQUIRE(b != INVALID_HANDLE_VALUE);
    if (c != INVALID_HANDLE_VALUE) {
        CHECK(dropped_within(c, 300));  // refused right after the connect
        ::CloseHandle(c);
    }
    CHECK_FALSE(dropped_within(a, 100));
    ::CloseHandle(a);
    ::CloseHandle(b);
    // Identified clients are unaffected.
    auto client = f.connect();
    CHECK(client->call("system.ping"));
}

TEST_CASE("ids, run ownership and lock queries are validated", "[service][security]") {
    Fixture f;
    f.start(f.config());
    auto& core = f.host->core();
    ClientContext admin;
    admin.client.identity.user_sid = security::current_user_sid().value();
    admin.client.identity.admin_capable = true;
    core.authorize(admin);
    auto call = [&](ClientContext& c, const std::string& m, Json p) {
        return core.handle(ipc::make_request(std::int64_t{1}, m, std::move(p)), c);
    };
    // Id 0 never addresses the placeholder of a tracking.begin still in progress.
    for (const char* m : {"tracking.end", "tracking.cancel"}) {
        CHECK(call(admin, m, {{"sessionId", 0}}).error->code == ipc::rpc_error::invalid_params);
    }
    CHECK(call(admin, "tracking.attachProcess", {{"sessionId", 0}, {"pid", 4}}).error->code ==
          ipc::rpc_error::invalid_params);

    // Another user's run looks exactly like a run that does not exist.
    db::SessionRepository sessions(core.database());
    InstallSession theirs;
    theirs.display_name = L"Theirs";
    theirs.user_sid = L"S-1-5-21-1-2-3-1001";
    theirs.state = SessionState::completed;
    theirs.started_at = now_filetime();
    REQUIRE(sessions.insert(theirs));
    db::RunRepository runs(core.database());
    db::UninstallRun run;
    run.session_id = theirs.id;
    run.plan_json = R"({"items":[]})";
    run.created_at = now_filetime();
    REQUIRE(runs.insert(run));
    ClientContext user;
    user.client.identity.user_sid = admin.client.identity.user_sid;
    {
        // The identification token the pipe server would hold for this client.
        HANDLE primary = nullptr;
        REQUIRE(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &primary));
        HANDLE ident = nullptr;
        REQUIRE(::DuplicateTokenEx(primary, TOKEN_QUERY, nullptr, SecurityIdentification, TokenImpersonation, &ident));
        ::CloseHandle(primary);
        user.client.token.reset(ident);
    }
    core.authorize(user);
    const auto foreign = call(user, "uninstall.status", {{"runId", run.id}});
    const auto missing = call(user, "uninstall.status", {{"runId", run.id + 1000}});
    REQUIRE(foreign.error);
    REQUIRE(missing.error);
    CHECK(foreign.error->code == missing.error->code);
    CHECK(foreign.error->message.find("session") == std::string::npos);

    // A planned run is cancelled atomically (and only once).
    CHECK(call(admin, "uninstall.cancel", {{"runId", run.id}}).result);
    CHECK(call(admin, "uninstall.cancel", {{"runId", run.id}}).error->code == ipc::rpc_error::conflict);

    // locks.query refuses links and reports locks of the real object.
    std::filesystem::create_directories(f.dir.path() / L"target");
    test::write_text(f.dir.path() / L"target\\held.txt", "x");
    REQUIRE(fs::create_junction((f.dir.path() / L"link").wstring(), (f.dir.path() / L"target").wstring()));
    CHECK(call(user, "locks.query", {{"paths", {str::to_utf8((f.dir.path() / L"link").wstring())}}}).error->code ==
          ipc::rpc_error::invalid_params);
    HANDLE held = ::CreateFileW((f.dir.path() / L"target\\held.txt").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    REQUIRE(held != INVALID_HANDLE_VALUE);
    const auto locks = call(user, "locks.query", {{"paths", {str::to_utf8((f.dir.path() / L"target\\held.txt").wstring())}}});
    ::CloseHandle(held);
    REQUIRE(locks.result);
    bool self = false;
    for (const auto& p : (*locks.result)["processes"]) self = self || p["pid"] == ::GetCurrentProcessId();
    CHECK(self);
}

TEST_CASE("state directory verification (policy trusting the test user)", "[service][security]") {
    // The production policy needs elevation; the same logic runs here with a descriptor that
    // grants the current user full control and treats that user as trusted. "Untrusted" is
    // then anything another principal could write, or a link.
    test::TempDir dir;
    const auto me = security::current_user_sid().value();
    StateDirectoryPolicy policy;
    policy.sddl = L"O:" + me + L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + L")";
    policy.extra_trusted_sids = {me};
    auto asides = [&] {
        int n = 0;
        for (const auto& e : std::filesystem::directory_iterator(dir.path())) {
            if (e.path().filename().wstring().find(L".untrusted-") != std::wstring::npos) ++n;
        }
        return n;
    };
    const auto state = dir.path() / L"state";

    SECTION("created fresh, then kept with its content") {
        REQUIRE(secure_state_directory(state, policy));
        test::write_text(state / L"db\\unmark.db", "ours");
        REQUIRE(secure_state_directory(state, policy));
        CHECK(asides() == 0);
        CHECK(test::read_text(state / L"db\\unmark.db") == "ours");
    }
    SECTION("a child that grants Everyone write access is moved aside with the tree") {
        REQUIRE(secure_state_directory(state, policy));
        std::filesystem::create_directories(state / L"vault");
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            (L"D:P(A;OICI;FA;;;" + me + L")(A;OICI;0x1301BF;;;WD)").c_str(), SDDL_REVISION_1, &sd, nullptr));
        BOOL present = FALSE, defaulted = FALSE;
        PACL dacl = nullptr;
        ::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
        std::wstring v = (state / L"vault").wstring();
        REQUIRE(::SetNamedSecurityInfoW(v.data(), SE_FILE_OBJECT,
                                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                        nullptr, dacl, nullptr) == ERROR_SUCCESS);
        ::LocalFree(sd);
        REQUIRE(secure_state_directory(state, policy));
        CHECK(asides() == 1);
        CHECK(std::filesystem::exists(state));
        CHECK_FALSE(std::filesystem::exists(state / L"vault"));
    }
    SECTION("a junction inside the tree is moved aside with it") {
        REQUIRE(secure_state_directory(state, policy));
        std::filesystem::create_directories(dir.path() / L"elsewhere");
        REQUIRE(fs::create_junction((state / L"db").wstring(), (dir.path() / L"elsewhere").wstring()));
        REQUIRE(secure_state_directory(state, policy));
        CHECK(asides() == 1);
        CHECK_FALSE(std::filesystem::exists(state / L"db"));
        CHECK(std::filesystem::exists(dir.path() / L"elsewhere"));  // the link target is untouched
    }
    SECTION("an existing directory that other users may write to is not trusted") {
        std::filesystem::create_directories(state);
        test::write_text(state / L"db\\unmark.db", "planted");
        // Shared like a folder below a world-writable parent (the inherited TEMP ACL is not
        // shared everywhere: an elevated runner's TEMP is admin-only).
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            (L"D:P(A;OICI;FA;;;" + me + L")(A;OICI;0x1301BF;;;BU)").c_str(), SDDL_REVISION_1, &sd, nullptr));
        BOOL present = FALSE, defaulted = FALSE;
        PACL dacl = nullptr;
        ::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
        std::wstring s = state.wstring();
        REQUIRE(::SetNamedSecurityInfoW(s.data(), SE_FILE_OBJECT,
                                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                        nullptr, dacl, nullptr) == ERROR_SUCCESS);
        ::LocalFree(sd);
        REQUIRE(secure_state_directory(state, policy));
        CHECK(asides() == 1);
        CHECK_FALSE(std::filesystem::exists(state / L"db\\unmark.db"));
    }
}

TEST_CASE("a state directory a non-admin could have prepared is moved aside", "[service][security][admin]") {
    UNMARK_REQUIRE_ELEVATION();
    test::TempDir dir;
    const auto me = security::current_user_sid().value();
    auto set_owner_to_me = [&](const std::filesystem::path& p) {
        PSID sid = nullptr;
        REQUIRE(::ConvertStringSidToSidW(me.c_str(), &sid));
        std::wstring s = p.wstring();
        const DWORD rc = ::SetNamedSecurityInfoW(s.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid, nullptr,
                                                 nullptr, nullptr);
        ::LocalFree(sid);
        REQUIRE(rc == ERROR_SUCCESS);
    };
    auto asides = [&] {
        int n = 0;
        for (const auto& e : std::filesystem::directory_iterator(dir.path())) {
            if (e.path().filename().wstring().find(L".untrusted-") != std::wstring::npos) ++n;
        }
        return n;
    };

    SECTION("a planted file owned by a user") {
        const auto state = dir.path() / L"state";
        test::write_text(state / L"db\\unmark.db", "planted");
        set_owner_to_me(state / L"db\\unmark.db");
        REQUIRE(secure_state_directory(state));
        CHECK(asides() == 1);
        CHECK_FALSE(std::filesystem::exists(state / L"db\\unmark.db"));
        CHECK(std::filesystem::exists(state));
    }
    SECTION("a directory that grants users write access") {
        const auto state = dir.path() / L"state2";
        std::filesystem::create_directories(state / L"vault");
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;FA;;;BA)(A;OICI;0x1301BF;;;BU)",
                                                                       SDDL_REVISION_1, &sd, nullptr));
        BOOL present = FALSE, defaulted = FALSE;
        PACL dacl = nullptr;
        ::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
        std::wstring v = (state / L"vault").wstring();
        REQUIRE(::SetNamedSecurityInfoW(v.data(), SE_FILE_OBJECT,
                                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                        nullptr, dacl, nullptr) == ERROR_SUCCESS);
        ::LocalFree(sd);
        REQUIRE(secure_state_directory(state));
        CHECK(asides() == 1);
        CHECK_FALSE(std::filesystem::exists(state / L"vault"));
    }
    SECTION("an admin-only tree is kept") {
        const auto state = dir.path() / L"state3";
        REQUIRE(secure_state_directory(state));  // created by this process
        test::write_text(state / L"db\\unmark.db", "ours");
        REQUIRE(secure_state_directory(state));
        CHECK(asides() == 0);
        CHECK(test::read_text(state / L"db\\unmark.db") == "ours");
    }
}

TEST_CASE("an audit integrity violation survives restarts and freezes the anchor", "[service][security]") {
    Fixture f;
    auto cfg = f.config();
    f.start(cfg);
    {
        auto client = f.connect();
        UM_REQUIRE_OK(client->call("tracking.begin", {{"displayName", "Anchor"}, {"captureEtw", false}}));
    }
    f.host->stop();
    f.host.reset();
    // Simulate a detected violation (as audit.query or startup verification would record it).
    f.reg.set_dword(L"Anchor", L"AuditTampered", 1);
    const auto anchor_before = f.reg.get_binary(L"Anchor", L"AuditAnchor");
    REQUIRE(anchor_before);
    f.start(cfg);
    auto client = f.connect();
    auto st = client->call("system.status");
    REQUIRE(st);
    CHECK((*st)["database"]["auditChainValid"] == false);
    UM_REQUIRE_OK(client->call("tracking.begin", {{"displayName", "after"}, {"captureEtw", false}}));  // appends rows
    ::Sleep(700);  // a few maintenance ticks
    CHECK(f.reg.get_binary(L"Anchor", L"AuditAnchor") == anchor_before);  // never advanced over a bad chain
    f.host->stop();
    f.host.reset();
    f.start(cfg);
    client = f.connect();
    st = client->call("system.status");
    REQUIRE(st);
    CHECK((*st)["database"]["auditChainValid"] == false);  // a restart does not launder it
}

TEST_CASE("administrators are recognised through a query-only identification token", "[service][security]") {
    // The pipe server keeps each client's token as a TOKEN_QUERY-only identification copy.
    // Admin detection must work on exactly that kind of token, for UAC-filtered tokens (via
    // the linked token) and for full administrator tokens (UAC off, elevated clients) alike.
    wil::unique_handle primary;
    REQUIRE(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &primary));
    HANDLE copy = nullptr;
    REQUIRE(::DuplicateTokenEx(primary.get(), TOKEN_QUERY, nullptr, SecurityIdentification, TokenImpersonation, &copy));
    wil::unique_handle query_only(copy);

    const auto via_primary = security::token_is_admin_capable(primary.get());
    const auto via_identification = security::token_is_admin_capable(query_only.get());
    REQUIRE(via_primary);
    REQUIRE(via_identification);
    CHECK(*via_identification == *via_primary);
    if (test::is_elevated()) {
        CHECK(*via_identification);  // a full (elevated) administrator token
    }
}
