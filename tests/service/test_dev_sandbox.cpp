// The developer sandbox (UNMARK_DEV_HARNESS builds only): its configuration can never reach
// the production pipe, state directory or audit anchor, and the real host serves it as the
// current user.

#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include "dev_sandbox.hpp"
#include "service_host.hpp"
#include "test_support.hpp"
#include "unmark/core/path.hpp"
#include "unmark/core/security.hpp"
#include "unmark/core/uuid.hpp"
#include "unmark/ipc/pipe_client.hpp"
#include "unmark/ipc/protocol.hpp"

using namespace unmark;
using namespace unmark::service;

namespace {

// Removes the per-sandbox anchor key the host creates below HKCU.
struct AnchorCleanup {
    std::wstring dir;
    ~AnchorCleanup() {
        const auto key = dev::sandbox_anchor_key(dir).substr(5);  // drop "HKCU\"
        ::RegDeleteTreeW(HKEY_CURRENT_USER, key.c_str());
        ::RegDeleteKeyW(HKEY_CURRENT_USER, key.c_str());
    }
};

}  // namespace

TEST_CASE("the developer sandbox never uses the production pipe or state directory", "[service][sandbox][security]") {
    test::TempDir tmp;
    const auto production_state = path::normalized_key(default_state_directory().wstring());

    const auto opts = dev::parse_sandbox_args({L"--sandbox", tmp.wstr()});
    REQUIRE(opts);
    const auto cfg = dev::sandbox_config(*opts);
    REQUIRE(cfg);
    CHECK(cfg->pipe.pipe_name == dev::k_default_pipe);
    CHECK_FALSE(str::iequals(cfg->pipe.pipe_name, ipc::k_pipe_name));
    CHECK(str::istarts_with(cfg->pipe.pipe_name, dev::k_pipe_prefix));
    const auto state = path::normalized_key(cfg->core.state_dir.wstring());
    CHECK(state == path::normalized_key(tmp.wstr() + L"\\state"));
    CHECK_FALSE(path::is_under(state, production_state, true));
    CHECK_FALSE(cfg->core.restrict_acl);
    CHECK(str::istarts_with(cfg->core.audit_anchor_key, dev::k_anchor_root));
    CHECK_FALSE(str::iequals(cfg->core.audit_anchor_key, k_state_key));
    CHECK_FALSE(cfg->clients.require_signature);
    CHECK(cfg->core.privileged_policy == PrivilegePolicy::administrators);
    if (!security::is_process_elevated()) {
        CHECK(cfg->core.tracking.use_usn == false);
        CHECK(cfg->core.tracking.capture_etw == false);
    }
    // One anchor per sandbox directory.
    test::TempDir other;
    CHECK(dev::sandbox_anchor_key(other.wstr()) != cfg->core.audit_anchor_key);

    // Pipe names: only "unmark-dev-<suffix>" is accepted, in either spelling.
    CHECK(dev::sandbox_pipe_name(L"unmark-dev-screens").value() == L"\\\\.\\pipe\\unmark-dev-screens");
    CHECK(dev::sandbox_pipe_name(L"\\\\.\\pipe\\unmark-dev-a.b_c-1").value() == L"\\\\.\\pipe\\unmark-dev-a.b_c-1");
    for (const wchar_t* bad : {L"unmark-service-v1", L"\\\\.\\pipe\\unmark-service-v1", L"unmark-dev-", L"unmark-dev",
                               L"dev-x", L"unmark-dev-a\\b", L"unmark-dev-a b", L"\\\\server\\pipe\\unmark-dev-x",
                               L"unmark-dev-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}) {
        INFO(str::to_utf8(bad));
        CHECK_FALSE(dev::sandbox_pipe_name(bad));
    }

    // The production state directory (or anything overlapping it) is refused as a sandbox.
    for (const auto& dir : {default_state_directory().wstring(), default_state_directory().wstring() + L"\\x",
                            std::wstring(path::parent(path::normalize(default_state_directory().wstring())))}) {
        INFO(str::to_utf8(dir));
        CHECK_FALSE(dev::sandbox_config(dev::SandboxOptions{dir}));
    }
    CHECK_FALSE(dev::sandbox_config(dev::SandboxOptions{L"relative\\dir"}));

    // Overrides.
    const auto sid = security::current_user_sid().value();
    auto custom = dev::parse_sandbox_args({L"--sandbox", tmp.wstr(), L"--pipe-name", L"unmark-dev-t1", L"--scan-root",
                                           tmp.wstr() + L"\\pf", L"--registry-root", L"HKCU\\Software\\UnmarkTests\\Box",
                                           L"--leftover-root", tmp.wstr() + L"\\appdata", L"--trust-client-dir",
                                           L"C:\\Tools"});
    REQUIRE(custom);
    const auto c2 = dev::sandbox_config(*custom);
    REQUIRE(c2);
    CHECK(c2->pipe.pipe_name == L"\\\\.\\pipe\\unmark-dev-t1");
    REQUIRE(c2->core.tracking.registry_roots.size() == 1);
    CHECK(c2->core.tracking.registry_roots[0].open_path == L"HKCU\\Software\\UnmarkTests\\Box");
    CHECK(c2->core.tracking.registry_roots[0].display_path == L"HKU\\" + sid + L"\\Software\\UnmarkTests\\Box");
    CHECK(c2->core.tracking.scan_roots == std::vector<std::wstring>{path::normalize(tmp.wstr() + L"\\pf")});
    CHECK(c2->core.leftover_file_roots == std::vector<std::wstring>{path::normalize(tmp.wstr() + L"\\appdata")});
    CHECK(c2->clients.trusted_directories.size() == 2);
    CHECK(c2->clients.trusted_directories[1] == L"C:\\Tools");

    CHECK_FALSE(dev::parse_sandbox_args({L"--pipe-name", L"unmark-dev-x"}));                       // no --sandbox
    CHECK_FALSE(dev::parse_sandbox_args({L"--sandbox"}));                                          // no value
    CHECK_FALSE(dev::parse_sandbox_args({L"--sandbox", tmp.wstr(), L"--bogus"}));
    auto hklm = dev::parse_sandbox_args({L"--sandbox", tmp.wstr(), L"--registry-root", L"HKLM\\SOFTWARE\\X"});
    REQUIRE(hklm);
    CHECK_FALSE(dev::sandbox_config(*hklm));
}

TEST_CASE("the developer sandbox host serves the current user", "[service][sandbox]") {
    test::TempDir tmp;
    AnchorCleanup cleanup{tmp.wstr()};
    const std::wstring suffix = L"test-" + str::to_wide(new_uuid()).substr(0, 8);
    auto opts = dev::parse_sandbox_args({L"--sandbox", tmp.wstr(), L"--pipe-name", L"unmark-dev-" + suffix});
    REQUIRE(opts);
    auto cfg = dev::sandbox_config(*opts);
    REQUIRE(cfg);
    cfg->tick_interval = std::chrono::milliseconds(200);
    const auto pipe = cfg->pipe.pipe_name;
    auto host = ServiceHost::start(std::move(*cfg));
    REQUIRE(host);

    ipc::ClientOptions o;
    o.pipe_name = pipe;
    o.verification.require_registered_service = false;
    o.verification.image_file_name.clear();
    o.verification.require_local_system = false;
    o.verification.expected_pid = ::GetCurrentProcessId();
    auto client = ipc::PipeClient::connect(std::move(o));
    REQUIRE(client);
    const auto ping = (*client)->call("system.ping");
    REQUIRE(ping);
    CHECK((*ping)["serviceVersion"] == UNMARK_VERSION_STRING);
    const auto status = (*client)->call("system.status");
    REQUIRE(status);
    CHECK((*status)["activeSessions"].empty());
    (*client)->close();
    (*host)->stop();
    CHECK(::GetFileAttributesW((tmp.wstr() + L"\\state\\db\\unmark.db").c_str()) != INVALID_FILE_ATTRIBUTES);
}
