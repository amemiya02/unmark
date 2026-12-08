// The client-side server check (anti pipe-squatting) as a pure decision over gathered facts.
// A non-elevated client can never open the LocalSystem service process, so the real service is
// normally verified from the SCM's facts alone.

#include <catch2/catch_test_macros.hpp>

#include "unmark/ipc/pipe_client.hpp"

using namespace unmark;
using namespace unmark::ipc;

namespace {

constexpr std::uint32_t k_pid = 4242;
constexpr const wchar_t* k_binary = L"\"C:\\Program Files\\Unmark\\0.1.1\\unmark-service.exe\"";

// What an elevated client sees: the process and its token are readable.
ServerFacts readable_process() {
    ServerFacts f;
    f.pid = k_pid;
    f.process_image = L"C:\\Program Files\\Unmark\\0.1.1\\unmark-service.exe";
    f.process_user_sid = L"S-1-5-18";
    f.service_pid = k_pid;
    f.service_binary_path = k_binary;
    f.service_account = L"LocalSystem";
    return f;
}

// What a standard or UAC-filtered client sees: OpenProcess is denied, the SCM answers.
ServerFacts access_denied() {
    auto f = readable_process();
    f.process_image.reset();
    f.process_user_sid.reset();
    return f;
}

}  // namespace

TEST_CASE("service binary paths from the SCM are parsed strictly", "[ipc][pipe_client]") {
    CHECK(image_from_service_binary_path(k_binary) == L"C:\\Program Files\\Unmark\\0.1.1\\unmark-service.exe");
    CHECK(image_from_service_binary_path(L"\"C:\\Program Files\\Unmark\\unmark-service.exe\" --service -x \"y z\"") ==
          L"C:\\Program Files\\Unmark\\unmark-service.exe");
    CHECK(image_from_service_binary_path(L"C:\\Unmark\\unmark-service.exe --service") ==
          L"C:\\Unmark\\unmark-service.exe");
    CHECK(image_from_service_binary_path(L"C:\\Unmark\\unmark-service.exe") == L"C:\\Unmark\\unmark-service.exe");
    // Unquoted with spaces: only the part before the first space is the executable.
    CHECK(image_from_service_binary_path(L"C:\\Program Files\\Unmark\\unmark-service.exe") == L"C:\\Program");
    for (const wchar_t* bad : {L"", L"\"", L"\"\"", L"\"C:\\Unmark\\unmark-service.exe", L" C:\\Unmark\\unmark-service.exe",
                               L"unmark-service.exe", L"\"unmark-service.exe\"", L"C:\\a\"b\"\\unmark-service.exe"}) {
        CHECK_FALSE(image_from_service_binary_path(bad));
    }
}

TEST_CASE("the server check accepts the registered service", "[ipc][pipe_client][security]") {
    const ServerVerification policy;  // production defaults

    SECTION("process readable (elevated client)") {
        const auto id = evaluate_server(readable_process(), policy);
        REQUIRE(id);
        CHECK(id->pid == k_pid);
        CHECK(id->image_path == L"C:\\Program Files\\Unmark\\0.1.1\\unmark-service.exe");
        CHECK(id->user_sid == L"S-1-5-18");
    }
    SECTION("process readable, token not readable: the SCM account decides") {
        auto f = readable_process();
        f.process_user_sid.reset();
        CHECK(evaluate_server(f, policy));
        f.service_account = L"NT AUTHORITY\\LocalService";
        CHECK(evaluate_server(f, policy).error().code == Errc::integrity_violation);
    }
    SECTION("access denied: the SCM configuration vouches for the service") {
        const auto id = evaluate_server(access_denied(), policy);
        REQUIRE(id);
        CHECK(id->pid == k_pid);
        CHECK(id->image_path == L"C:\\Program Files\\Unmark\\0.1.1\\unmark-service.exe");
        CHECK_FALSE(id->user_sid);
    }
    SECTION("access denied, quoted binary path with arguments") {
        auto f = access_denied();
        f.service_binary_path = L"\"C:\\Program Files\\Unmark\\0.1.1\\UNMARK-SERVICE.EXE\" --service";
        const auto id = evaluate_server(f, policy);
        REQUIRE(id);
        CHECK(id->image_path == L"C:\\Program Files\\Unmark\\0.1.1\\UNMARK-SERVICE.EXE");
    }
    SECTION("access denied, other spellings of LocalSystem") {
        for (const wchar_t* account : {L"localsystem", L".\\LocalSystem", L"NT AUTHORITY\\SYSTEM"}) {
            auto f = access_denied();
            f.service_account = account;
            CHECK(evaluate_server(f, policy));
        }
    }
}

TEST_CASE("the server check rejects anything the SCM does not vouch for", "[ipc][pipe_client][security]") {
    const ServerVerification policy;

    SECTION("pipe server PID is not the service's (a squatter)") {
        for (auto f : {readable_process(), access_denied()}) {
            f.service_pid = k_pid + 1;
            const auto r = evaluate_server(f, policy);
            REQUIRE_FALSE(r);
            CHECK(r.error().code == Errc::integrity_violation);
        }
    }
    SECTION("the service's PID is unknown") {
        auto f = access_denied();
        f.service_pid.reset();
        CHECK_FALSE(evaluate_server(f, policy));
    }
    SECTION("process readable but not unmark-service.exe") {
        auto f = readable_process();
        f.process_image = L"C:\\Users\\me\\Downloads\\evil.exe";
        CHECK(evaluate_server(f, policy).error().code == Errc::integrity_violation);
    }
    SECTION("process readable but its token is not LocalSystem") {
        auto f = readable_process();
        f.process_user_sid = L"S-1-5-21-1-2-3-1001";
        CHECK(evaluate_server(f, policy).error().code == Errc::integrity_violation);
    }
    SECTION("access denied and the SCM image is not unmark-service.exe") {
        auto f = access_denied();
        f.service_binary_path = L"\"C:\\Program Files\\Other\\other-service.exe\"";
        CHECK(evaluate_server(f, policy).error().code == Errc::integrity_violation);
        f.service_binary_path = L"\"C:\\Program Files\\Unmark\\unmark-service.exe.evil.exe\"";
        CHECK_FALSE(evaluate_server(f, policy));
    }
    SECTION("access denied and the SCM account is not LocalSystem") {
        for (const wchar_t* account : {L"NT AUTHORITY\\LocalService", L".\\someone", L""}) {
            auto f = access_denied();
            f.service_account = account;
            CHECK(evaluate_server(f, policy).error().code == Errc::integrity_violation);
        }
        auto f = access_denied();
        f.service_account.reset();
        CHECK_FALSE(evaluate_server(f, policy));
        // LocalSystem is required on the SCM-only path even if the policy does not ask for it.
        auto relaxed = policy;
        relaxed.require_local_system = false;
        f.service_account = L"NT AUTHORITY\\NetworkService";
        CHECK_FALSE(evaluate_server(f, relaxed));
    }
    SECTION("access denied and the SCM binary path cannot be parsed") {
        for (const wchar_t* path : {L"", L"\"C:\\Program Files\\Unmark\\unmark-service.exe",
                                    L"C:\\Program Files\\Unmark\\unmark-service.exe", L"unmark-service.exe"}) {
            auto f = access_denied();
            f.service_binary_path = path;
            CHECK(evaluate_server(f, policy).error().code == Errc::integrity_violation);
        }
        auto f = access_denied();
        f.service_binary_path.reset();
        CHECK_FALSE(evaluate_server(f, policy));
    }
    SECTION("access denied without the registered-service anchor") {
        ServerVerification no_anchor;
        no_anchor.require_registered_service = false;
        auto f = access_denied();
        f.service_pid.reset();  // not gathered under this policy
        const auto r = evaluate_server(f, no_anchor);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::access_denied);
        // Even with valid-looking SCM facts at hand: without the anchor they prove nothing.
        CHECK_FALSE(evaluate_server(access_denied(), no_anchor));
        // The test policy (an in-process server, no SCM) still works when the process is readable.
        ServerVerification test_policy;
        test_policy.require_registered_service = false;
        test_policy.image_file_name.clear();
        test_policy.require_local_system = false;
        test_policy.expected_pid = k_pid;
        auto own = readable_process();
        own.process_user_sid = L"S-1-5-21-1-2-3-1001";
        own.service_pid.reset();
        CHECK(evaluate_server(own, test_policy));
        test_policy.expected_pid = k_pid + 1;
        CHECK(evaluate_server(own, test_policy).error().code == Errc::integrity_violation);
    }
}
