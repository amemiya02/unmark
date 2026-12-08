#include <catch2/catch_test_macros.hpp>

#include <algorithm>

#include "test_support.hpp"
#include "unmark/core/security.hpp"
#include "unmark/snapshot/system_collectors.hpp"

using namespace unmark;
using namespace unmark::snapshot;

namespace {
bool has(const std::vector<SystemObject>& v, std::wstring_view id) {
    return std::any_of(v.begin(), v.end(), [&](const SystemObject& o) { return str::iequals(o.identifier, id); });
}
}  // namespace

TEST_CASE("services collector reads SCM configuration", "[system]") {
    const auto services = collect_services();
    REQUIRE(services);
    CHECK(services->size() > 50);
    REQUIRE(has(*services, L"EventLog"));
    const auto it = std::find_if(services->begin(), services->end(),
                                 [](const SystemObject& o) { return str::iequals(o.identifier, L"EventLog"); });
    CHECK(it->state.value("startType", "") == "auto");
    CHECK_FALSE(it->state.value("binaryPath", "").empty());
}

TEST_CASE("scheduled task collector enumerates task folders", "[system]") {
    const auto tasks = collect_scheduled_tasks();
    if (!tasks) {
        // Partial enumeration is reported as a failure (never as a short list); standard
        // users cannot read every task folder.
        CHECK(tasks.error().code == Errc::access_denied);
        SKIP("task folders not fully readable here: " << tasks.error().describe());
    }
    for (const auto& t : *tasks) {
        CHECK(t.identifier.starts_with(L"\\"));
    }
}

TEST_CASE("firewall rules are collected with stable identifiers", "[system]") {
    const auto rules = collect_firewall_rules();
    if (!rules) {
        SKIP("firewall API unavailable: " << rules.error().describe());
    }
    CHECK_FALSE(rules->empty());
    std::vector<std::wstring> ids;
    for (const auto& r : *rules) {
        ids.push_back(str::to_upper(r.identifier));
    }
    std::sort(ids.begin(), ids.end());
    // Identifiers are unique (identical rules carry an ordinal suffix).
    CHECK(std::adjacent_find(ids.begin(), ids.end()) == ids.end());
}

TEST_CASE("certificate collector reads the machine root store", "[system]") {
    const auto sid = security::current_user_sid();
    REQUIRE(sid);
    const auto certs = collect_certificates(*sid);
    REQUIRE(certs);
    CHECK(std::any_of(certs->begin(), certs->end(), [](const SystemObject& o) {
        return o.identifier.starts_with(L"LocalMachine\\ROOT\\") && o.state.value("thumbprint", "").size() == 40;
    }));
}

TEST_CASE("WMI subscription collector", "[system]") {
    const auto subs = collect_wmi_subscriptions();
    if (!subs) {
        SKIP("root\\subscription not readable here: " << subs.error().describe());
    }
    for (const auto& s : *subs) {
        CHECK(s.state.contains("__CLASS"));
    }
}

TEST_CASE("a full system snapshot is self-consistent", "[system]") {
    CollectorOptions opts;
    opts.user_sid = security::current_user_sid().value_or(L"");
    const auto a = take_system_snapshot(opts);
    REQUIRE(a);
    for (const auto& w : a->warnings) {
        WARN(w);
    }
    CHECK(a->objects.size() > 50);
    const auto b = take_system_snapshot(opts);
    REQUIRE(b);
    // Two back-to-back snapshots must agree almost entirely (services may change state,
    // but their configuration rarely does).
    CHECK(diff_system(*a, *b).size() < 10);
}
