#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <algorithm>

#include "unmark/etw/process_tree.hpp"

using namespace unmark;
using namespace unmark::etw;

namespace {
std::wstring system32(const wchar_t* image) {
    wchar_t windows[MAX_PATH] = {};
    ::GetWindowsDirectoryW(windows, MAX_PATH);
    return std::wstring(windows) + L"\\System32\\" + image;
}
constexpr FileTime ms = k_filetime_ticks_per_second / 1000;
}  // namespace

TEST_CASE("the installer process tree follows parent PIDs", "[process_tree]") {
    ProcessTree t;
    t.on_start(100, 4, 10 * ms, L"C:\\Downloads\\setup.exe");
    t.add_root(100, L"C:\\Downloads\\setup.exe", 10 * ms);
    t.on_start(200, 100, 20 * ms, L"C:\\Temp\\is-ABC.tmp\\setup.tmp");
    t.on_start(300, 200, 30 * ms, L"C:\\Windows\\System32\\cmd.exe");
    t.on_start(400, 999, 40 * ms, L"C:\\Windows\\explorer.exe");
    CHECK(t.is_tracked(100));
    CHECK(t.is_tracked(200));
    CHECK(t.is_tracked(300));
    CHECK_FALSE(t.is_tracked(400));
    CHECK(t.tracked_count() == 3);
    CHECK(t.any_tracked_alive());
}

TEST_CASE("UAC re-parented children and out-of-order delivery are handled", "[process_tree]") {
    ProcessTree t;
    t.add_root(100, L"C:\\setup.exe", 10 * ms);
    t.on_start(150, 100, 15 * ms, L"C:\\setup.exe");  // elevated copy reports the requester as parent
    t.on_start(160, 150, 16 * ms, L"C:\\helper.exe");
    t.on_stop(100, 20 * ms, 0);
    // The child's start (t=19ms) is delivered after the parent's stop (another CPU).
    t.on_start(170, 100, 19 * ms, L"C:\\child-on-other-cpu.exe");
    CHECK(t.is_tracked(170));
    t.on_stop(150, 21 * ms, 0);
    t.on_start(180, 160, 30 * ms, L"C:\\grandchild.exe");
    CHECK(t.is_tracked(180));
    CHECK(t.any_tracked_alive());
}

TEST_CASE("a child cannot inherit from a parent PID that had already exited", "[process_tree][safety]") {
    ProcessTree t;
    t.add_root(100, L"C:\\setup.exe", 10 * ms);
    t.on_stop(100, 20 * ms, 0);
    // PID 100 was reused by an unrelated process whose start event was lost; its child
    // reports parent 100 long after the installer exited.
    t.on_start(300, 100, 5000 * ms, L"C:\\Windows\\System32\\conhost.exe");
    CHECK_FALSE(t.is_tracked(300));
}

TEST_CASE("PID reuse does not inherit tracking and roles are point-in-time", "[process_tree]") {
    ProcessTree t;
    t.add_root(100, L"C:\\setup.exe", 10 * ms);
    t.on_start(200, 100, 20 * ms, L"C:\\child.exe");
    t.on_stop(200, 25 * ms, 0);
    t.on_start(200, 999, 50 * ms, L"C:\\Windows\\notepad.exe");
    CHECK_FALSE(t.is_tracked(200));
    CHECK(t.is_tracked_at(200, 22 * ms));   // a late event of the old process
    CHECK_FALSE(t.is_tracked_at(200, 60 * ms));
    const auto all = t.session_processes();
    CHECK(std::count_if(all.begin(), all.end(), [](const ProcessRecord& r) { return r.pid == 200; }) == 1);
}

TEST_CASE("attaching a root marks known descendants started after it", "[process_tree]") {
    ProcessTree t;
    t.on_start(100, 4, 10 * ms, L"C:\\setup.exe");
    t.on_start(110, 100, 11 * ms, L"C:\\child.exe");
    t.seed(120, 100, L"stale.exe");  // seeded record without a start time: may be a stale parent PID
    t.add_root(100, L"C:\\setup.exe", 10 * ms);
    CHECK(t.is_tracked(110));
    CHECK_FALSE(t.is_tracked(120));
}

TEST_CASE("brokers are recognized only by their system image path", "[process_tree][safety]") {
    ProcessTree t;
    t.seed(500, 600, system32(L"msiexec.exe"));
    t.on_start(700, 4, 5 * ms, system32(L"MSIEXEC.EXE"));
    t.on_start(800, 4, 5 * ms, system32(L"notepad.exe"));
    t.on_start(900, 4, 5 * ms, L"C:\\Users\\Public\\svchost.exe");  // impostor
    t.seed(950, 4, L"svchost.exe");                                   // bare name: unverifiable
    CHECK(t.is_broker(500));
    CHECK(t.is_broker(700));
    CHECK_FALSE(t.is_broker(800));
    CHECK_FALSE(t.is_broker(900));
    CHECK_FALSE(t.is_broker(950));
    CHECK_FALSE(t.is_broker_image(system32(L"dllhost.exe")));
    const auto all = t.session_processes();
    CHECK(std::none_of(all.begin(), all.end(), [](const ProcessRecord& r) { return r.pid == 500; }));
    CHECK(std::any_of(all.begin(), all.end(), [](const ProcessRecord& r) { return r.pid == 700; }));
}

TEST_CASE("enrich fills details without duplicating records", "[process_tree]") {
    ProcessTree t;
    t.add_root(100, L"setup.exe", 10 * ms);
    t.on_start(200, 100, 20 * ms, L"\\Device\\HarddiskVolume3\\x\\child.exe");
    t.enrich(200, L"C:\\x\\child.exe", L"child.exe /quiet");
    const auto r = t.live(200);
    REQUIRE(r);
    CHECK(r->image == L"C:\\x\\child.exe");
    CHECK(r->command_line == L"child.exe /quiet");
    CHECK(t.session_processes().size() == 2);
}
