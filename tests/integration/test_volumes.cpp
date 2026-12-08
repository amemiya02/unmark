#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include "unmark/core/strings.hpp"
#include "unmark/snapshot/volumes.hpp"

using namespace unmark;
using namespace unmark::snapshot;

namespace {
std::wstring system_drive_root() {
    wchar_t windows[MAX_PATH] = {};
    ::GetWindowsDirectoryW(windows, MAX_PATH);
    return std::wstring(windows, 2) + L"\\";
}
}  // namespace

TEST_CASE("volumes are enumerated with mount points and device paths", "[volumes]") {
    const auto all = enumerate_volumes();
    REQUIRE(all);
    REQUIRE_FALSE(all->empty());

    const auto journaled = journaled_fixed_volumes();
    REQUIRE(journaled);
    const auto root = system_drive_root();
    const auto sys = volume_for_path(*journaled, root + L"Windows\\System32");
    REQUIRE(sys.has_value());
    CHECK(str::iequals(sys->root(), root));
    CHECK(sys->supports_usn());
    CHECK(str::istarts_with(sys->guid_path, L"\\\\?\\Volume{"));
    CHECK(str::istarts_with(sys->device_path, L"\\Device\\"));
    CHECK(sys->serial != 0);
}

TEST_CASE("kernel device paths map back to DOS paths", "[volumes]") {
    const auto mapper = DevicePathMapper::from_system();
    REQUIRE(mapper);
    const auto root = system_drive_root();
    wchar_t device[MAX_PATH] = {};
    REQUIRE(::QueryDosDeviceW(root.substr(0, 2).c_str(), device, MAX_PATH) != 0);

    const std::wstring nt = std::wstring(device) + L"\\Windows\\System32\\kernel32.dll";
    CHECK(mapper->to_dos(nt) == root + L"Windows\\System32\\kernel32.dll");
    CHECK(mapper->to_dos(std::wstring(device)) == root);
    CHECK(mapper->to_dos(L"\\??\\C:\\x\\y") == L"C:\\x\\y");
    CHECK(mapper->to_dos(L"\\\\?\\UNC\\srv\\share\\f") == L"\\\\srv\\share\\f");
    CHECK(mapper->to_dos(L"\\Device\\Mup\\srv\\share\\f") == L"\\\\srv\\share\\f");
    wchar_t windows[MAX_PATH] = {};
    ::GetWindowsDirectoryW(windows, MAX_PATH);
    CHECK(str::iequals(mapper->to_dos(L"\\SystemRoot\\System32\\drivers").value_or(L""),
                       std::wstring(windows) + L"\\System32\\drivers"));
    // Prefix boundary: HarddiskVolume1 must not match HarddiskVolume12.
    DevicePathMapper m;
    m.add(L"\\Device\\HarddiskVolume1", L"X:\\");
    CHECK_FALSE(m.to_dos(L"\\Device\\HarddiskVolume12\\a").has_value());
    CHECK(m.to_dos(L"\\Device\\HarddiskVolume1\\a") == L"X:\\a");
    CHECK_FALSE(m.to_dos(L"\\Device\\Unknown\\a").has_value());
}
