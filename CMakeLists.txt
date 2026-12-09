cmake_minimum_required(VERSION 3.28)

# vcpkg manifest mode: dependencies come from vcpkg.json; the toolchain file is supplied by
# CMakePresets.json ($env{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake).
project(unmark
    VERSION 0.1.3
    DESCRIPTION "Driverless Windows software installation tracker and clean uninstaller"
    LANGUAGES CXX RC)

if(NOT WIN32)
    message(FATAL_ERROR "Unmark is a Windows-only project.")
endif()
if(NOT MSVC)
    message(FATAL_ERROR "Unmark requires the MSVC toolset (cl.exe or clang-cl).")
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(UNMARK_BUILD_TESTS "Build Catch2 unit and integration tests" ON)
option(UNMARK_BUILD_SERVICE "Build the LocalSystem service executable" ON)
option(UNMARK_BUILD_CLI "Build the headless CLI" ON)
option(UNMARK_BUILD_SETUP "Build unmark-setup.exe (installer, updater, uninstaller)" ON)
option(UNMARK_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)
option(UNMARK_ALLOW_UNSIGNED_CLIENTS
    "DEVELOPMENT ONLY: allow IPC clients whose image is not Authenticode-signed by the service's signer"
    OFF)
option(UNMARK_DEV_HARNESS
    "DEVELOPMENT ONLY: compile the service's 'unmark-service --console --sandbox <dir>' mode (current user, dev pipe)"
    OFF)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Static CRT: the service must not depend on redistributable DLLs that could be planted
# next to it, and the vcpkg triplet x64-windows-static is built with /MT as well.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<$<CONFIG:Debug,RelWithDebInfo,Release>:ProgramDatabase>")

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

include(UnmarkCompilerOptions)
include(UnmarkEmbed)
include(UnmarkVersion)

find_package(wil CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(spdlog CONFIG REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)

add_subdirectory(src/engine)
# The service core is also needed by the CLI (--local) and the IPC tests.
if(UNMARK_BUILD_SERVICE OR UNMARK_BUILD_CLI OR UNMARK_BUILD_TESTS)
    add_subdirectory(src/service)
endif()
if(UNMARK_BUILD_CLI)
    add_subdirectory(src/cli)
endif()
if(UNMARK_BUILD_SETUP OR UNMARK_BUILD_TESTS)
    add_subdirectory(src/setup)
endif()

if(UNMARK_BUILD_TESTS)
    find_package(Catch2 3 CONFIG REQUIRED)
    include(CTest)
    include(Catch)
    enable_testing()
    add_subdirectory(tests)
endif()
