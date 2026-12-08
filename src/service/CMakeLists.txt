# LocalSystem Windows service: hardened named pipe JSON-RPC server over the engine.
#   unmark_service_core  everything except the SCM entry point (linked by the IPC tests)
#   unmark-service       the service executable

add_library(unmark_service_core STATIC
    src/client_identity.cpp
    src/pipe_server.cpp
    src/service_core.cpp
    src/service_host.cpp
)
add_library(unmark::service_core ALIAS unmark_service_core)
target_include_directories(unmark_service_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(unmark_service_core
    PUBLIC unmark::engine
    INTERFACE wintrust)
if(UNMARK_DEV_HARNESS)
    # Developer sandbox (--console --sandbox <dir>): never part of a release preset.
    target_sources(unmark_service_core PRIVATE src/dev_sandbox.cpp)
    target_compile_definitions(unmark_service_core PUBLIC UNMARK_DEV_HARNESS=1)
endif()

if(UNMARK_BUILD_SERVICE)
    add_executable(unmark-service
        src/main.cpp
        "${UNMARK_APP_MANIFEST}")
    target_link_libraries(unmark-service PRIVATE unmark::service_core)
    unmark_add_version_resource(unmark-service unmark-service.exe "Unmark installation tracking service")
endif()
