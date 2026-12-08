# unmark-setup.exe: installer, updater and uninstaller.
#   unmark_setup_core  versions, release contract, layout, WinHTTP, OS seam and the
#                      install / update / uninstall flows (linked by the tests)
#   unmark-setup       the console executable (asInvoker manifest: it elevates itself)

add_library(unmark_setup_core STATIC
    src/version.cpp
    src/release.cpp
    src/layout.cpp
    src/log.cpp
    src/http.cpp
    src/platform.cpp
    src/operations.cpp
)
add_library(unmark::setup_core ALIAS unmark_setup_core)
target_include_directories(unmark_setup_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(unmark_setup_core
    PUBLIC unmark::engine
    INTERFACE winhttp version shell32 ole32)

if(UNMARK_BUILD_SETUP)
    # The shared manifest requests asInvoker explicitly: without a requestedExecutionLevel,
    # Windows' installer detection would auto-elevate an executable named "*setup*".
    add_executable(unmark-setup
        src/main.cpp
        "${UNMARK_APP_MANIFEST}")
    target_link_libraries(unmark-setup PRIVATE unmark::setup_core)
    unmark_add_version_resource(unmark-setup unmark-setup.exe "Unmark setup (install, update, uninstall)")
endif()
