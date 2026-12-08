# Catch2 test executables.
#   unmark_unit_tests         pure logic (no OS state changes), always runnable
#   unmark_integration_tests  touches the file system / registry in isolated sandboxes;
#                             cases tagged [admin] skip themselves when not elevated

function(unmark_add_test_executable name)
    add_executable(${name} ${ARGN} "${UNMARK_APP_MANIFEST}")
    target_link_libraries(${name} PRIVATE unmark::engine Catch2::Catch2WithMain)
    target_include_directories(${name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/support")
    target_compile_definitions(${name} PRIVATE UNMARK_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
    catch_discover_tests(${name}
        DISCOVERY_MODE PRE_TEST
        PROPERTIES TIMEOUT 300)
endfunction()

unmark_add_test_executable(unmark_unit_tests
    unit/test_strings.cpp
    unit/test_path.cpp
    unit/test_time_uuid.cpp
    unit/test_hash.cpp
    unit/test_net_change.cpp
    unit/test_token_list.cpp
    unit/test_glob.cpp
    unit/test_noise_filter.cpp
    unit/test_database.cpp
    unit/test_audit_log.cpp
    unit/test_framing.cpp
    unit/test_jsonrpc.cpp
    unit/test_protocol.cpp
    unit/test_pipe_client.cpp
    unit/test_logging.cpp
    unit/test_usn_events.cpp
    unit/test_registry_classifier.cpp
    unit/test_process_tree.cpp
    unit/test_attribution.cpp
    unit/test_event_parser.cpp
    unit/test_aead.cpp
)

unmark_add_test_executable(unmark_integration_tests
    integration/test_file_info.cpp
    integration/test_volumes.cpp
    integration/test_registry_snapshot.cpp
    integration/test_system_collectors.cpp
    integration/test_usn_journal.cpp
    integration/test_dir_snapshot.cpp
    integration/test_tracking_session.cpp
    integration/test_vault.cpp
    integration/test_safe_delete.cpp
    integration/test_uninstall_pipeline.cpp
)

# The service in-process: real pipe server, client verification, dispatcher, events.
unmark_add_test_executable(unmark_service_tests
    service/test_ipc_server.cpp
)
target_link_libraries(unmark_service_tests PRIVATE unmark::service_core)
if(UNMARK_DEV_HARNESS)
    target_sources(unmark_service_tests PRIVATE service/test_dev_sandbox.cpp)
endif()

# unmark-setup: versions, release contract, layout, flows against a fake OS seam. Cases tagged
# [.network] talk to GitHub and are hidden from the default run (select them explicitly).
if(UNMARK_BUILD_SETUP)
    unmark_add_test_executable(unmark_setup_tests
        setup/test_setup_pure.cpp
        setup/test_setup_flows.cpp
    )
    target_link_libraries(unmark_setup_tests PRIVATE unmark::setup_core ncrypt crypt32)
    target_compile_definitions(unmark_setup_tests PRIVATE UNMARK_SETUP_EXE=L"$<TARGET_FILE:unmark-setup>")
    add_dependencies(unmark_setup_tests unmark-setup)
endif()

# Deterministic sample installer for elevated / Hyper-V end-to-end runs (scripts/e2e.ps1).
add_executable(unmark_sample_installer e2e/sample_installer.cpp "${UNMARK_APP_MANIFEST}")
target_link_libraries(unmark_sample_installer PRIVATE unmark::build_options shell32 ole32 advapi32)
