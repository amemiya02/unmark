# Core engine: static library shared by the service, the CLI and the tests.

set(UNMARK_ENGINE_SOURCES
    src/core/error.cpp
    src/core/strings.cpp
    src/core/path.cpp
    src/core/time.cpp
    src/core/uuid.cpp
    src/core/security.cpp
    src/crypto/hash.cpp
    src/crypto/authenticode.cpp
    src/fs/file_info.cpp
    src/fs/trust.cpp
    src/snapshot/volumes.cpp
    src/snapshot/usn_journal.cpp
    src/snapshot/usn_events.cpp
    src/snapshot/registry_snapshot.cpp
    src/snapshot/registry_classifier.cpp
    src/snapshot/system_collectors.cpp
    src/snapshot/dir_snapshot.cpp
    src/core/process_info.cpp
    src/etw/event_parser.cpp
    src/etw/etw_tracer.cpp
    src/etw/process_tree.cpp
    src/reconcile/attribution.cpp
    src/reconcile/tracking_session.cpp
    src/crypto/aead.cpp
    src/persist/quarantine_repository.cpp
    src/vault/vault.cpp
    src/vault/registry_archive.cpp
    src/uninstall/safe_delete.cpp
    src/uninstall/restart_manager.cpp
    src/uninstall/system_ops.cpp
    src/uninstall/registry_ops.cpp
    src/uninstall/shared_components.cpp
    src/uninstall/official_uninstaller.cpp
    src/uninstall/leftovers.cpp
    src/uninstall/planner.cpp
    src/uninstall/pipeline.cpp
    src/track/net_change.cpp
    src/track/token_list.cpp
    src/track/glob.cpp
    src/track/noise_filter.cpp
    src/persist/sqlite.cpp
    src/persist/migrations.cpp
    src/persist/repositories.cpp
    src/ipc/framing.cpp
    src/ipc/jsonrpc.cpp
    src/ipc/pipe_client.cpp
    src/ipc/protocol.cpp
    src/diag/logging.cpp
    src/diag/crash_handler.cpp
)

add_library(unmark_engine STATIC ${UNMARK_ENGINE_SOURCES})
add_library(unmark::engine ALIAS unmark_engine)

target_include_directories(unmark_engine PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)

target_link_libraries(unmark_engine
    PUBLIC
        unmark::build_options
        WIL::WIL
        nlohmann_json::nlohmann_json
        spdlog::spdlog
    PRIVATE
        unofficial::sqlite3::sqlite3
    INTERFACE
        advapi32 bcrypt crypt32 ole32 oleaut32 shell32 taskschd wbemuuid dbghelp tdh
        rstrtmgr userenv wtsapi32 user32 gdi32 wintrust)

file(GLOB UNMARK_MIGRATIONS CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/sql/*.sql")
list(SORT UNMARK_MIGRATIONS)
unmark_embed_files(unmark_engine
    NAMESPACE unmark::resources::migrations
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/generated/embedded_migrations.cpp"
    FILES ${UNMARK_MIGRATIONS})

unmark_embed_files(unmark_engine
    NAMESPACE unmark::resources::config
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/generated/embedded_config.cpp"
    FILES "${CMAKE_CURRENT_SOURCE_DIR}/config/default_noise_rules.json")

# Application manifest shared by every executable: UTF-8 active code page, long paths,
# supported OS declarations and DPI awareness.
set(UNMARK_APP_MANIFEST "${CMAKE_CURRENT_SOURCE_DIR}/resources/unmark.manifest" CACHE INTERNAL "")
