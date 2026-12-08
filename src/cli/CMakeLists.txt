# Headless CLI (unmark.exe): drives the service over the pipe, or an in-process engine
# (--local) for scripted Hyper-V end-to-end runs. Links the service core for --local.

add_executable(unmark-cli
    src/main.cpp
    src/backend.cpp
    "${UNMARK_APP_MANIFEST}")
set_target_properties(unmark-cli PROPERTIES OUTPUT_NAME unmark)
target_link_libraries(unmark-cli PRIVATE unmark::service_core shell32)
unmark_add_version_resource(unmark-cli unmark.exe "Unmark command line")
