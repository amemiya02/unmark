# unmark_add_version_resource(<target> <file name> <description>)
# Adds a VERSIONINFO resource (file/product version from project()) and the Unmark icon to an executable.
include_guard(GLOBAL)

function(unmark_add_version_resource target filename description)
    set(UNMARK_RC_FILENAME "${filename}")
    set(UNMARK_RC_DESCRIPTION "${description}")
    # rc.exe accepts forward slashes inside a quoted file name.
    set(UNMARK_RC_ICON "${PROJECT_SOURCE_DIR}/assets/brand/unmark.ico")
    set(out "${CMAKE_CURRENT_BINARY_DIR}/${target}_version.rc")
    configure_file("${PROJECT_SOURCE_DIR}/cmake/version.rc.in" "${out}" @ONLY)
    # The dependency scan of .rc files only sees #include, not ICON: without this a new icon is not picked up.
    set_source_files_properties("${out}" PROPERTIES OBJECT_DEPENDS "${UNMARK_RC_ICON}")
    target_sources(${target} PRIVATE "${out}")
endfunction()
