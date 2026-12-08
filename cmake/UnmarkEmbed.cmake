# unmark_embed_files(<target> NAMESPACE <ns> OUTPUT <file.cpp> FILES <f1> [<f2> ...])
#
# Generates a C++ translation unit that embeds each input file as a byte array and exposes
#   std::span<const unmark::embed::EmbeddedFile> <ns>::files();
# The generated file is rebuilt whenever an input changes. Inputs are embedded byte-exact
# (hex encoded), which sidesteps MSVC's string literal length limit (C2026).
include_guard(GLOBAL)

set(UNMARK_EMBED_SCRIPT "${CMAKE_CURRENT_LIST_DIR}/embed_files.cmake" CACHE INTERNAL "")

function(unmark_embed_files target)
    cmake_parse_arguments(ARG "" "NAMESPACE;OUTPUT" "FILES" ${ARGN})
    if(NOT ARG_NAMESPACE OR NOT ARG_OUTPUT OR NOT ARG_FILES)
        message(FATAL_ERROR "unmark_embed_files requires NAMESPACE, OUTPUT and FILES")
    endif()

    set(abs_files "")
    foreach(f IN LISTS ARG_FILES)
        get_filename_component(abs "${f}" ABSOLUTE)
        list(APPEND abs_files "${abs}")
    endforeach()
    string(REPLACE ";" "|" files_arg "${abs_files}")

    add_custom_command(
        OUTPUT "${ARG_OUTPUT}"
        COMMAND "${CMAKE_COMMAND}"
            "-DEMBED_NAMESPACE=${ARG_NAMESPACE}"
            "-DEMBED_OUTPUT=${ARG_OUTPUT}"
            "-DEMBED_FILES=${files_arg}"
            -P "${UNMARK_EMBED_SCRIPT}"
        DEPENDS ${abs_files} "${UNMARK_EMBED_SCRIPT}"
        COMMENT "Embedding ${ARG_NAMESPACE} resources"
        VERBATIM)
    target_sources(${target} PRIVATE "${ARG_OUTPUT}")
endfunction()
