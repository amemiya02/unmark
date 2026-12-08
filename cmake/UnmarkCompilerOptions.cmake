# Shared hardened compiler / linker settings for every Unmark C++ target.
include_guard(GLOBAL)

add_library(unmark_build_options INTERFACE)
add_library(unmark::build_options ALIAS unmark_build_options)

target_compile_definitions(unmark_build_options INTERFACE
    UNICODE _UNICODE
    WIN32_LEAN_AND_MEAN NOMINMAX STRICT
    # Windows 10 1809 (RS5) is the minimum: Windows App SDK, FileDispositionInfoEx with
    # POSIX semantics and the BCrypt pseudo algorithm handles all require it.
    _WIN32_WINNT=0x0A00 WINVER=0x0A00 NTDDI_VERSION=0x0A000006
    _CRT_SECURE_NO_WARNINGS=0
    SPDLOG_NO_EXCEPTIONS=0
    UNMARK_VERSION_STRING="${PROJECT_VERSION}"
    UNMARK_VERSION_MAJOR=${PROJECT_VERSION_MAJOR}
    UNMARK_VERSION_MINOR=${PROJECT_VERSION_MINOR}
    UNMARK_VERSION_PATCH=${PROJECT_VERSION_PATCH})

if(UNMARK_ALLOW_UNSIGNED_CLIENTS)
    target_compile_definitions(unmark_build_options INTERFACE UNMARK_ALLOW_UNSIGNED_CLIENTS=1)
endif()

target_compile_options(unmark_build_options INTERFACE
    /W4 /permissive- /utf-8 /EHsc /bigobj
    /Zc:__cplusplus /Zc:preprocessor /Zc:inline /Zc:throwingNew /Zc:externConstexpr
    /volatile:iso /diagnostics:caret
    /sdl /GS /guard:cf /Gy /Gw
    # 4324: structure padded due to alignment specifier (WIL/ETW structs)
    /wd4324
    $<$<CONFIG:Release,RelWithDebInfo>:/O2 /Ob2>
    $<$<CONFIG:Debug>:/Od /RTC1>)

if(UNMARK_WARNINGS_AS_ERRORS)
    target_compile_options(unmark_build_options INTERFACE /WX)
endif()

target_link_options(unmark_build_options INTERFACE
    /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf /CETCOMPAT
    /DEBUG:FULL
    # Resolve non-KnownDLL imports from System32 only (DLL planting protection).
    /DEPENDENTLOADFLAG:0x800
    $<$<CONFIG:Release,RelWithDebInfo>:/OPT:REF /OPT:ICF /INCREMENTAL:NO>)
