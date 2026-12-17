include_guard(GLOBAL)

# Capture the defining module directory for CMake 3.16, which predates
# CMAKE_CURRENT_FUNCTION_LIST_DIR.
set(XAIR_COMMON_MODULE_DIR "${CMAKE_CURRENT_LIST_DIR}" CACHE INTERNAL
    "Directory containing XAIRCommon.cmake")

option(XAIR_STRICT_WARNINGS "Treat compiler warnings as errors" OFF)
option(XAIR_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(XAIR_ENABLE_THREAD_SANITIZER "Enable ThreadSanitizer" OFF)
option(XAIR_ENABLE_COVERAGE "Enable GCC/Clang coverage instrumentation for XA IR targets" OFF)
option(XAIR_STATIC_MSVC_RUNTIME "Use the static MSVC runtime" OFF)
option(XAIR_REPRODUCIBLE_BUILD "Remove checkout-path and timestamp variance from release artifacts" ON)
option(XAIR_RELEASE_SYMBOLS "Emit separateable debug information in release builds" ON)
option(XAIR_BUILD_TESTS "Build XA IR tests" ON)
option(XAIR_BUILD_TOOLS "Build XA IR command-line tools" ON)
option(XAIR_BUILD_FUZZERS "Build XA IR fuzz targets" OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Directory-level mappings also reach FetchContent dependencies. Target-local
# flags alone leave dependency object paths different between clean builds.
if(XAIR_REPRODUCIBLE_BUILD)
    # MSVC only honors directory-level /pathmap for dependency targets when
    # deterministic compilation is enabled at the same scope.  Keeping this
    # target-local caused Zydis/Zycore to emit D9007 and retain checkout paths.
    if(MSVC AND NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
        # /pathmap can make /Zi compiler PDBs unresolvable after archiving.
        # In Debug the compiler and final linker may even share xair.pdb.
        # Embed records in objects and keep the normal final linker PDB.
        foreach(lang IN ITEMS C CXX)
            foreach(config IN ITEMS DEBUG RELWITHDEBINFO)
                set(flags CMAKE_${lang}_FLAGS_${config})
                string(REGEX REPLACE "(^| )[-/]Zi( |$)" "\\1/Z7\\2" ${flags} "${${flags}}")
            endforeach()
        endforeach()
        add_compile_options("/experimental:deterministic")
        if(NOT CMAKE_STATIC_LINKER_FLAGS MATCHES "(^| )/Brepro($| )")
            set(CMAKE_STATIC_LINKER_FLAGS
                "${CMAKE_STATIC_LINKER_FLAGS} /Brepro"
                CACHE STRING "Flags used by the MSVC static librarian" FORCE)
        endif()
    endif()
    set(XAIR_REPRODUCIBLE_PREFIX_PATHS
        "${CMAKE_SOURCE_DIR}=."
        "${CMAKE_BINARY_DIR}=./build")
    if(DEFINED FETCHCONTENT_BASE_DIR AND NOT FETCHCONTENT_BASE_DIR STREQUAL "")
        list(APPEND XAIR_REPRODUCIBLE_PREFIX_PATHS
            "${FETCHCONTENT_BASE_DIR}=./dependencies")
    endif()
    foreach(XAIR_PREFIX_PATH IN LISTS XAIR_REPRODUCIBLE_PREFIX_PATHS)
        if(MSVC AND CMAKE_C_COMPILER_ID STREQUAL "Clang")
            add_compile_options(
                "/clang:-ffile-prefix-map=${XAIR_PREFIX_PATH}"
                "/clang:-fdebug-prefix-map=${XAIR_PREFIX_PATH}")
        elseif(MSVC)
            add_compile_options("/pathmap:${XAIR_PREFIX_PATH}")
        else()
            add_compile_options(
                "-ffile-prefix-map=${XAIR_PREFIX_PATH}"
                "-fdebug-prefix-map=${XAIR_PREFIX_PATH}")
        endif()
    endforeach()
    unset(XAIR_PREFIX_PATH)
    unset(XAIR_REPRODUCIBLE_PREFIX_PATHS)
endif()

if(MSVC AND XAIR_STATIC_MSVC_RUNTIME)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>" CACHE STRING "" FORCE)
endif()

function(xair_apply_warnings target)
    if(MSVC)
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_compile_options(${target} PRIVATE /W4)
        if(XAIR_STRICT_WARNINGS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        if(XAIR_STRICT_WARNINGS)
            target_compile_options(${target} PRIVATE -Wconversion -Wsign-conversion -Werror)
        endif()
        if(XAIR_ENABLE_COVERAGE)
            target_compile_options(${target} PRIVATE --coverage -fprofile-update=atomic)
            target_link_options(${target} PRIVATE --coverage)
        endif()
        if(XAIR_ENABLE_SANITIZERS AND XAIR_ENABLE_THREAD_SANITIZER)
            message(FATAL_ERROR "Address/undefined sanitizers and ThreadSanitizer require separate builds")
        elseif(XAIR_ENABLE_SANITIZERS)
            target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(${target} PRIVATE -fsanitize=address,undefined)
        elseif(XAIR_ENABLE_THREAD_SANITIZER)
            target_compile_options(${target} PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
            target_link_options(${target} PRIVATE -fsanitize=thread)
        endif()
    endif()

    if(XAIR_REPRODUCIBLE_BUILD)
        if(MSVC)
            target_link_options(${target} PRIVATE /Brepro)
            if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
                target_link_options(${target} PRIVATE /PDBTHREADS:1)
            endif()
        else()
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                target_link_options(${target} PRIVATE -Wl,--build-id=sha1)
            endif()
        endif()
    endif()

    if(XAIR_RELEASE_SYMBOLS)
        if(MSVC)
            # Embed CodeView records in each object.  /Zi stores them in a
            # per-target compiler PDB whose normalized basename is not
            # resolvable once the object is archived, producing LNK4099 and,
            # with MSVC 19.44, repeatable LNK1103 failures.  /DEBUG:FULL below
            # still emits the separate final-program PDB required by release.
            target_compile_options(${target} PRIVATE "$<$<CONFIG:Release>:/Z7>")
            target_link_options(${target} PRIVATE
                "$<$<CONFIG:Release>:/DEBUG:FULL>"
                "$<$<CONFIG:Release>:/PDBALTPATH:%_PDB%>")
        else()
            target_compile_options(${target} PRIVATE "$<$<CONFIG:Release>:-g>")
        endif()
    endif()
endfunction()

function(xair_keep_asserts target)
    if(MSVC)
        # Undefine NDEBUG from a forced header instead of overriding /DNDEBUG
        # on the command line, which emits the unsuppressible D9025 driver
        # warning in otherwise warning-clean Release builds.
        target_compile_options(${target} PRIVATE
            "/FI${XAIR_COMMON_MODULE_DIR}/XAIRTestAssertions.h")
    else()
        target_compile_options(${target} PRIVATE -UNDEBUG)
    endif()
endfunction()
