cmake_minimum_required(VERSION 3.16)

project(xair_cfg VERSION 0.2.0 LANGUAGES C CXX)

include("${CMAKE_CURRENT_SOURCE_DIR}/../cmake/XAIRCommon.cmake")

include(GNUInstallDirs)
include(CTest)
include(CMakePackageConfigHelpers)

option(XAIR_CFG_TEST_FAULT_INJECTION
       "Enable deterministic allocator/clock hooks for xair_cfg tests" OFF)
option(XAIR_CFG_ENABLE_LEGACY_DECODERS
       "Compile fast-x86 and zydis-mini compatibility decoders (not for AIRECE production builds)" ON)

if(NOT TARGET xair)
    set(XAIR_BUILD_ALL OFF CACHE BOOL "" FORCE)
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/.." "${CMAKE_CURRENT_BINARY_DIR}/xair")
endif()

set(XAIR_CFG_HAVE_ZYDIS OFF)
if(TARGET Zydis::Zydis)
    set(XAIR_CFG_HAVE_ZYDIS ON)
endif()

add_library(xair_cfg STATIC
    src/xair_cfg.c
    src/xair_cfg_analysis.c
    src/xair_cfg_builder.c
    src/xair_cfg_cache.c
    src/xair_cfg_calls.c
    src/xair_cfg_decode_zydis.c
    src/xair_cfg_decoder.c
    src/xair_cfg_functions.c
    src/xair_cfg_imports.c
    src/xair_cfg_indirect.c
    src/xair_cfg_ir.c
    src/xair_cfg_roots.c
    src/xair_cfg_verify.c
)
if(XAIR_CFG_ENABLE_LEGACY_DECODERS)
    target_sources(xair_cfg PRIVATE
        src/xair_cfg_decode.c
        src/xair_cfg_decode_zydis_mini.c)
    target_compile_definitions(xair_cfg PRIVATE XAIR_CFG_ENABLE_LEGACY_DECODERS=1)
else()
    target_compile_definitions(xair_cfg PRIVATE XAIR_CFG_ENABLE_LEGACY_DECODERS=0)
endif()

target_include_directories(xair_cfg
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
add_library(XAIR::cfg ALIAS xair_cfg)
set_target_properties(xair_cfg PROPERTIES EXPORT_NAME cfg)

target_link_libraries(xair_cfg PUBLIC xair)
if(XAIR_CFG_HAVE_ZYDIS)
    target_compile_definitions(xair_cfg PRIVATE XAIR_CFG_HAVE_ZYDIS=1)
else()
    target_compile_definitions(xair_cfg PRIVATE XAIR_CFG_HAVE_ZYDIS=0)
endif()
xair_apply_warnings(xair_cfg)

if(XAIR_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "XAIR_BUILD_FUZZERS requires Clang/libFuzzer")
    endif()
    target_compile_options(xair_cfg PRIVATE
        -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    if(TARGET xair)
        target_compile_options(xair PRIVATE
            -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    endif()
    add_executable(xair_fuzz_cfg_builder tests/fuzz_cfg_builder.c)
    target_link_libraries(xair_fuzz_cfg_builder PRIVATE xair_cfg)
    target_compile_options(xair_fuzz_cfg_builder PRIVATE
        -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(xair_fuzz_cfg_builder PRIVATE
        -fsanitize=fuzzer,address,undefined)
endif()

if(BUILD_TESTING AND XAIR_BUILD_TESTS)
add_executable(xair_cfg_tests
    tests/test_cfg.c
)

target_link_libraries(xair_cfg_tests PRIVATE xair_cfg)
if(XAIR_CFG_TEST_FAULT_INJECTION)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR
            "XAIR_CFG_TEST_FAULT_INJECTION requires GNU-compatible --wrap")
    endif()
    target_sources(xair_cfg_tests PRIVATE src/xair_cfg_test_hooks.c)
    target_compile_definitions(xair_cfg PRIVATE
        XAIR_CFG_TEST_COVERAGE_DRIVERS=1)
    target_compile_definitions(xair_cfg_tests PRIVATE
        XAIR_CFG_TEST_HOOK_CONTROL=1)
    target_link_options(xair_cfg_tests PRIVATE
        -Wl,--wrap=malloc
        -Wl,--wrap=calloc
        -Wl,--wrap=realloc
        -Wl,--wrap=xair_monotonic_milliseconds)
endif()
if(XAIR_CFG_HAVE_ZYDIS)
    target_compile_definitions(xair_cfg_tests PRIVATE XAIR_CFG_HAVE_ZYDIS=1)
else()
    target_compile_definitions(xair_cfg_tests PRIVATE XAIR_CFG_HAVE_ZYDIS=0)
endif()
xair_apply_warnings(xair_cfg_tests)
xair_keep_asserts(xair_cfg_tests)

add_test(NAME xair_cfg_tests COMMAND xair_cfg_tests)
endif()

if(XAIR_BUILD_TOOLS)
add_executable(xair_cfg_dump
    tools/xair_cfg_dump.c
)

target_link_libraries(xair_cfg_dump PRIVATE xair_cfg)
xair_apply_warnings(xair_cfg_dump)

if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(
        NAME xair_cfg_dump_smoke
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/cfg_dump_smoke.py"
                $<TARGET_FILE:xair_cfg_dump>
    )
endif()
endif()

install(TARGETS xair_cfg EXPORT XAIRCFGTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT XAIRCFGTargets NAMESPACE XAIR:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIRCFG)
configure_package_config_file(
    cmake/XAIRCFGConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRCFGConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIRCFG)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRCFGConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRCFGConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRCFGConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIRCFG)
install(FILES LICENSE REUSE.toml DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/xair_cfg)
install(DIRECTORY LICENSES/ DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/xair_cfg/LICENSES)
