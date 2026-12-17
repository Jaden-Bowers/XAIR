cmake_minimum_required(VERSION 3.16)

project(xair VERSION 0.3.0 LANGUAGES C CXX)

include(cmake/XAIRCommon.cmake)
include(GNUInstallDirs)
include(CTest)
include(CMakePackageConfigHelpers)
include(cmake/XAIRClang.cmake)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(XAIR_BUILD_ALL_DEFAULT ON)
else()
    set(XAIR_BUILD_ALL_DEFAULT OFF)
endif()
option(XAIR_BUILD_ALL "Build xair_cfg and xair_sym from the top-level project" ${XAIR_BUILD_ALL_DEFAULT})
option(XAIR_BUILD_VERIFY "Build native source-state verifier (requires Clang and RapidJSON)" OFF)
option(XAIR_USE_ZYDIS "Build the x86 decoder boundary with upstream Zydis" ON)
option(XAIR_ENABLE_BOOTSTRAP_DECODER
    "Compile the legacy bootstrap decoder fallback (not for AIRECE production builds)" ON)
set(XAIR_ZYDIS_RELEASE_VERSION "5.0.0" CACHE STRING
    "Zydis version reported in release metadata")
set(XAIR_Z3_RELEASE_VERSION "5.0.0" CACHE STRING
    "Z3 version reported in release metadata")
set(XAIR_CFG_RELEASE_VERSION "0.2.0" CACHE STRING
    "XA IR CFG component version reported in release metadata")
set(XAIR_SEMANTICS_RELEASE_VERSION "1.2.0" CACHE STRING
    "Semantic contract version reported in release metadata")
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/docs/semantics.md" XAIR_SEMANTICS_DOCUMENT)
string(REGEX MATCH "Contract version: \\*\\*([0-9]+\\.[0-9]+\\.[0-9]+)\\*\\*"
    XAIR_SEMANTICS_VERSION_MATCH "${XAIR_SEMANTICS_DOCUMENT}")
if(NOT CMAKE_MATCH_1 STREQUAL XAIR_SEMANTICS_RELEASE_VERSION)
    message(FATAL_ERROR
        "XAIR_SEMANTICS_RELEASE_VERSION (${XAIR_SEMANTICS_RELEASE_VERSION}) must match docs/semantics.md (${CMAKE_MATCH_1})")
endif()
set(XAIR_ZYDIS_ROOT
    ""
    CACHE PATH
    "Optional path to an upstream Zydis checkout")

add_library(xair STATIC
    src/xair_binary.c
    src/xair.c
    src/xair_frontend.c
    src/xair_platform.c
    src/xair_x86_decode_zydis.c
    src/xair_vex.c
)
if(XAIR_ENABLE_BOOTSTRAP_DECODER)
    target_sources(xair PRIVATE src/xair_x86_decode.c)
    target_compile_definitions(xair PRIVATE XAIR_ENABLE_BOOTSTRAP_DECODER=1)
else()
    target_compile_definitions(xair PRIVATE XAIR_ENABLE_BOOTSTRAP_DECODER=0)
endif()

target_include_directories(xair
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
add_library(XAIR::xair ALIAS xair)
find_package(Threads REQUIRED)
target_link_libraries(xair PUBLIC Threads::Threads)

set(XAIR_HAVE_ZYDIS_TARGET OFF)
if(XAIR_USE_ZYDIS)
    if(TARGET Zydis::Zydis)
        set(XAIR_HAVE_ZYDIS_TARGET ON)
    else()
        if(XAIR_ZYDIS_ROOT STREQUAL "")
            foreach(candidate
                "${CMAKE_CURRENT_SOURCE_DIR}/../kb/zydis"
                "${CMAKE_CURRENT_SOURCE_DIR}/../vendor/zydis"
                "${CMAKE_CURRENT_SOURCE_DIR}/dependencies/zydis")
                if(EXISTS "${candidate}/CMakeLists.txt")
                    set(XAIR_ZYDIS_ROOT "${candidate}")
                    break()
                endif()
            endforeach()
        endif()
        if(NOT EXISTS "${XAIR_ZYDIS_ROOT}/CMakeLists.txt")
            set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_MAN OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
            include(FetchContent)
            FetchContent_Declare(zydis
                GIT_REPOSITORY https://github.com/zyantific/zydis.git
                GIT_TAG v5.0.0
                GIT_SHALLOW TRUE)
            FetchContent_MakeAvailable(zydis)
            set(XAIR_ZYDIS_ROOT "${zydis_SOURCE_DIR}")
            set(XAIR_HAVE_ZYDIS_TARGET ON)
        endif()
        if(NOT XAIR_HAVE_ZYDIS_TARGET AND NOT EXISTS "${XAIR_ZYDIS_ROOT}/dependencies/zycore/CMakeLists.txt")
            message(FATAL_ERROR "Zydis requires dependencies/zycore. Run git submodule update --init --recursive in the Zydis checkout")
        endif()
        if(NOT XAIR_HAVE_ZYDIS_TARGET)
            set(ZYAN_ZYCORE_PATH "${XAIR_ZYDIS_ROOT}/dependencies/zycore" CACHE PATH "" FORCE)
            set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_MAN OFF CACHE BOOL "" FORCE)
            set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
            add_subdirectory("${XAIR_ZYDIS_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/zydis")
            set(XAIR_HAVE_ZYDIS_TARGET ON)
        endif()
    endif()
endif()

if(XAIR_HAVE_ZYDIS_TARGET)
    target_compile_definitions(xair PUBLIC XAIR_HAVE_ZYDIS=1)
    target_link_libraries(xair PRIVATE Zydis::Zydis)
    if(TARGET Zycore)
        get_target_property(XAIR_ZYCORE_BINARY_DIR Zycore BINARY_DIR)
        install(SCRIPT "${XAIR_ZYCORE_BINARY_DIR}/cmake_install.cmake")
    endif()
else()
    if(NOT XAIR_ENABLE_BOOTSTRAP_DECODER)
        message(FATAL_ERROR
            "XAIR_ENABLE_BOOTSTRAP_DECODER=OFF requires the pinned upstream Zydis target")
    endif()
    target_compile_definitions(xair PUBLIC XAIR_HAVE_ZYDIS=0)
endif()

xair_apply_warnings(xair)

find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(XAIR_SEMANTIC_CONTRACT_ARGS
    --xair-header ${CMAKE_CURRENT_SOURCE_DIR}/include/xair/xair.h
    --semantics ${CMAKE_CURRENT_SOURCE_DIR}/docs/semantics.md
    --matrix ${CMAKE_CURRENT_SOURCE_DIR}/docs/x86-instruction-support.csv
    --source-root ${CMAKE_CURRENT_SOURCE_DIR}
    --report ${CMAKE_CURRENT_BINARY_DIR}/xair-semantic-coverage.json
)
if(EXISTS "${XAIR_ZYDIS_ROOT}/include/Zydis/Generated/EnumMnemonic.h")
    list(APPEND XAIR_SEMANTIC_CONTRACT_ARGS
        --zydis-header ${XAIR_ZYDIS_ROOT}/include/Zydis/Generated/EnumMnemonic.h)
endif()

add_custom_target(xair_semantic_coverage ALL
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_semantic_contract.py
        ${XAIR_SEMANTIC_CONTRACT_ARGS}
    BYPRODUCTS ${CMAKE_CURRENT_BINARY_DIR}/xair-semantic-coverage.json
    COMMENT "Validating XA IR semantic contract and generating coverage report"
    VERBATIM
)

add_test(
    NAME xair_semantic_contract
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_semantic_contract.py
        ${XAIR_SEMANTIC_CONTRACT_ARGS}
)
add_test(
    NAME xair_release_readiness_checker
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_release_readiness.py
)
add_test(
    NAME xair_qualification_tools
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_qualification_tools.py
)

if(BUILD_TESTING AND XAIR_BUILD_TESTS)
add_executable(xair_core_tests
    tests/test_core.c
)

target_link_libraries(xair_core_tests PRIVATE xair)
xair_apply_warnings(xair_core_tests)
xair_keep_asserts(xair_core_tests)

add_test(NAME xair_core_tests COMMAND xair_core_tests)

add_executable(xair_frontend_tests
    tests/test_frontend.c
)

target_link_libraries(xair_frontend_tests PRIVATE xair)
xair_apply_warnings(xair_frontend_tests)
xair_keep_asserts(xair_frontend_tests)

add_test(NAME xair_frontend_tests COMMAND xair_frontend_tests)

add_executable(xair_binary_tests
    tests/test_binary.c
)
target_link_libraries(xair_binary_tests PRIVATE xair)
xair_apply_warnings(xair_binary_tests)
xair_keep_asserts(xair_binary_tests)
add_test(NAME xair_binary_tests COMMAND xair_binary_tests)
set_tests_properties(xair_binary_tests PROPERTIES LABELS "phase4;loader")

add_executable(xair_loader_fuzz_smoke_tests tests/test_loader_fuzz_smoke.c)
target_link_libraries(xair_loader_fuzz_smoke_tests PRIVATE xair)
xair_apply_warnings(xair_loader_fuzz_smoke_tests)
xair_keep_asserts(xair_loader_fuzz_smoke_tests)
add_test(NAME xair_loader_fuzz_smoke_tests COMMAND xair_loader_fuzz_smoke_tests)
set_tests_properties(xair_loader_fuzz_smoke_tests PROPERTIES LABELS "phase4;loader;fuzz-smoke")

if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND
   (CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|X86_64)$" OR MSVC))
add_executable(xair_native_differential_tests
    tests/test_native_differential.c
)
target_link_libraries(xair_native_differential_tests PRIVATE xair)
xair_apply_warnings(xair_native_differential_tests)
xair_keep_asserts(xair_native_differential_tests)
add_test(NAME xair_native_differential_tests COMMAND xair_native_differential_tests)
set_tests_properties(xair_native_differential_tests PROPERTIES TIMEOUT 180 LABELS "phase3;native")
add_custom_target(xair_tests DEPENDS xair_core_tests xair_frontend_tests xair_binary_tests xair_loader_fuzz_smoke_tests xair_native_differential_tests)
else()
add_custom_target(xair_tests DEPENDS xair_core_tests xair_frontend_tests xair_binary_tests xair_loader_fuzz_smoke_tests)
endif()

endif()

if(XAIR_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "XAIR_BUILD_FUZZERS requires Clang/libFuzzer")
    endif()
    foreach(loader_format pe elf)
        add_executable(xair_fuzz_${loader_format}_loader fuzz/fuzz_${loader_format}_loader.c)
        target_link_libraries(xair_fuzz_${loader_format}_loader PRIVATE xair)
        target_compile_options(xair_fuzz_${loader_format}_loader PRIVATE
            -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
        target_link_options(xair_fuzz_${loader_format}_loader PRIVATE
            -fsanitize=fuzzer,address,undefined)
    endforeach()
    foreach(ir_target deserializer verifier canonicalizer)
        add_executable(xair_fuzz_ir_${ir_target} tests/fuzz/fuzz_ir_${ir_target}.c)
        target_link_libraries(xair_fuzz_ir_${ir_target} PRIVATE xair)
        target_compile_options(xair_fuzz_ir_${ir_target} PRIVATE
            -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
        target_link_options(xair_fuzz_ir_${ir_target} PRIVATE
            -fsanitize=fuzzer,address,undefined)
    endforeach()
    add_executable(xair_fuzz_zydis_boundary fuzz/fuzz_zydis_boundary.c)
    target_link_libraries(xair_fuzz_zydis_boundary PRIVATE xair)
    target_compile_options(xair_fuzz_zydis_boundary PRIVATE
        -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(xair_fuzz_zydis_boundary PRIVATE
        -fsanitize=fuzzer,address,undefined)
endif()

if(XAIR_BUILD_TOOLS)
add_executable(xair_generate_fuzz_seed tools/xair_generate_fuzz_seed.c)
target_link_libraries(xair_generate_fuzz_seed PRIVATE xair)
xair_apply_warnings(xair_generate_fuzz_seed)

add_executable(xair_lift_raw
    tools/xair_lift_raw.c
)

target_link_libraries(xair_lift_raw PRIVATE xair)
xair_apply_warnings(xair_lift_raw)

add_executable(xair_case_run
    tools/xair_case_run.c
)

target_link_libraries(xair_case_run PRIVATE xair)
xair_apply_warnings(xair_case_run)

add_executable(xair_lift_bin
    tools/xair_lift_bin.c
)

target_link_libraries(xair_lift_bin PRIVATE xair)
xair_apply_warnings(xair_lift_bin)

add_test(
    NAME xair_case_run_smoke
    COMMAND xair_case_run ${CMAKE_CURRENT_SOURCE_DIR}/tests/cases/mov_ret.xaircase
)

add_test(
    NAME xair_lift_bin_smoke
    COMMAND xair_lift_bin --json $<TARGET_FILE:xair_lift_bin>
)

add_executable(xair_corpus_measure
    tools/xair_corpus_measure.c
)
target_link_libraries(xair_corpus_measure PRIVATE xair)
xair_apply_warnings(xair_corpus_measure)

add_test(
    NAME xair_phase3_corpus
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/phase3/verify_corpus.py
        --measure $<TARGET_FILE:xair_corpus_measure>
        --manifest ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/phase3/manifest.json
        --report ${CMAKE_CURRENT_BINARY_DIR}/xair-phase3-corpus-report.json
)
set_tests_properties(xair_phase3_corpus PROPERTIES LABELS "phase3;corpus")
add_test(NAME xair_phase3_raw_modes COMMAND ${CMAKE_COMMAND}
    -DMEASURE=$<TARGET_FILE:xair_corpus_measure>
    -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/phase3/raw_modes.cmake)
set_tests_properties(xair_phase3_raw_modes PROPERTIES LABELS "phase3;corpus")
endif()

install(TARGETS xair EXPORT XAIRTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT XAIRTargets NAMESPACE XAIR:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIR)
configure_package_config_file(
    cmake/XAIRConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIR)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIR)

if(XAIR_BUILD_ALL)
    add_subdirectory(cfg xair_cfg)
    add_subdirectory(sym xair_sym)
    include(cmake/XAIRProgramExport.cmake)
endif()
if(XAIR_BUILD_VERIFY)
    if(NOT XAIR_BUILD_ALL OR NOT XAIR_BUILD_CLANG_CFG)
        message(FATAL_ERROR "XAIR_BUILD_VERIFY requires XAIR_BUILD_ALL and XAIR_BUILD_CLANG_CFG")
    endif()
    add_subdirectory(verify)
endif()

if(XAIR_BUILD_ALL AND XAIR_BUILD_TOOLS)
    set(XAIR_CONFIG_MSVC_STATIC_RUNTIME 0)
    if(MSVC AND XAIR_STATIC_MSVC_RUNTIME)
        set(XAIR_CONFIG_MSVC_STATIC_RUNTIME 1)
    endif()
    add_executable(xair_cli tools/xair_cli.c)
    set_target_properties(xair_cli PROPERTIES OUTPUT_NAME xair)
    target_link_libraries(xair_cli PRIVATE xair_sym)
    target_compile_definitions(xair_cli PRIVATE
        XAIR_CONFIG_ZYDIS_VERSION="${XAIR_ZYDIS_RELEASE_VERSION}"
        XAIR_CONFIG_Z3_VERSION="${XAIR_Z3_RELEASE_VERSION}"
        XAIR_CONFIG_CFG_VERSION="${XAIR_CFG_RELEASE_VERSION}"
        XAIR_CONFIG_SEMANTICS_VERSION="${XAIR_SEMANTICS_RELEASE_VERSION}"
        XAIR_CONFIG_ZYDIS_STATIC=1
        XAIR_CONFIG_Z3_STATIC=1
        XAIR_CONFIG_MSVC_STATIC_RUNTIME=${XAIR_CONFIG_MSVC_STATIC_RUNTIME})
    xair_apply_warnings(xair_cli)
    install(TARGETS xair_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

install(FILES
    LICENSE
    REUSE.toml
    THIRD_PARTY_NOTICES.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/xair)
install(DIRECTORY LICENSES/ DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/xair/LICENSES)
if(EXISTS "${XAIR_ZYDIS_ROOT}/LICENSE")
    install(FILES "${XAIR_ZYDIS_ROOT}/LICENSE"
        DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/xair/third-party
        RENAME Zydis-LICENSE.txt)
endif()
if(EXISTS "${XAIR_ZYDIS_ROOT}/dependencies/zycore/LICENSE")
    install(FILES "${XAIR_ZYDIS_ROOT}/dependencies/zycore/LICENSE"
        DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/xair/third-party
        RENAME Zycore-LICENSE.txt)
endif()
