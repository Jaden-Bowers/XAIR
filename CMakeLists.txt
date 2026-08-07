cmake_minimum_required(VERSION 3.16)

project(xair VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(XAIR_STRICT_WARNINGS "Treat extended compiler warnings as errors" OFF)
option(XAIR_USE_ZYDIS "Build the x86 decoder boundary with upstream Zydis" ON)
set(XAIR_ZYDIS_ROOT
    "${CMAKE_CURRENT_SOURCE_DIR}/../kb/zydis"
    CACHE PATH
    "Path to an upstream Zydis checkout")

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
    endif()
endfunction()

function(xair_keep_asserts target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /UNDEBUG)
    else()
        target_compile_options(${target} PRIVATE -UNDEBUG)
    endif()
endfunction()

add_library(xair STATIC
    src/xair_binary.c
    src/xair.c
    src/xair_frontend.c
    src/xair_x86_decode.c
    src/xair_x86_decode_zydis.c
    src/xair_vex.c
)

target_include_directories(xair
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

set(XAIR_HAVE_ZYDIS_TARGET OFF)
if(XAIR_USE_ZYDIS)
    if(TARGET Zydis::Zydis)
        set(XAIR_HAVE_ZYDIS_TARGET ON)
    else()
        if(NOT EXISTS "${XAIR_ZYDIS_ROOT}/CMakeLists.txt")
            message(FATAL_ERROR "XAIR_USE_ZYDIS is ON but XAIR_ZYDIS_ROOT does not point to Zydis")
        endif()
        if(NOT EXISTS "${XAIR_ZYDIS_ROOT}/dependencies/zycore/CMakeLists.txt")
            message(FATAL_ERROR "Zydis requires dependencies/zycore. Run git submodule update --init --recursive in the Zydis checkout")
        endif()
        set(ZYAN_ZYCORE_PATH "${XAIR_ZYDIS_ROOT}/dependencies/zycore" CACHE PATH "" FORCE)
        set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
        set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
        set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
        set(ZYDIS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(ZYDIS_BUILD_MAN OFF CACHE BOOL "" FORCE)
        set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
        add_subdirectory("${XAIR_ZYDIS_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/zydis" EXCLUDE_FROM_ALL)
        set(XAIR_HAVE_ZYDIS_TARGET ON)
    endif()
endif()

if(XAIR_HAVE_ZYDIS_TARGET)
    target_compile_definitions(xair PUBLIC XAIR_HAVE_ZYDIS=1)
    target_link_libraries(xair PRIVATE Zydis::Zydis)
else()
    target_compile_definitions(xair PUBLIC XAIR_HAVE_ZYDIS=0)
endif()

xair_apply_warnings(xair)

enable_testing()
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
