find_path(XAIR_VERIFY_JSON rapidjson/document.h REQUIRED)
find_package(SQLite3 REQUIRED)
add_library(xair_verify STATIC api.cpp replay.cpp scalar.cpp cache.cpp horn.cpp horn_program.cpp import.cpp clang.cpp store.cpp)
target_link_libraries(xair_verify PRIVATE SQLite::SQLite3)
add_executable(xair_graph graph.cpp)
target_include_directories(xair_graph PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../include")
target_compile_features(xair_graph PRIVATE cxx_std_17)
target_link_libraries(xair_graph PRIVATE xair_verify SQLite::SQLite3)
add_library(XAIR::verify ALIAS xair_verify)
set_target_properties(xair_verify PROPERTIES EXPORT_NAME verify)
target_compile_features(xair_verify PRIVATE cxx_std_17)
target_include_directories(xair_verify PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_include_directories(xair_verify PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../include")
target_include_directories(xair_verify SYSTEM PRIVATE "${XAIR_VERIFY_JSON}" "${XAIR_CLANG_INCLUDE_DIR}" ${LLVM_INCLUDE_DIRS})
target_compile_definitions(xair_verify PRIVATE XAIR_CLANG_RESOURCE_DIR="${XAIR_CLANG_RESOURCE_DIR}")
if(TARGET z3::libz3)
    set(verify_z3 z3::libz3)
else()
    set(verify_z3 libz3)
endif()
target_link_libraries(xair_verify PRIVATE xair_sym ${verify_z3}
    "$<BUILD_INTERFACE:${XAIR_CLANG_CPP_LIBRARY}>"
    "$<INSTALL_INTERFACE:XAIRVerify::clang_cpp>" LLVM)
add_executable(xair_check main.cpp)
target_compile_features(xair_check PRIVATE cxx_std_17)
target_link_libraries(xair_check PRIVATE xair_verify)
set(verify_cmake_dir "${CMAKE_INSTALL_LIBDIR}/cmake/XAIRVerify")
install(TARGETS xair_verify EXPORT XAIRVerifyTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(TARGETS xair_check xair_graph RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT XAIRVerifyTargets NAMESPACE XAIR:: DESTINATION "${verify_cmake_dir}")
configure_package_config_file(XAIRVerifyConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/XAIRVerifyConfig.cmake" INSTALL_DESTINATION "${verify_cmake_dir}")
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/XAIRVerifyConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}" COMPATIBILITY SameMinorVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/XAIRVerifyConfig.cmake"
              "${CMAKE_CURRENT_BINARY_DIR}/XAIRVerifyConfigVersion.cmake"
        DESTINATION "${verify_cmake_dir}")
if(BUILD_TESTING)
    # Exercise a standalone downstream build without inheriting instrumentation.
    if(NOT CMAKE_CROSSCOMPILING AND NOT XAIR_ENABLE_SANITIZERS
       AND NOT XAIR_ENABLE_THREAD_SANITIZER AND NOT XAIR_ENABLE_COVERAGE)
        set(consumer_z3_dir "${Z3_DIR}")
        if(NOT consumer_z3_dir)
            get_target_property(is_imported ${verify_z3} IMPORTED)
            if(is_imported)
                get_target_property(z3_location ${verify_z3} IMPORTED_LOCATION)
                get_filename_component(consumer_z3_dir "${z3_location}" DIRECTORY)
            else()
                get_target_property(consumer_z3_dir ${verify_z3} BINARY_DIR)
            endif()
        endif()
        configure_file(tests/consumer/install.cmake.in install-consumer.cmake @ONLY)
        add_test(NAME xair_verify_installed_consumer COMMAND ${CMAKE_COMMAND}
            "-Dconfig=$<CONFIG>" -P "${CMAKE_CURRENT_BINARY_DIR}/install-consumer.cmake")
        set_tests_properties(xair_verify_installed_consumer PROPERTIES
            TIMEOUT 300 LABELS "native;qualification;install")
    endif()
    add_executable(xair_verify_qualification tests/qualification.cpp tests/oracle.cpp tests/client.c
                   tests/ordered_test.cpp tests/parse_reuse.cpp tests/partition_test.cpp
                   tests/nullable_test.cpp tests/control_paths_test.cpp tests/packed_test.cpp
                   tests/aggregate86_test.cpp tests/heap86_test.cpp tests/search86_test.cpp)
    target_compile_features(xair_verify_qualification PRIVATE cxx_std_17)
    target_link_libraries(xair_verify_qualification PRIVATE xair_verify SQLite::SQLite3 xair)
    xair_keep_asserts(xair_verify_qualification)
    add_test(NAME xair_verify_qualification COMMAND xair_verify_qualification
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/oracle.cpp")
    set_tests_properties(xair_verify_qualification PROPERTIES TIMEOUT 90 LABELS "native;qualification")
    # External comparison only. Never fetch or link the reference checker.
    find_program(XAIR_CBMC_EXECUTABLE NAMES cbmc)
    if(XAIR_CBMC_EXECUTABLE)
        add_test(NAME xair_verify_cbmc_contracts COMMAND "${XAIR_CBMC_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/contracts.c" --function main --unwind 10
            --unwinding-assertions --64)
        set_tests_properties(xair_verify_cbmc_contracts PROPERTIES TIMEOUT 60)
    endif()
    add_executable(xair_verify_tests tests/test.cpp tests/reference.c)
    target_include_directories(xair_verify_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../include")
    target_compile_features(xair_verify_tests PRIVATE cxx_std_17)
    target_link_libraries(xair_verify_tests PRIVATE xair_verify SQLite::SQLite3)
    xair_keep_asserts(xair_verify_tests)
    add_test(NAME xair_verify_tests COMMAND xair_verify_tests "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    set_tests_properties(xair_verify_tests PROPERTIES TIMEOUT 90)
    foreach(kind clang horn)
        add_executable(xair_verify_${kind}_tests tests/${kind}_test.cpp)
        target_compile_features(xair_verify_${kind}_tests PRIVATE cxx_std_17)
        target_include_directories(xair_verify_${kind}_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_include_directories(xair_verify_${kind}_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../include")
        target_link_libraries(xair_verify_${kind}_tests PRIVATE xair_verify)
        xair_keep_asserts(xair_verify_${kind}_tests)
        add_test(NAME xair_verify_${kind}_tests COMMAND xair_verify_${kind}_tests "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    endforeach()
    target_link_libraries(xair_verify_horn_tests PRIVATE ${verify_z3})
endif()
