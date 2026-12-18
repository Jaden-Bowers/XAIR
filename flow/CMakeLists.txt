cmake_minimum_required(VERSION 3.16)

if(NOT TARGET xair_cfg)
    message(FATAL_ERROR "xair_flow requires the xair_cfg target")
endif()

add_library(xair_flow STATIC
    src/xair_flow.cpp
    src/xair_flow_targets.cpp
)
target_compile_features(xair_flow PUBLIC cxx_std_17)
target_include_directories(xair_flow PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(xair_flow PUBLIC xair_cfg)
add_library(XAIR::flow ALIAS xair_flow)
set_target_properties(xair_flow PROPERTIES EXPORT_NAME flow)
xair_apply_warnings(xair_flow)

install(TARGETS xair_flow EXPORT XAIRFlowTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT XAIRFlowTargets NAMESPACE XAIR::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIRFlow)
configure_package_config_file(
    cmake/XAIRFlowConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRFlowConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIRFlow)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRFlowConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRFlowConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/XAIRFlowConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/XAIRFlow)

if(XAIR_BUILD_TOOLS)
    add_executable(xair_flow_dump tools/xair_flow_dump.cpp)
    target_link_libraries(xair_flow_dump PRIVATE xair_flow)
    xair_apply_warnings(xair_flow_dump)
    install(TARGETS xair_flow_dump RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_TESTING AND XAIR_BUILD_TESTS)
    add_executable(xair_flow_tests tests/test_flow.cpp)
    target_link_libraries(xair_flow_tests PRIVATE xair_flow)
    xair_apply_warnings(xair_flow_tests)
    xair_keep_asserts(xair_flow_tests)
    add_test(NAME xair_flow_tests COMMAND xair_flow_tests)

    add_executable(xair_flow_targets_tests
        tests/test_flow_targets.cpp)
    target_link_libraries(xair_flow_targets_tests PRIVATE xair_flow)
    xair_apply_warnings(xair_flow_targets_tests)
    xair_keep_asserts(xair_flow_targets_tests)
    add_test(NAME xair_flow_targets_tests COMMAND xair_flow_targets_tests)
endif()
