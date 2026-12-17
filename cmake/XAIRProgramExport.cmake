if(XAIR_BUILD_TOOLS)
    add_executable(xair_scalar_check tools/xair_scalar_check.c)
    target_link_libraries(xair_scalar_check PRIVATE xair_sym)
    xair_apply_warnings(xair_scalar_check)
    install(TARGETS xair_scalar_check RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    add_executable(xair_program_export tools/xair_program_export.c)
    target_link_libraries(xair_program_export PRIVATE xair_cfg)
    xair_apply_warnings(xair_program_export)
    install(TARGETS xair_program_export RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    if(XAIR_BUILD_TESTS AND BUILD_TESTING)
        find_package(Python3 QUIET COMPONENTS Interpreter)
        if(Python3_Interpreter_FOUND)
            add_test(NAME xair_scalar_check_smoke
                COMMAND "${Python3_EXECUTABLE}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_scalar_check.py"
                    $<TARGET_FILE:xair_scalar_check>)
            find_program(XAIR_CLANG_DRIVER clang)
            if(XAIR_CLANG_DRIVER AND Python3_VERSION VERSION_GREATER_EQUAL 3.9)
                if(TARGET xair_clang_cfg)
                    find_program(XAIR_CFG_DRIVER NAMES clang-21 clang HINTS ${LLVM_TOOLS_BINARY_DIR} REQUIRED)
                    set(XAIR_CFG_TEST_ENV "XAIR_CLANG_CFG=$<TARGET_FILE:xair_clang_cfg>"
                        "XAIR_CFG_DRIVER=${XAIR_CFG_DRIVER}")
                endif()
                add_test(NAME xair_source_graph
                    COMMAND "${CMAKE_COMMAND}" -E env "XAIR_SCALAR_CHECK=$<TARGET_FILE:xair_scalar_check>"
                        ${XAIR_CFG_TEST_ENV}
                        "${Python3_EXECUTABLE}" -m unittest discover -s tests
                    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/python")
            endif()
            add_test(NAME xair_program_export_smoke
                COMMAND "${Python3_EXECUTABLE}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_program_export.py"
                    $<TARGET_FILE:xair_program_export>)
        endif()
    endif()
endif()
