# The AST/CFG interface is version-specific. Keep all Clang dependencies private
# to an opt-in executable, so core binaries retain their existing dependency set.
option(XAIR_BUILD_CLANG_CFG "Build the Clang 21.1 LibTooling source CFG adapter" OFF)
if(XAIR_BUILD_CLANG_CFG)
    find_package(LLVM 21.1 CONFIG REQUIRED)
    find_path(XAIR_CLANG_INCLUDE_DIR clang/Analysis/CFG.h HINTS ${LLVM_INCLUDE_DIRS})
    find_library(XAIR_CLANG_CPP_LIBRARY NAMES clang-cpp clang-cpp21 libclang-cpp.so.21.1
                 HINTS ${LLVM_LIBRARY_DIRS})
    find_path(XAIR_CLANG_RESOURCE_DIR include/stddef.h
              PATHS "${LLVM_LIBRARY_DIR}/clang/21" NO_DEFAULT_PATH)
    if(NOT XAIR_CLANG_INCLUDE_DIR OR NOT XAIR_CLANG_CPP_LIBRARY OR NOT XAIR_CLANG_RESOURCE_DIR)
        message(FATAL_ERROR "The CFG adapter needs Clang 21.1 headers, clang-cpp, and resource files")
    endif()
    add_executable(xair_clang_cfg "${CMAKE_CURRENT_LIST_DIR}/../tools/xair_clang_cfg.cpp")
    target_compile_features(xair_clang_cfg PRIVATE cxx_std_17)
    target_include_directories(xair_clang_cfg SYSTEM PRIVATE ${XAIR_CLANG_INCLUDE_DIR} ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(xair_clang_cfg PRIVATE XAIR_CLANG_RESOURCE_DIR="${XAIR_CLANG_RESOURCE_DIR}")
    target_link_libraries(xair_clang_cfg PRIVATE "${XAIR_CLANG_CPP_LIBRARY}" LLVM)
    install(TARGETS xair_clang_cfg RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
