cmake_minimum_required(VERSION 3.16)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(XAIRCrossAccuracy LANGUAGES C CXX)
    find_package(XAIRVerify 0.3 CONFIG REQUIRED)
endif()

find_program(XAIR_CROSS_GCC NAMES gcc)
find_program(XAIR_CROSS_CLANG NAMES clang-21 clang)
if(NOT XAIR_CROSS_GCC OR NOT XAIR_CROSS_CLANG)
    message(FATAL_ERROR "Cross-compiler accuracy requires both GCC and Clang")
endif()

set(objects)
configure_file(scalars.c scalars.c COPYONLY)
foreach(family IN ITEMS gcc clang)
    string(TOUPPER "${family}" upper)
    foreach(level IN ITEMS 0 2 3)
        set(prefix "${family}_O${level}")
        set(obj "${CMAKE_CURRENT_BINARY_DIR}/${prefix}.o")
        add_custom_command(OUTPUT "${obj}"
            COMMAND "${XAIR_CROSS_${upper}}" -std=c11 -O${level} -Wall -Wextra -Werror
                    -DEXPECT_${upper} -Dround_scale=${prefix}_round_scale
                    -Dpack_color=${prefix}_pack_color -Dfold_bytes=${prefix}_fold_bytes
                    -Dclassify_band=${prefix}_classify_band
                    -c "${CMAKE_CURRENT_BINARY_DIR}/scalars.c" -o "${obj}"
            DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/scalars.c" VERBATIM)
        list(APPEND objects "${obj}")
    endforeach()
endforeach()
set_source_files_properties(${objects} PROPERTIES EXTERNAL_OBJECT TRUE)
add_executable(xair_cross_accuracy main.cpp ${objects})
target_compile_features(xair_cross_accuracy PRIVATE cxx_std_17)
target_compile_definitions(xair_cross_accuracy PRIVATE
    XAIR_CROSS_SOURCE="${CMAKE_CURRENT_BINARY_DIR}/scalars.c")
target_link_libraries(xair_cross_accuracy PRIVATE XAIR::verify)
