cmake_minimum_required(VERSION 3.16)
project(xair_package_consumer LANGUAGES C)

find_package(XAIR REQUIRED CONFIG)
find_package(XAIRCFG REQUIRED CONFIG)
find_package(XAIRSym REQUIRED CONFIG)

add_executable(xair_package_consumer main.c)
target_link_libraries(xair_package_consumer PRIVATE XAIR::sym)
