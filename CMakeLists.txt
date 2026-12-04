cmake_minimum_required(VERSION 3.10)
project(faest LANGUAGES C VERSION 0.1.0)

include(GNUInstallDirs)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_C_STANDARD 99)

file(GLOB SOURCE_FILES "src/common/*.c" "src/faest/*.c")
file(GLOB HEADER_FILES "src/include/*.h")

# Compiled once, for the library and for the tests, which call internal functions.
add_library(faest-objects OBJECT ${SOURCE_FILES})
if(BUILD_SHARED_LIBS)
  set_target_properties(faest-objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
endif()

add_library("${PROJECT_NAME}" $<TARGET_OBJECTS:faest-objects>)
add_library("${PROJECT_NAME}::${PROJECT_NAME}" ALIAS "${PROJECT_NAME}")

if(BUILD_SHARED_LIBS)
  set_target_properties("${PROJECT_NAME}" PROPERTIES VERSION "${PROJECT_VERSION}" SOVERSION 0)
endif()

target_include_directories("${PROJECT_NAME}"
                           PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/include>
                                  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)

install(TARGETS "${PROJECT_NAME}"
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES ${HEADER_FILES} DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")

option(FAEST_BUILD_TESTS "Build the tests" OFF)
if(FAEST_BUILD_TESTS)
  enable_testing()
  add_executable(faest-test src/test/test.c $<TARGET_OBJECTS:faest-objects>)
  target_include_directories(faest-test PRIVATE src/include)
  add_test(NAME faest-test COMMAND faest-test)
endif()

option(FAEST_BUILD_BENCHMARK "Build the benchmark" OFF)
if(FAEST_BUILD_BENCHMARK)
  add_executable(faest-benchmark src/test/benchmark.c)
  target_link_libraries(faest-benchmark PRIVATE "${PROJECT_NAME}")
endif()
