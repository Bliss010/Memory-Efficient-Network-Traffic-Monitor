cmake_minimum_required(VERSION 3.16)
project(MemoryEfficientTrafficMonitor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra)
endif()
# MinGW: link the C++ runtime statically so the programs run from any terminal
if(MINGW)
  add_link_options(-static)
endif()

find_package(Threads REQUIRED)

# All algorithms and data structures, written by us (no third-party code)
file(GLOB CORE_SOURCES CONFIGURE_DEPENDS core/*.cpp)
add_library(snm_core STATIC ${CORE_SOURCES})
target_include_directories(snm_core PUBLIC core)
target_link_libraries(snm_core PUBLIC Threads::Threads)

# Command-line program: menu, run, stream, bench, sweep, features, train, test, mlsweep
add_executable(monitor cli/main.cpp)
target_link_libraries(monitor PRIVATE snm_core)

# Unit tests
add_executable(run_tests tests/test_engine.cpp)
target_link_libraries(run_tests PRIVATE snm_core)

enable_testing()
add_test(NAME unit-tests COMMAND run_tests WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
