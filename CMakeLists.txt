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

# REST API and live-stream server (our own HTTP code, no third-party library)
add_library(snm_server STATIC server/api.cpp server/http_server.cpp server/json.cpp server/monitor_service.cpp)
target_include_directories(snm_server PUBLIC server)
target_link_libraries(snm_server PUBLIC snm_core)
if(WIN32)
  target_link_libraries(snm_server PUBLIC ws2_32)
endif()
add_executable(monitor-server server/main.cpp)
target_link_libraries(monitor-server PRIVATE snm_server)

# Tests
add_executable(run_tests tests/test_engine.cpp)
target_link_libraries(run_tests PRIVATE snm_core)
add_executable(run_server_tests tests/test_server.cpp)
target_link_libraries(run_server_tests PRIVATE snm_server)

enable_testing()
add_test(NAME unit-tests COMMAND run_tests WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME server-tests COMMAND run_server_tests WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
