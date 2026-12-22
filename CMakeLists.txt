cmake_minimum_required(VERSION 3.24)
project(framecheck VERSION 0.1.0 LANGUAGES CXX)

option(FRAMECHECK_TESTS "Build the C++ unit tests" ON)
option(FRAMECHECK_FUZZ "Build libFuzzer targets (needs clang)" OFF)
option(FRAMECHECK_SANITIZE "Build with address and undefined sanitizers" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(FetchContent)
FetchContent_Declare(json
  URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
  URL_HASH SHA256=42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa
  SYSTEM)
FetchContent_MakeAvailable(json)

if(FRAMECHECK_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -g)
  add_link_options(-fsanitize=address,undefined)
endif()
if(FRAMECHECK_FUZZ)
  add_compile_options(-fsanitize=fuzzer-no-link)
endif()

add_library(framecheck STATIC src/analyzer.cpp src/config.cpp src/reader.cpp src/sha256.cpp)
target_include_directories(framecheck PUBLIC include)
target_link_libraries(framecheck PRIVATE nlohmann_json::nlohmann_json)
target_compile_options(framecheck PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)

add_executable(framecheck-core src/main.cpp)
target_link_libraries(framecheck-core PRIVATE framecheck nlohmann_json::nlohmann_json)
target_compile_definitions(framecheck-core PRIVATE FRAMECHECK_VERSION="${PROJECT_VERSION}")
target_compile_options(framecheck-core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)

if(SKBUILD)
  install(TARGETS framecheck-core RUNTIME DESTINATION framecheck/bin)
elseif(FRAMECHECK_TESTS)
  enable_testing()
  add_executable(framecheck-tests tests/cpp/tests.cpp)
  target_link_libraries(framecheck-tests PRIVATE framecheck)
  add_test(NAME unit COMMAND framecheck-tests)
endif()

if(FRAMECHECK_FUZZ)
  foreach(target reader config)
    add_executable(fuzz-${target} fuzz/fuzz_${target}.cpp)
    target_link_libraries(fuzz-${target} PRIVATE framecheck)
    target_link_options(fuzz-${target} PRIVATE -fsanitize=fuzzer)
  endforeach()
endif()
