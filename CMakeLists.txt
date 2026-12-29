cmake_minimum_required(VERSION 3.25)
project(ida_falcon VERSION 0.1.0 LANGUAGES CXX)

include(CTest)
include(cmake/CompilerOptions.cmake)

option(FALCON_IDA "Build the IDA processor module" ON)
option(FALCON_BENCHMARK "Build the standalone decoder benchmark" OFF)
option(FALCON_FUZZ "Build the standalone Clang libFuzzer target" OFF)
set(FALCON_CORPUS "$ENV{FALCON_CORPUS}" CACHE PATH "Extracted images with index.csv")
set(FALCON_REF "$ENV{FALCON_REF}" CACHE PATH "Local reference checkout collection")
set(IDA_RUNTIME "$ENV{IDA_RUNTIME}" CACHE PATH "Matching IDA installation for integration tests")

add_library(falcon_core STATIC
    src/decoder/decoder.cpp
    src/analysis/effects.cpp
    src/analysis/constants.cpp
    src/analysis/discovery.cpp
    src/formatting/assembly.cpp
)
target_include_directories(falcon_core PUBLIC include)
set_target_properties(falcon_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
falcon_options(falcon_core)

if(FALCON_FUZZ)
    if(NOT FALCON_SANITIZE OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "Fuzzing requires Clang and FALCON_SANITIZE=ON")
    endif()
    target_compile_options(falcon_core PRIVATE -fsanitize=fuzzer-no-link)
    add_executable(falcon_fuzz tests/fuzz.cpp)
    target_link_libraries(falcon_fuzz PRIVATE falcon_core)
    target_link_options(falcon_fuzz PRIVATE -fsanitize=fuzzer)
    falcon_options(falcon_fuzz)
endif()

if(FALCON_IDA)
    include(cmake/IdaSdk.cmake)
    add_library(falcon MODULE
        src/ida/processor.cpp
        src/ida/entry.cpp
        src/ida/analysis.cpp
        src/ida/emulation.cpp
        src/ida/switch.cpp
        src/ida/output.cpp
    )
    target_link_libraries(falcon PRIVATE falcon_core ida_sdk)
    set_target_properties(falcon PROPERTIES PREFIX "" SKIP_BUILD_RPATH ON)
    falcon_options(falcon)
    include(cmake/Installation.cmake)
endif()

if(BUILD_TESTING)
    add_executable(falcon_inventory tools/inventory.cpp)
    target_include_directories(falcon_inventory PRIVATE src/decoder)
    target_link_libraries(falcon_inventory PRIVATE falcon_core)
    falcon_options(falcon_inventory)
    add_custom_target(show_inventory COMMAND falcon_inventory DEPENDS falcon_inventory)
    add_subdirectory(tests)
endif()

if(FALCON_BENCHMARK)
    add_executable(falcon_bench benchmarks/decode.cpp)
    target_include_directories(falcon_bench PRIVATE src/decoder)
    target_link_libraries(falcon_bench PRIVATE falcon_core)
    falcon_options(falcon_bench)
    set(sample "${FALCON_CORPUS}/NVIDIA.RTX4090.24576.220830/app01_pmu/imem.bin")
    if(NOT EXISTS "${sample}")
        unset(sample)
    endif()
    add_custom_target(run_benchmark COMMAND falcon_bench ${sample} DEPENDS falcon_bench)
endif()
