# SPDX-License-Identifier: LicenseRef-MITNC-1.0
cmake_minimum_required(VERSION 3.16)
project(opengfw-ml VERSION 0.8.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(USE_ONNXRUNTIME "Enable ONNX Runtime C++ API (XNNPACK / CPU EP for IPQ9570 ARMv8.0-A)" OFF)
option(USE_LIGHTGBM "Enable LightGBM C API for M1 GBDT fast-path" OFF)
option(STRICT_NATIVE_DEPS "Fail configure if requested native LightGBM or ONNX Runtime libraries are missing" ON)

find_package(Threads REQUIRED)

add_executable(opengfw-ml
    src/main.cpp
)

target_include_directories(opengfw-ml PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(opengfw-ml PRIVATE
    Threads::Threads
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(opengfw-ml PRIVATE
        -O3
        -Wall
        -Wextra
        -Wno-unused-parameter
    )
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
        # Qualcomm IPQ9570 Cortex-A73 is ARMv8.0-A (NEON/ASIMD, no ARMv8.2 SDOT/UDOT).
        target_compile_options(opengfw-ml PRIVATE -march=armv8-a)
    endif()
endif()

if(USE_ONNXRUNTIME)
    find_path(ONNXRUNTIME_INCLUDE_DIR onnxruntime_cxx_api.h
        HINTS /usr/include/onnxruntime /usr/local/include/onnxruntime ${ONNXRUNTIME_ROOT}/include)
    find_library(ONNXRUNTIME_LIB onnxruntime
        HINTS /usr/lib /usr/local/lib ${ONNXRUNTIME_ROOT}/lib)
    if(ONNXRUNTIME_INCLUDE_DIR AND ONNXRUNTIME_LIB)
        target_compile_definitions(opengfw-ml PRIVATE USE_ONNXRUNTIME=1)
        target_include_directories(opengfw-ml PRIVATE ${ONNXRUNTIME_INCLUDE_DIR})
        target_link_libraries(opengfw-ml PRIVATE ${ONNXRUNTIME_LIB})
        message(STATUS "ONNX Runtime enabled: ${ONNXRUNTIME_LIB}")
    else()
        if(STRICT_NATIVE_DEPS)
            message(FATAL_ERROR "USE_ONNXRUNTIME=ON requested but headers/libs not found (set STRICT_NATIVE_DEPS=OFF only for non-release dev fallback)")
        else()
            message(WARNING "USE_ONNXRUNTIME=ON requested but headers/libs not found; falling back to standalone engine")
        endif()
    endif()
endif()

if(USE_LIGHTGBM)
    find_path(LIGHTGBM_INCLUDE_DIR LightGBM/c_api.h
        HINTS /usr/include /usr/local/include ${LIGHTGBM_ROOT}/include)
    find_library(LIGHTGBM_LIB _lightgbm
        HINTS /usr/lib /usr/local/lib ${LIGHTGBM_ROOT}/lib)
    if(LIGHTGBM_INCLUDE_DIR AND LIGHTGBM_LIB)
        target_compile_definitions(opengfw-ml PRIVATE USE_LIGHTGBM=1)
        target_include_directories(opengfw-ml PRIVATE ${LIGHTGBM_INCLUDE_DIR})
        target_link_libraries(opengfw-ml PRIVATE ${LIGHTGBM_LIB})
        message(STATUS "LightGBM C API enabled: ${LIGHTGBM_LIB}")
    else()
        if(STRICT_NATIVE_DEPS)
            message(FATAL_ERROR "USE_LIGHTGBM=ON requested but headers/libs not found (set STRICT_NATIVE_DEPS=OFF only for non-release dev fallback)")
        else()
            message(WARNING "USE_LIGHTGBM=ON requested but headers/libs not found; falling back to built-in M1 scorer")
        endif()
    endif()
endif()

install(TARGETS opengfw-ml RUNTIME DESTINATION bin)
