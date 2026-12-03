cmake_minimum_required(VERSION 3.25)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_CURRENT_BINARY_DIR)
    message(FATAL_ERROR "Use a separate build directory, for example cmake -S . -B build/local")
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/version.txt"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/public-headers.txt")
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/version.txt" CRYPTSEAL_RELEASE_VERSION LIMIT_COUNT 1)
if(NOT CRYPTSEAL_RELEASE_VERSION MATCHES "^([0-9]+\\.[0-9]+\\.[0-9]+)(-(alpha|beta|rc)\\.[0-9]+)?$")
    message(FATAL_ERROR "Invalid Cryptseal release version: ${CRYPTSEAL_RELEASE_VERSION}")
endif()
set(CRYPTSEAL_VERSION "${CMAKE_MATCH_1}")
if(CMAKE_HOST_APPLE AND NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET)
    set(CMAKE_OSX_DEPLOYMENT_TARGET 12.0 CACHE STRING "Minimum macOS deployment target")
endif()
project(cryptseal VERSION ${CRYPTSEAL_VERSION} LANGUAGES C CXX)

option(BUILD_TESTING "Build Cryptseal tests and diagnostic utilities" ${PROJECT_IS_TOP_LEVEL})
option(CRYPTSEAL_BUILD_JVM "Build the JNI bridge into the native library" OFF)
option(CRYPTSEAL_BUILD_EXAMPLES "Build the C example" OFF)
option(CRYPTSEAL_WITH_FIDO2 "Build explicit external FIDO2 support" ON)
set(CRYPTSEAL_FIDO2_ROOT "" CACHE PATH "Official libfido2 SDK root on Windows")

include(CTest)
include(GNUInstallDirs)
list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")
include(CryptsealTargetOptions)
set_property(GLOBAL PROPERTY USE_FOLDERS ON)

# Generate disposable SDK sources for every build, including Python-only wheels.
# Clang parses the C++ contract; no Java or JNAerator is needed here.
find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
file(STRINGS "${PROJECT_SOURCE_DIR}/cmake/public-headers.txt" contract_headers)
foreach(header IN LISTS contract_headers)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${PROJECT_SOURCE_DIR}/include/cryptseal/${header}")
endforeach()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${PROJECT_SOURCE_DIR}/tools/generate_abi_values.py"
    "${PROJECT_SOURCE_DIR}/tools/generate_api.py"
    "${PROJECT_SOURCE_DIR}/tools/generation.py"
    "${PROJECT_SOURCE_DIR}/tools/cpp_api.py"
    "${PROJECT_SOURCE_DIR}/tools/abi_transport.py")
file(GLOB api_templates CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/tools/api_templates/*")
file(GLOB_RECURSE cpp_headers CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/include/cryptseal/*.hpp")
file(GLOB python_runtime CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/python/src/cryptseal/*")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${api_templates} ${cpp_headers} ${python_runtime})
set(CRYPTSEAL_GENERATED_DIR "${PROJECT_BINARY_DIR}/generated")
execute_process(COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tools/generate_api.py" --output-dir "${CRYPTSEAL_GENERATED_DIR}"
    COMMAND_ERROR_IS_FATAL ANY)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" architecture)
if(CMAKE_GENERATOR_PLATFORM)
    string(TOLOWER "${CMAKE_GENERATOR_PLATFORM}" architecture)
elseif(APPLE AND CMAKE_OSX_ARCHITECTURES)
    set(architecture "${CMAKE_OSX_ARCHITECTURES}")
endif()
if(architecture MATCHES "^(amd64|x64|x86_64)$")
    set(architecture x86_64)
elseif(architecture MATCHES "^(aarch64|arm64)$")
    set(architecture aarch64)
elseif(CRYPTSEAL_BUILD_JVM)
    message(FATAL_ERROR "Unsupported JVM native architecture: ${architecture}")
endif()

if(WIN32)
    if(NOT MSVC)
        message(FATAL_ERROR "Windows requires MSVC or clang-cl with Windows SDK/C++/WinRT. In CLion select a Visual Studio toolchain instead of MinGW.")
    endif()
    set(artifact_os windows)
elseif(APPLE)
    set(artifact_os macos)
    enable_language(Swift)
else()
    string(TOLOWER "${CMAKE_SYSTEM_NAME}" artifact_os)
endif()

add_subdirectory(modules)
if(BUILD_TESTING)
    add_subdirectory(tests/native)
endif()
if(CRYPTSEAL_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
include(CryptsealPackaging)
