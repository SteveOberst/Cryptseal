cmake_minimum_required(VERSION 3.25)
project(cryptseal_fido2_integration LANGUAGES C CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "The virtual CTAP integration harness requires Linux")
endif()

# An explicit test composition. It never changes production transport selection.
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(CRYPTSEAL_WITH_FIDO2 ON CACHE BOOL "" FORCE)
set(CRYPTSEAL_BUILD_JVM OFF CACHE BOOL "" FORCE)
set(CRYPTSEAL_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
get_filename_component(cryptseal_root "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
add_subdirectory("${cryptseal_root}" cryptseal EXCLUDE_FROM_ALL)
find_package(PkgConfig REQUIRED)
pkg_check_modules(VIRTUAL_FIDO2 REQUIRED IMPORTED_TARGET libfido2>=1.14.0)

add_executable(cryptseal-fido2-integration integration.cpp transport.cpp)
target_compile_features(cryptseal-fido2-integration PRIVATE cxx_std_20)
target_compile_options(cryptseal-fido2-integration PRIVATE -Wall -Wextra -Wpedantic)
target_include_directories(cryptseal-fido2-integration PRIVATE "${cryptseal_root}/include")
target_link_libraries(cryptseal-fido2-integration PRIVATE
    cryptseal_backend_contract
    cryptseal_abi_support cryptseal_core cryptseal_signing_core cryptseal_platform
    cryptseal_crypto cryptseal_fido2 PkgConfig::VIRTUAL_FIDO2)
# This symbol substitution applies only to objects linked into this executable.
target_link_options(cryptseal-fido2-integration PRIVATE
    "LINKER:--wrap=fido_dev_new" "LINKER:--wrap=fido_dev_info_manifest")
