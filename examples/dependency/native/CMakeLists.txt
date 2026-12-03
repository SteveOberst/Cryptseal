cmake_minimum_required(VERSION 3.25)
project(cryptseal_consumer LANGUAGES CXX)

# #region dependency
set(CRYPTSEAL_VERSION "@CRYPTSEAL_VERSION@")
if(WIN32 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64)$")
    set(CRYPTSEAL_PLATFORM windows-x86_64)
elseif(APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")
    set(CRYPTSEAL_PLATFORM macos-aarch64)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
       CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64)$")
    set(CRYPTSEAL_PLATFORM linux-x86_64)
else()
    message(FATAL_ERROR "Build Cryptseal from source for this target")
endif()
include(FetchContent)
set(cryptseal_repository "https://github.com/SteveOberst/Cryptseal")
set(cryptseal_release
    "${cryptseal_repository}/releases/download/v${CRYPTSEAL_VERSION}")
set(cryptseal_archive
    "cryptseal-${CRYPTSEAL_VERSION}-${CRYPTSEAL_PLATFORM}.zip")
FetchContent_Declare(cryptseal_sdk
    URL "${cryptseal_release}/${cryptseal_archive}")
FetchContent_MakeAvailable(cryptseal_sdk)
find_package(cryptseal CONFIG REQUIRED
    PATHS "${cryptseal_sdk_SOURCE_DIR}" NO_DEFAULT_PATH)
if(NOT cryptseal_RELEASE_VERSION STREQUAL CRYPTSEAL_VERSION)
    message(FATAL_ERROR "Cryptseal release version mismatch")
endif()
# #endregion dependency

add_executable(my_app main.cpp)
target_link_libraries(my_app PRIVATE cryptseal::cpp)
if(WIN32)
    add_custom_command(TARGET my_app POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${cryptseal_sdk_SOURCE_DIR}/bin" "$<TARGET_FILE_DIR:my_app>")
endif()
