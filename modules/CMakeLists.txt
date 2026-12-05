add_subdirectory(core)
add_subdirectory(unsupported)
if(WIN32)
    add_subdirectory(windows)
elseif(APPLE)
    add_subdirectory(macos)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_subdirectory(openssl)
    add_subdirectory(linux)
else()
    add_subdirectory(openssl)
    add_library(cryptseal_platform ALIAS cryptseal_unsupported_platform)
endif()

if(CRYPTSEAL_WITH_FIDO2 AND (NOT WIN32 OR CRYPTSEAL_FIDO2_ROOT))
    add_subdirectory(fido2)
    add_library(cryptseal_fido ALIAS cryptseal_fido2)
else()
    add_library(cryptseal_fido ALIAS cryptseal_fido_stub)
    if(WIN32 AND CRYPTSEAL_WITH_FIDO2)
        message(STATUS "External FIDO2 disabled for this Windows build. Set CRYPTSEAL_FIDO2_ROOT to enable it.")
    endif()
endif()

add_library(cryptseal SHARED)
add_library(cryptseal::cryptseal ALIAS cryptseal)
cryptseal_native_target(cryptseal)
target_link_libraries(cryptseal PRIVATE
    cryptseal_abi_support cryptseal_core cryptseal_signing_core cryptseal_platform cryptseal_crypto cryptseal_fido)
target_include_directories(cryptseal PUBLIC
    "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
set_target_properties(cryptseal PROPERTIES
    FOLDER Native
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
if(UNIX AND NOT APPLE)
    set_target_properties(cryptseal PROPERTIES BUILD_RPATH "$ORIGIN" INSTALL_RPATH "$ORIGIN")
endif()
if(CRYPTSEAL_BUILD_JVM)
    add_subdirectory("${PROJECT_SOURCE_DIR}/jvm/src/main/cpp" "${CMAKE_CURRENT_BINARY_DIR}/jni")
    target_link_libraries(cryptseal PRIVATE cryptseal_jni)
endif()

get_target_property(runtime_files cryptseal_fido CRYPTSEAL_RUNTIME_FILES)
if(runtime_files)
    foreach(file IN LISTS runtime_files)
        add_custom_command(TARGET cryptseal POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${file}" "$<TARGET_FILE_DIR:cryptseal>")
    endforeach()
endif()

add_subdirectory(cpp)
