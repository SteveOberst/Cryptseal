set(cryptseal_apple_sources
    "${CMAKE_CURRENT_SOURCE_DIR}/src/SecureEnclave.swift"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Signing.swift"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Authentication.swift"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Capsule.swift"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/ProtectedKeys.swift"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/NativeKeys.swift")
add_library(cryptseal_apple STATIC ${cryptseal_apple_sources} src/status_bridge.h)
set_property(TARGET cryptseal_apple PROPERTY CRYPTSEAL_SWIFT_SOURCES "${cryptseal_apple_sources}")
target_compile_options(cryptseal_apple PRIVATE
    "-import-objc-header" "${CMAKE_CURRENT_SOURCE_DIR}/src/status_bridge.h"
    "-I${PROJECT_SOURCE_DIR}/include")
find_library(SWIFT_CRYPTOKIT CryptoKit REQUIRED)
find_library(APPLE_SECURITY Security REQUIRED)
find_library(APPLE_LOCAL_AUTH LocalAuthentication REQUIRED)
target_link_libraries(cryptseal_apple PRIVATE
    ${SWIFT_CRYPTOKIT} ${APPLE_SECURITY} ${APPLE_LOCAL_AUTH})

add_library(cryptseal_macos_crypto OBJECT src/crypto.cpp)
cryptseal_native_target(cryptseal_macos_crypto)
target_link_libraries(cryptseal_macos_crypto PRIVATE cryptseal_backend_contract)
target_link_libraries(cryptseal_macos_crypto PRIVATE cryptseal_apple)
add_library(cryptseal_crypto ALIAS cryptseal_macos_crypto)

add_library(cryptseal_macos_platform OBJECT src/backend.cpp src/signing.cpp)
cryptseal_native_target(cryptseal_macos_platform)
target_link_libraries(cryptseal_macos_platform PRIVATE cryptseal_backend_contract)
target_link_libraries(cryptseal_macos_platform PRIVATE cryptseal_apple)
add_library(cryptseal_platform ALIAS cryptseal_macos_platform)
set_target_properties(cryptseal_apple cryptseal_macos_crypto cryptseal_macos_platform
    PROPERTIES FOLDER Native/macOS)
