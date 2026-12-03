# Compile the production Swift implementation with a test-only entry point.
# No Secure Enclave key is created or accessed by this unattended suite.
get_target_property(cryptseal_macos_test_sources cryptseal_apple CRYPTSEAL_SWIFT_SOURCES)
add_executable(cryptseal-macos-swift-test main.swift ${cryptseal_macos_test_sources})
target_compile_options(cryptseal-macos-swift-test PRIVATE
    "-import-objc-header" "${CMAKE_CURRENT_LIST_DIR}/../src/status_bridge.h"
    "-I${PROJECT_SOURCE_DIR}/include")
target_link_libraries(cryptseal-macos-swift-test PRIVATE
    "-framework CryptoKit" "-framework Security" "-framework LocalAuthentication")
set_target_properties(cryptseal-macos-swift-test PROPERTIES
    Swift_MODULE_NAME CryptsealMacOSTests
    FOLDER Tests/macOS RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
add_test(NAME cryptseal.macos-swift COMMAND cryptseal-macos-swift-test)
set_tests_properties(cryptseal.macos-swift PROPERTIES TIMEOUT 30)

# Compile the identical production source list, including NativeKeys.swift.
# Test-module aliases emulate the used Apple APIs below that adapter.
# Never install or package this library.
add_library(cryptseal_apple_simulated STATIC ${cryptseal_macos_test_sources} SimulatedAppleAPI.swift)
target_compile_definitions(cryptseal_apple_simulated PRIVATE CRYPTSEAL_MACOS_SIMULATION)
target_compile_options(cryptseal_apple_simulated PRIVATE
    "-import-objc-header" "${CMAKE_CURRENT_LIST_DIR}/../src/status_bridge.h"
    "-I${PROJECT_SOURCE_DIR}/include")
target_link_libraries(cryptseal_apple_simulated PRIVATE
    "-framework CryptoKit" "-framework Security" "-framework LocalAuthentication")
set_target_properties(cryptseal_apple_simulated PROPERTIES FOLDER Tests/macOS)

add_library(cryptseal-macos-simulated SHARED
    ../src/backend.cpp ../src/signing.cpp ../src/crypto.cpp)
cryptseal_native_target(cryptseal-macos-simulated)
target_link_libraries(cryptseal-macos-simulated PRIVATE
    cryptseal_backend_contract cryptseal_abi_support cryptseal_core
    cryptseal_signing_core cryptseal_fido_stub cryptseal_apple_simulated)
if(CRYPTSEAL_BUILD_JVM)
    target_link_libraries(cryptseal-macos-simulated PRIVATE cryptseal_jni)
endif()
set_target_properties(cryptseal-macos-simulated PROPERTIES
    OUTPUT_NAME cryptseal FOLDER Tests/macOS
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/lib")

foreach(language IN ITEMS c cpp)
    foreach(example IN ITEMS probe roundtrip vault signing policy)
        set(target "cryptseal-macos-sim-${language}-${example}")
        add_executable(${target} "${PROJECT_SOURCE_DIR}/examples/docs/${language}/${example}.${language}")
        target_include_directories(${target} PRIVATE "${PROJECT_SOURCE_DIR}/include")
        target_link_libraries(${target} PRIVATE cryptseal-macos-simulated)
        set_target_properties(${target} PROPERTIES FOLDER Tests/macOS
            OUTPUT_NAME "cryptseal-docs-fixture-${language}-${example}"
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bin")
    endforeach()
endforeach()

add_test(NAME cryptseal.macos-simulated COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/run_macos_simulated.py"
    --library "$<TARGET_FILE:cryptseal-macos-simulated>"
    --native-bin "$<TARGET_FILE_DIR:cryptseal-macos-sim-c-probe>"
    --work "${CMAKE_CURRENT_BINARY_DIR}/checks")
set_tests_properties(cryptseal.macos-simulated PROPERTIES TIMEOUT 120)
