add_executable(cryptseal-probe-test probe.c)
target_link_libraries(cryptseal-probe-test PRIVATE cryptseal)
add_test(NAME cryptseal.probe COMMAND cryptseal-probe-test)

add_executable(cryptseal-verify-test verify.cpp)
target_link_libraries(cryptseal-verify-test PRIVATE cryptseal)
set_target_properties(cryptseal-verify-test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" FOLDER Tests)
add_test(NAME cryptseal.verify COMMAND cryptseal-verify-test)

add_executable(cryptseal-hardware hardware.cpp)
target_link_libraries(cryptseal-hardware PRIVATE cryptseal)
set_target_properties(cryptseal-probe-test cryptseal-hardware PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" FOLDER Tests)

if(WIN32)
    set(cryptseal_composition_platform_libraries cryptseal_crypto cryptseal_windows_system)
else()
    set(cryptseal_composition_platform_libraries cryptseal_crypto)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CRYPTSEAL_TSS2_FOUND)
    find_program(SWTPM_EXECUTABLE swtpm)
    find_program(SWTPM_IOCTL_EXECUTABLE swtpm_ioctl)
    if(SWTPM_EXECUTABLE AND SWTPM_IOCTL_EXECUTABLE)
        add_executable(cryptseal-linux-tpm-integration
            "${PROJECT_SOURCE_DIR}/tests/linux/tpm_integration.cpp"
            "${PROJECT_SOURCE_DIR}/modules/linux/src/storage_tpm.cpp")
        cryptseal_native_target(cryptseal-linux-tpm-integration)
        target_compile_definitions(cryptseal-linux-tpm-integration PRIVATE CRYPTSEAL_TPM_TEST_TCTI)
        target_include_directories(cryptseal-linux-tpm-integration PRIVATE
            "${PROJECT_SOURCE_DIR}/modules/linux/src"
            ${CRYPTSEAL_TSS2_INCLUDE_DIRS})
        target_link_libraries(cryptseal-linux-tpm-integration PRIVATE
            cryptseal_backend_contract cryptseal_abi_support cryptseal_crypto ${CMAKE_DL_LIBS})
        set_target_properties(cryptseal-linux-tpm-integration PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" FOLDER Tests/Diagnostics)
        add_test(NAME cryptseal.linux-tpm-integration
            COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/linux/run_swtpm.py"
                --swtpm "${SWTPM_EXECUTABLE}" --ioctl "${SWTPM_IOCTL_EXECUTABLE}"
                --program "$<TARGET_FILE:cryptseal-linux-tpm-integration>")
    endif()
endif()

# Isolated cross-platform composition test: production storage_tpm.cpp with
# software-only Hello/TPM fakes and the real platform crypto implementation.
add_executable(cryptseal-tpm-composition-test
    storage_tpm.cpp "${PROJECT_SOURCE_DIR}/modules/windows/src/storage_tpm.cpp")
cryptseal_native_target(cryptseal-tpm-composition-test)
target_link_libraries(cryptseal-tpm-composition-test PRIVATE cryptseal_backend_contract)
target_include_directories(cryptseal-tpm-composition-test PRIVATE "${PROJECT_SOURCE_DIR}/modules/windows/src")
target_link_libraries(cryptseal-tpm-composition-test PRIVATE
    cryptseal_abi_support ${cryptseal_composition_platform_libraries})
set_target_properties(cryptseal-tpm-composition-test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" FOLDER Tests/Diagnostics)
add_test(NAME cryptseal.tpm-composition COMMAND cryptseal-tpm-composition-test)

if(WIN32)

    # Explicit, UI-free diagnostic for real TPM persistence; intentionally not
    # registered with CTest because it creates and deletes a native key.
    add_executable(cryptseal-windows-tpm-test windows_tpm.cpp
        "${PROJECT_SOURCE_DIR}/modules/windows/src/tpm_key.cpp")
    cryptseal_native_target(cryptseal-windows-tpm-test)
    target_compile_definitions(cryptseal-windows-tpm-test PRIVATE CRYPTSEAL_TPM_TEST_TRACE)
    target_link_libraries(cryptseal-windows-tpm-test PRIVATE cryptseal_backend_contract)
    target_include_directories(cryptseal-windows-tpm-test PRIVATE "${PROJECT_SOURCE_DIR}/modules/windows/src")
    target_link_libraries(cryptseal-windows-tpm-test PRIVATE
        cryptseal_abi_support cryptseal_crypto cryptseal_windows_system)
    set_target_properties(cryptseal-windows-tpm-test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" FOLDER Tests/Diagnostics)

    add_executable(cryptseal-windows-runtime windows_runtime.cpp)
    target_link_libraries(cryptseal-windows-runtime PRIVATE cryptseal)
    set_target_properties(cryptseal-windows-runtime PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" FOLDER Tests)
    add_test(NAME cryptseal.windows-runtime COMMAND cryptseal-windows-runtime)

    add_executable(cryptseal-windows-signing windows_signing.cpp
        "${PROJECT_SOURCE_DIR}/modules/windows/src/hello_signing.cpp")
    cryptseal_native_target(cryptseal-windows-signing)
    target_link_libraries(cryptseal-windows-signing PRIVATE cryptseal_backend_contract)
    target_compile_definitions(cryptseal-windows-signing PRIVATE CRYPTSEAL_HELLO_TEST_TRACE)
    target_include_directories(cryptseal-windows-signing PRIVATE "${PROJECT_SOURCE_DIR}/modules/windows/src")
    target_link_libraries(cryptseal-windows-signing PRIVATE
        cryptseal_abi_support cryptseal_crypto cryptseal_windows_system)

    set_target_properties(cryptseal-windows-signing
        PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" FOLDER Tests/Diagnostics)
endif()

add_executable(cryptseal-core-test core.cpp fixture.cpp)
cryptseal_native_target(cryptseal-core-test)
    target_link_libraries(cryptseal-core-test PRIVATE cryptseal_backend_contract)
target_link_libraries(cryptseal-core-test PRIVATE cryptseal_abi_support cryptseal_core cryptseal_crypto cryptseal_fido_stub)
set_target_properties(cryptseal-core-test PROPERTIES FOLDER Tests)
add_test(NAME cryptseal.core COMMAND cryptseal-core-test)

if(BUILD_TESTING)
    add_library(cryptseal-fixture SHARED fixture.cpp)
    cryptseal_native_target(cryptseal-fixture)
    target_link_libraries(cryptseal-fixture PRIVATE cryptseal_backend_contract)
    target_link_libraries(cryptseal-fixture PRIVATE
        cryptseal_abi_support cryptseal_core cryptseal_signing_core cryptseal_crypto cryptseal_fido_stub)
    if(CRYPTSEAL_BUILD_JVM)
        target_link_libraries(cryptseal-fixture PRIVATE cryptseal_jni)
    endif()
    target_sources(cryptseal-fixture PRIVATE signing_fixture.cpp)
    set_target_properties(cryptseal-fixture PROPERTIES FOLDER Tests)
    install(FILES "$<TARGET_FILE:cryptseal-fixture>"
        DESTINATION "META-INF/cryptseal/${artifact_os}-${architecture}" RENAME "$<TARGET_FILE_NAME:cryptseal>"
        COMPONENT test-fixture EXCLUDE_FROM_ALL)
endif()

add_executable(cryptseal-signing-test signing.cpp signing_fixture.cpp fixture.cpp)
cryptseal_native_target(cryptseal-signing-test)
target_link_libraries(cryptseal-signing-test PRIVATE cryptseal_backend_contract)
target_link_libraries(cryptseal-signing-test PRIVATE
    cryptseal_abi_support cryptseal_core cryptseal_signing_core cryptseal_crypto cryptseal_fido_stub)
add_test(NAME cryptseal.signing COMMAND cryptseal-signing-test)

add_executable(cryptseal-cpp-test cpp_api.cpp fixture.cpp)
cryptseal_native_target(cryptseal-cpp-test)
    target_link_libraries(cryptseal-cpp-test PRIVATE cryptseal_backend_contract)
target_link_libraries(cryptseal-cpp-test PRIVATE
    cryptseal_abi_support cryptseal_core cryptseal_signing_core cryptseal_crypto cryptseal_fido_stub)
target_sources(cryptseal-cpp-test PRIVATE signing_fixture.cpp)
set_target_properties(cryptseal-cpp-test PROPERTIES FOLDER Tests)
add_test(NAME cryptseal.cpp COMMAND cryptseal-cpp-test)

# Compiler-backed verification of the generated numeric values and field offsets.
add_executable(cryptseal-abi-values "${CRYPTSEAL_GENERATED_DIR}/native/abi_values.cpp")
target_include_directories(cryptseal-abi-values PRIVATE "${PROJECT_SOURCE_DIR}/include")
add_test(NAME cryptseal.abi-values COMMAND cryptseal-abi-values)

add_subdirectory("${PROJECT_SOURCE_DIR}/examples/docs" "${PROJECT_BINARY_DIR}/docs-examples")

if(APPLE)
    add_subdirectory("${PROJECT_SOURCE_DIR}/modules/macos/tests" "${PROJECT_BINARY_DIR}/macos-tests")
endif()
