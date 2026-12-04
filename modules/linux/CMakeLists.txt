find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(TSS2_ESYS QUIET IMPORTED_TARGET tss2-esys>=3.2.0)
    pkg_check_modules(TSS2_TCTILDR QUIET IMPORTED_TARGET tss2-tctildr>=3.2.0)
endif()

if(TSS2_ESYS_FOUND AND TSS2_TCTILDR_FOUND)
    set(cryptseal_linux_tpm_source src/storage_tpm.cpp)
    set(cryptseal_linux_tpm_libraries ${CMAKE_DL_LIBS})
else()
    message(STATUS "tpm2-tss development files not found; Linux TPM storage will be unavailable")
    set(cryptseal_linux_tpm_source src/storage_tpm_stub.cpp)
endif()
set(CRYPTSEAL_TSS2_FOUND ${TSS2_ESYS_FOUND} CACHE INTERNAL "Whether TPM2-TSS development headers are available")
set(CRYPTSEAL_TSS2_INCLUDE_DIRS ${TSS2_ESYS_INCLUDE_DIRS} ${TSS2_TCTILDR_INCLUDE_DIRS}
    CACHE INTERNAL "TPM2-TSS include directories")

add_library(cryptseal_linux_platform OBJECT src/backend.cpp ${cryptseal_linux_tpm_source}
    "${PROJECT_SOURCE_DIR}/modules/unsupported/src/signing.cpp")
cryptseal_native_target(cryptseal_linux_platform)
target_link_libraries(cryptseal_linux_platform PRIVATE
    cryptseal_backend_contract ${cryptseal_linux_tpm_libraries})
if(TSS2_ESYS_FOUND AND TSS2_TCTILDR_FOUND)
    target_include_directories(cryptseal_linux_platform PRIVATE ${TSS2_ESYS_INCLUDE_DIRS} ${TSS2_TCTILDR_INCLUDE_DIRS})
endif()
add_library(cryptseal_platform ALIAS cryptseal_linux_platform)
set_target_properties(cryptseal_linux_platform PROPERTIES FOLDER Native/Linux)
