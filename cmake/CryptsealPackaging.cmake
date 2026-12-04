include(CMakePackageConfigHelpers)

if(CRYPTSEAL_BUILD_JVM)
    install(FILES "$<TARGET_FILE:cryptseal>" DESTINATION "META-INF/cryptseal/${artifact_os}-${architecture}"
        COMPONENT jvm)
endif()

get_target_property(runtime_files cryptseal_fido CRYPTSEAL_RUNTIME_FILES)
if(WIN32 AND CRYPTSEAL_BUILD_JVM)
    set(runtime_manifest "")
    if(runtime_files)
        foreach(file IN LISTS runtime_files)
            get_filename_component(name "${file}" NAME)
            string(APPEND runtime_manifest "${name}\n")
        endforeach()
    endif()
    file(WRITE "${PROJECT_BINARY_DIR}/dependencies.txt" "${runtime_manifest}")
    install(FILES "${PROJECT_BINARY_DIR}/dependencies.txt"
        DESTINATION "META-INF/cryptseal/${artifact_os}-${architecture}" COMPONENT jvm)
endif()
if(runtime_files)
    foreach(file IN LISTS runtime_files)
        install(FILES "${file}" DESTINATION cryptseal COMPONENT python)
        install(FILES "${file}" DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT native)
        if(CRYPTSEAL_BUILD_JVM)
            install(FILES "${file}" DESTINATION "META-INF/cryptseal/${artifact_os}-${architecture}" COMPONENT jvm)
        endif()
    endforeach()
endif()

if(APPLE)
    set(public_lines)
    file(STRINGS "${PROJECT_SOURCE_DIR}/cmake/public-headers.txt" public_headers)
    foreach(header IN LISTS public_headers)
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
            "${PROJECT_SOURCE_DIR}/include/cryptseal/${header}")
        file(STRINGS "${PROJECT_SOURCE_DIR}/include/cryptseal/${header}" declarations REGEX "^CS_API")
        list(APPEND public_lines ${declarations})
    endforeach()
    set(exported_symbols "")
    foreach(line IN LISTS public_lines)
        if(line MATCHES "(cs_[a-z_]+)\\(")
            string(APPEND exported_symbols "_${CMAKE_MATCH_1}\n")
        endif()
    endforeach()
    if(CRYPTSEAL_BUILD_JVM)
        string(APPEND exported_symbols "_Java_io_github_steveoberst_cryptseal_Native_*\n")
    endif()
    file(GENERATE OUTPUT "${PROJECT_BINARY_DIR}/cryptseal.exports" CONTENT "${exported_symbols}")
    target_link_options(cryptseal PRIVATE "LINKER:-exported_symbols_list,${PROJECT_BINARY_DIR}/cryptseal.exports")
endif()

file(STRINGS "${PROJECT_SOURCE_DIR}/cmake/public-headers.txt" abi_header_names)
set(abi_headers "${PROJECT_SOURCE_DIR}/include/cryptseal/cryptseal.h")
foreach(header IN LISTS abi_header_names)
    list(APPEND abi_headers "${PROJECT_SOURCE_DIR}/include/cryptseal/${header}")
endforeach()
target_sources(cryptseal PUBLIC FILE_SET abi_headers TYPE HEADERS
    BASE_DIRS "${PROJECT_SOURCE_DIR}/include" FILES ${abi_headers})
target_sources(cryptseal_cpp INTERFACE FILE_SET cpp_headers TYPE HEADERS
    BASE_DIRS "${PROJECT_SOURCE_DIR}/include" FILES
    "${PROJECT_SOURCE_DIR}/include/cryptseal/common.hpp"
    "${PROJECT_SOURCE_DIR}/include/cryptseal/cryptseal.hpp"
    "${PROJECT_SOURCE_DIR}/include/cryptseal/detail/native.hpp"
    "${PROJECT_SOURCE_DIR}/include/cryptseal/provider.hpp"
    "${PROJECT_SOURCE_DIR}/include/cryptseal/signing.hpp"
    "${PROJECT_SOURCE_DIR}/include/cryptseal/storage.hpp")
install(TARGETS cryptseal EXPORT cryptsealTargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT native
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT native
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT native
    FILE_SET abi_headers DESTINATION ${CMAKE_INSTALL_INCLUDEDIR} COMPONENT native)
install(TARGETS cryptseal_cpp EXPORT cryptsealTargets
    FILE_SET cpp_headers DESTINATION ${CMAKE_INSTALL_INCLUDEDIR} COMPONENT native)
install(FILES "${PROJECT_SOURCE_DIR}/LICENSE" "${PROJECT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/cryptseal" COMPONENT native)
install(DIRECTORY "${PROJECT_SOURCE_DIR}/third_party/licenses/"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/cryptseal/licenses" COMPONENT native)
install(EXPORT cryptsealTargets NAMESPACE cryptseal::
    FILE cryptseal-targets.cmake DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/cryptseal" COMPONENT native)
configure_package_config_file("${CMAKE_CURRENT_LIST_DIR}/cryptseal-config.cmake.in"
    "${PROJECT_BINARY_DIR}/cryptseal-config.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/cryptseal")
write_basic_package_version_file("${PROJECT_BINARY_DIR}/cryptseal-config-version.cmake"
    VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
install(FILES "${PROJECT_BINARY_DIR}/cryptseal-config.cmake" "${PROJECT_BINARY_DIR}/cryptseal-config-version.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/cryptseal" COMPONENT native)
install(FILES "$<TARGET_FILE:cryptseal>" DESTINATION cryptseal COMPONENT python)
install(DIRECTORY "${CRYPTSEAL_GENERATED_DIR}/python/cryptseal/"
    DESTINATION cryptseal COMPONENT python)

if(UNIX AND (TARGET cryptseal_fido2 OR NOT APPLE))
    configure_file("${PROJECT_SOURCE_DIR}/cmake/bundle-runtime.cmake.in"
        "${PROJECT_BINARY_DIR}/bundle-runtime.in.cmake" @ONLY)
    file(GENERATE OUTPUT "${PROJECT_BINARY_DIR}/bundle-runtime-$<CONFIG>.cmake"
        INPUT "${PROJECT_BINARY_DIR}/bundle-runtime.in.cmake")
    foreach(component IN ITEMS python native)
        install(SCRIPT "${PROJECT_BINARY_DIR}/bundle-runtime-$<CONFIG>.cmake" COMPONENT ${component})
    endforeach()
    if(CRYPTSEAL_BUILD_JVM)
        install(SCRIPT "${PROJECT_BINARY_DIR}/bundle-runtime-$<CONFIG>.cmake" COMPONENT jvm)
    endif()
endif()
