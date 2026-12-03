add_executable(cryptseal-example native.c)
target_link_libraries(cryptseal-example PRIVATE cryptseal::cryptseal)
set_target_properties(cryptseal-example PROPERTIES
    FOLDER Examples RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

add_executable(cryptseal-example-cpp native.cpp)
target_link_libraries(cryptseal-example-cpp PRIVATE cryptseal::cpp)
set_target_properties(cryptseal-example-cpp PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" FOLDER Examples)

# These user-facing programs link the production SDK. Test compositions use
# separate target names and binaries in tests/native and examples/docs.
foreach(language IN ITEMS c cpp)
    foreach(example IN ITEMS probe roundtrip vault signing policy)
        set(target "cryptseal-docs-${language}-${example}")
        add_executable(${target} "docs/${language}/${example}.${language}")
        if(language STREQUAL "cpp")
            target_link_libraries(${target} PRIVATE cryptseal::cpp)
        else()
            target_link_libraries(${target} PRIVATE cryptseal::cryptseal)
        endif()
        set_target_properties(${target} PROPERTIES FOLDER Examples/Documentation
            RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/doc-programs")
        if(WIN32)
            add_custom_command(TARGET ${target} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:cryptseal>" "$<TARGET_FILE_DIR:${target}>")
            get_target_property(runtime_files cryptseal_fido CRYPTSEAL_RUNTIME_FILES)
            if(runtime_files)
                add_custom_command(TARGET ${target} POST_BUILD
                    COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    ${runtime_files} "$<TARGET_FILE_DIR:${target}>")
            endif()
        endif()
    endforeach()
endforeach()
