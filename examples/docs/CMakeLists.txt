# Executable documentation uses the separately linked test composition.
foreach(language IN ITEMS c cpp)
    foreach(example IN ITEMS probe roundtrip vault signing policy)
        set(target "cryptseal-docs-fixture-${language}-${example}")
        add_executable(${target} "${language}/${example}.${language}")
        target_include_directories(${target} PRIVATE "${PROJECT_SOURCE_DIR}/include")
        target_link_libraries(${target} PRIVATE cryptseal-fixture)
        set_target_properties(${target} PROPERTIES FOLDER Tests/Documentation
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bin")
        if(WIN32)
            add_custom_command(TARGET ${target} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:cryptseal-fixture>" "$<TARGET_FILE_DIR:${target}>")
        endif()
    endforeach()
endforeach()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME cryptseal.docs-native COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/run_doc_examples.py"
    --native-bin "$<TARGET_FILE_DIR:cryptseal-docs-fixture-c-probe>"
    --work "${CMAKE_CURRENT_BINARY_DIR}/checks")
