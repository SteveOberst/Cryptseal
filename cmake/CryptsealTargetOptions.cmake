include_guard(GLOBAL)

function(cryptseal_native_target target)
    target_compile_features(${target} PRIVATE cxx_std_20)
    target_include_directories(${target} PRIVATE
        "${PROJECT_SOURCE_DIR}/include")
    target_compile_definitions(${target} PRIVATE CRYPTSEAL_BUILD)
    if(WIN32)
        target_compile_definitions(${target} PRIVATE
            WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    endif()
    if(MSVC)
        target_compile_options(${target} PRIVATE
            "$<$<COMPILE_LANGUAGE:C,CXX>:/W4;/sdl;/guard:cf>"
            "$<$<COMPILE_LANGUAGE:CXX>:/permissive->"
            "$<$<COMPILE_LANGUAGE:CXX>:/EHsc>")
        target_link_options(${target} PRIVATE "$<$<LINK_LANGUAGE:C,CXX>:/guard:cf>")
    else()
        target_compile_options(${target} PRIVATE
            "$<$<COMPILE_LANGUAGE:C,CXX>:-Wall;-Wextra;-Wpedantic>")
    endif()
endfunction()
