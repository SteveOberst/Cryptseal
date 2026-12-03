find_package(JNI REQUIRED COMPONENTS JVM)
add_library(cryptseal_jni OBJECT "${CRYPTSEAL_GENERATED_DIR}/jni/bindings.cpp")
cryptseal_native_target(cryptseal_jni)
target_include_directories(cryptseal_jni PRIVATE ${JNI_INCLUDE_DIRS}
    "${CMAKE_CURRENT_SOURCE_DIR}" "${CRYPTSEAL_GENERATED_DIR}/jni")
set_target_properties(cryptseal_jni PROPERTIES FOLDER Bindings/JVM)
