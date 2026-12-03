# Stubs are also used by the isolated test fixture when real FIDO2 is enabled.
add_library(cryptseal_fido_stub OBJECT EXCLUDE_FROM_ALL src/fido.cpp)
cryptseal_native_target(cryptseal_fido_stub)
target_link_libraries(cryptseal_fido_stub PRIVATE cryptseal_backend_contract)
add_library(cryptseal_unsupported_platform OBJECT EXCLUDE_FROM_ALL src/backend.cpp src/signing.cpp)
cryptseal_native_target(cryptseal_unsupported_platform)
target_link_libraries(cryptseal_unsupported_platform PRIVATE cryptseal_backend_contract)
set_target_properties(cryptseal_fido_stub cryptseal_unsupported_platform
    PROPERTIES FOLDER Native/Unsupported)
