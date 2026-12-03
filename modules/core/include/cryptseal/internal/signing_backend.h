#pragma once

#include <cryptseal/internal/backend.h>

namespace cryptseal {

struct SigningPlatform {
    uint32_t backend = CS_BACKEND_NONE;
    uint32_t algorithm = CS_SIGNING_NONE;
    NativeCapabilities (*probe)() = nullptr;
    Bytes (*create)(View label, NativeCapabilities& report) = nullptr;
    void (*open)(View reference, NativeCapabilities& report) = nullptr;
    Bytes (*public_key)(View reference) = nullptr;
    Bytes (*sign)(View reference, View message) = nullptr;
    void (*delete_key)(View reference) = nullptr;
    uint32_t assessable_capabilities = 0;
    std::shared_ptr<void> (*session)() = nullptr;
};

extern const SigningPlatform signing_platform;
void verify_signature(uint32_t algorithm, View public_key, View message, View signature);

} // namespace cryptseal
