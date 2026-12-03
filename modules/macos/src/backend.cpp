#include <cryptseal/internal/backend.h>

#include "bridge.h"


namespace cryptseal {
namespace {

constexpr size_t wrapped_key_size = 65 + nonce_size + key_size + tag_size;

void check(const cs_status result) { require(result == CS_OK, result); }

NativeCapabilities probe() {
    NativeCapabilities result{
        .backend = CS_BACKEND_SECURE_ENCLAVE,
        .availability = CS_AVAILABILITY_UNAVAILABLE,
        .reason = CS_UNAVAILABLE,
        .enforced = 0,
        .reported = 0,
        .unavailable = CS_PIN_AUTHENTICATION | CS_DELETE_CREDENTIAL,
        .native_detail = 0,
    };
    result.reason = cs_mac_probe(&result.native_detail);
    if (result.reason == CS_OK) {
        result.availability = CS_AVAILABILITY_CANDIDATE;
        result.enforced = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY |
            CS_USER_VERIFICATION_REQUIRED | CS_USER_VERIFICATION_REQUESTED | CS_PERSISTENT_KEYS |
            CS_ENCRYPTION_WITHOUT_AUTHENTICATION;
        result.reported = CS_BIOMETRIC_AUTHENTICATION;
    }
    return result;
}

Bytes create(const View label, NativeCapabilities&) {
    Bytes reference(CS_MAX_REFERENCE - 5);
    size_t written{};
    check(cs_mac_create(label.data(), label.size(), reference.data(), reference.size(), &written));
    require(written != 0 && written <= reference.size(), CS_PLATFORM_ERROR);
    reference.resize(written);
    return reference;
}

void open(const View reference, NativeCapabilities&) { check(cs_mac_open(reference.data(), reference.size())); }

void protect_key(const View reference, const Output capsule, const Output key) {
    check(cs_mac_wrap(reference.data(), reference.size(), capsule.data(), key.data()));
}

void unprotect_key(const View reference, const View capsule, const Output key) {
    check(cs_mac_unwrap(reference.data(), reference.size(), capsule.data(), key.data()));
}

cs_status check_gate(const View reference) { return cs_mac_check_gate(reference.data(), reference.size()); }

} // namespace

const Platform platform{
    .backend = CS_BACKEND_SECURE_ENCLAVE,
    .capsule_size = wrapped_key_size,
    .probe = probe,
    .create = create,
    .open = open,
    .protect_key = protect_key,
    .unprotect_key = unprotect_key,
    .check_gate = check_gate,
    .delete_key = [](View) { throw Error{CS_UNSUPPORTED}; },
};

const Platform& storage_platform(uint32_t) { return platform; }
const Platform& storage_platform_for(const uint32_t backend) {
    require(backend == platform.backend, CS_WRONG_KEY);
    return platform;
}

} // namespace cryptseal
