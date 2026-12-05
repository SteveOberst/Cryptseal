#include <cryptseal/internal/backend.h>
#include <cryptseal/internal/operation.h>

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
    check(cs_mac_create(label.data(), label.size(), reference.data(), reference.size(), &written,
                        operation_reason()));
    require(written != 0 && written <= reference.size(), CS_PLATFORM_ERROR);
    reference.resize(written);
    return reference;
}

void open(const View reference, NativeCapabilities&) { check(cs_mac_open(reference.data(), reference.size())); }

void protect_key(const View reference, const Output capsule, const Output key) {
    check(cs_mac_wrap(reference.data(), reference.size(), capsule.data(), key.data()));
}

void unprotect_key(const View reference, const View capsule, const Output key) {
    check(cs_mac_unwrap(reference.data(), reference.size(), capsule.data(), key.data(), operation_reason()));
}

cs_status check_gate(const View reference) { return cs_mac_check_gate(reference.data(), reference.size()); }

constexpr uint32_t hardware = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY;
NativeCapabilities probe_silent() {
    const auto status = cs_mac_has_enclave();
    return {
        .backend = CS_BACKEND_SECURE_ENCLAVE_SILENT,
        .availability = status == CS_OK ? CS_AVAILABILITY_CANDIDATE : CS_AVAILABILITY_UNAVAILABLE,
        .reason = status,
        .enforced = status == CS_OK ? CS_SILENT_OPERATIONS | CS_PERSISTENT_KEYS |
            CS_ENCRYPTION_WITHOUT_AUTHENTICATION : 0u,
        .unavailable = CS_USER_VERIFICATION_REQUIRED | CS_USER_VERIFICATION_REQUESTED |
            CS_FRESH_USER_VERIFICATION | CS_PIN_AUTHENTICATION | CS_BIOMETRIC_AUTHENTICATION |
            CS_DELETE_CREDENTIAL,
    };
}

Bytes create_silent(View, NativeCapabilities& report) {
    Bytes reference(CS_MAX_REFERENCE - 5);
    size_t written{};
    check(cs_mac_create_silent(reference.data(), reference.size(), &written));
    require(written != 0 && written <= reference.size(), CS_PLATFORM_ERROR);
    reference.resize(written);
    report.enforced |= hardware;
    return reference;
}

const Platform silent_platform{
    .backend = CS_BACKEND_SECURE_ENCLAVE_SILENT,
    .capsule_size = wrapped_key_size,
    .probe = probe_silent,
    .create = create_silent,
    .open = [](View reference, NativeCapabilities& report) {
        check(cs_mac_open_silent(reference.data(), reference.size()));
        report.enforced |= hardware;
    },
    .protect_key = protect_key,
    .unprotect_key = [](View reference, View capsule, Output key) {
        check(cs_mac_unwrap_silent(reference.data(), reference.size(), capsule.data(), key.data()));
    },
    .check_gate = [](View) -> cs_status { return CS_UNSUPPORTED; },
    .delete_key = [](View) { throw Error{CS_UNSUPPORTED}; },
    .assessable_capabilities = hardware,
};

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

const Platform& storage_platform(uint32_t required) {
    return (required & CS_SILENT_OPERATIONS) != 0 ? silent_platform : platform;
}
const Platform& storage_platform_for(const uint32_t backend) {
    if (backend == silent_platform.backend) return silent_platform;
    require(backend == platform.backend, CS_WRONG_KEY);
    return platform;
}

} // namespace cryptseal
