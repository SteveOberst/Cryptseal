#include <cryptseal/internal/signing_backend.h>
#include <cryptseal/internal/operation.h>

#include "bridge.h"

namespace cryptseal {
namespace {
NativeCapabilities probe() {
    NativeCapabilities report{.backend = CS_BACKEND_SECURE_ENCLAVE, .availability = CS_AVAILABILITY_UNAVAILABLE,
        .reason = CS_UNAVAILABLE, .enforced = 0, .reported = 0,
        .unavailable = CS_ENCRYPTION_WITHOUT_AUTHENTICATION | CS_DELETE_CREDENTIAL | CS_PIN_AUTHENTICATION,
        .native_detail = 0};
    report.reason = cs_mac_probe(&report.native_detail);
    if (report.reason == CS_OK) {
        report.availability = CS_AVAILABILITY_CANDIDATE;
        report.enforced = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY |
            CS_USER_VERIFICATION_REQUIRED | CS_USER_VERIFICATION_REQUESTED | CS_PERSISTENT_KEYS;
        report.reported = CS_BIOMETRIC_AUTHENTICATION;
    }
    return report;
}
Bytes public_key(const View reference) {
    Bytes output(CS_MAX_PUBLIC_KEY);
    size_t written{};
    const auto status = cs_mac_signing_public(reference.data(), reference.size(), output.data(), output.size(), &written);
    require(status == CS_OK, status);
    require(written != 0 && written <= output.size(), CS_PLATFORM_ERROR);
    output.resize(written);
    return output;
}
Bytes create(const View label, NativeCapabilities&) {
    Bytes output(CS_MAX_REFERENCE - 5);
    size_t written{};
    const auto status = cs_mac_signing_create(label.data(), label.size(), output.data(), output.size(),
                                             &written, operation_reason());
    require(status == CS_OK, status);
    require(written != 0 && written <= output.size(), CS_PLATFORM_ERROR);
    output.resize(written);
    return output;
}
Bytes sign(const View reference, const View message) {
    Bytes output(CS_MAX_SIGNATURE);
    size_t written{};
    const auto status = cs_mac_signing_sign(reference.data(), reference.size(), message.data(), message.size(),
        output.data(), output.size(), &written, operation_reason());
    require(status == CS_OK, status);
    require(written != 0 && written <= output.size(), CS_PLATFORM_ERROR);
    output.resize(written);
    return output;
}
}
const SigningPlatform signing_platform{
    .backend = CS_BACKEND_SECURE_ENCLAVE,
    .algorithm = CS_SIGNING_ECDSA_P256_SHA256, .probe = probe, .create = create,
    .open = [](const View reference, NativeCapabilities&) {
        const auto status = cs_mac_signing_open(reference.data(), reference.size());
        require(status == CS_OK, status);
    },
    .public_key = public_key, .sign = sign,
    .delete_key = [](View) { throw Error{CS_UNSUPPORTED}; },
};
}
