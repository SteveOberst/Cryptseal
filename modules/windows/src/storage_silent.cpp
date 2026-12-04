#include "tpm_key.h"

namespace cryptseal {
namespace {
constexpr size_t wrapped_size = 256;
constexpr uint32_t hardware = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY;
constexpr uint32_t verified = CS_USER_VERIFICATION_REQUIRED | CS_USER_VERIFICATION_REQUESTED |
    CS_FRESH_USER_VERIFICATION | CS_PIN_AUTHENTICATION | CS_BIOMETRIC_AUTHENTICATION;

tpm::Reference decode(const View reference) {
    require(reference.size() >= 3 && reference[0] == 1, CS_INVALID_REFERENCE);
    const size_t name_size = reference[1];
    require(name_size < reference.size() - 2, CS_INVALID_REFERENCE);
    const auto public_key = reference.subspan(2 + name_size);
    tpm::Reference key{
        std::string(reinterpret_cast<const char*>(reference.data() + 2), name_size),
        {public_key.begin(), public_key.end()},
        true,
    };
    tpm::validate_reference(key);
    return key;
}

NativeCapabilities probe() {
    NativeCapabilities report{
        .backend = CS_BACKEND_WINDOWS_TPM,
        .availability = CS_AVAILABILITY_CANDIDATE,
        .reason = CS_OK,
        .enforced = CS_SILENT_OPERATIONS | CS_ENCRYPTION_WITHOUT_AUTHENTICATION |
            CS_PERSISTENT_KEYS | CS_DELETE_CREDENTIAL,
        .unavailable = verified,
    };
    try {
        tpm::probe();
        report.reported = CS_TPM_2_PRESENT;
    } catch (const Error& error) {
        report.availability = CS_AVAILABILITY_UNAVAILABLE;
        report.reason = error.status;
        report.enforced = 0;
        report.native_detail = error.native_detail;
    }
    return report;
}

Bytes create(const View, NativeCapabilities& report) {
    std::array<Byte, 16> identifier{};
    random(identifier);
    Bytes reference;
    reference.reserve(2 + 255 + CS_MAX_PUBLIC_KEY);
    const auto key = tpm::create_silent(identifier);
    reference.push_back(1);
    reference.push_back(static_cast<Byte>(key.name.size()));
    reference.insert(reference.end(), key.name.begin(), key.name.end());
    reference.insert(reference.end(), key.public_key.begin(), key.public_key.end());
    report.enforced |= hardware;
    return reference;
}

void open(const View reference, NativeCapabilities& report) {
    tpm::check(decode(reference));
    report.enforced |= hardware;
}

void protect(const View reference, const Output capsule, const Output key) {
    random(key);
    tpm::wrap(decode(reference), key, capsule);
}

void unprotect(const View reference, const View capsule, const Output key) {
    tpm::unwrap(decode(reference), capsule, key);
}
} // namespace

extern const Platform windows_tpm_silent{
    .backend = CS_BACKEND_WINDOWS_TPM,
    .capsule_size = wrapped_size,
    .probe = probe,
    .create = create,
    .open = open,
    .protect_key = protect,
    .unprotect_key = unprotect,
    .check_gate = [](View) -> cs_status { return CS_UNSUPPORTED; },
    .delete_key = [](View reference) { tpm::remove(decode(reference)); },
    .assessable_capabilities = hardware,
};
} // namespace cryptseal
