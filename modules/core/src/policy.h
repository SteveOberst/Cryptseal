#pragma once
#include <cryptseal/internal/backend.h>
namespace cryptseal {
inline void validate_requirements(const uint32_t required) {
    require((required & ~all_capabilities) == 0, CS_INVALID_ARGUMENT);
    constexpr uint32_t verification = CS_USER_VERIFICATION_REQUIRED | CS_FRESH_USER_VERIFICATION |
        CS_BIOMETRIC_AUTHENTICATION | CS_PIN_AUTHENTICATION | CS_USER_VERIFICATION_REQUESTED;
    require((required & CS_SILENT_OPERATIONS) == 0 || (required & verification) == 0, CS_INVALID_ARGUMENT);
}
inline void require_candidate(const NativeCapabilities &report) {
    if (report.availability != CS_AVAILABILITY_CANDIDATE)
        throw Error{report.reason == CS_OK ? static_cast<cs_status>(CS_UNAVAILABLE) : report.reason,
                    report.native_detail};
}
inline void require_policy(const NativeCapabilities &report, const uint32_t required,
                           uint32_t assessable = 0) {
    require((required & ~(report.enforced | assessable)) == 0, CS_SECURITY_POLICY);
}
inline NativeCapabilities preflight(NativeCapabilities report, const uint32_t required,
                                     const uint32_t assessable = 0) {
    validate_requirements(required);
    if (report.availability == CS_AVAILABILITY_CANDIDATE) {
        const auto missing = required & ~(report.enforced | assessable);
        if (missing != 0) {
            report.availability = CS_AVAILABILITY_UNAVAILABLE;
            report.reason = CS_SECURITY_POLICY;
            report.unavailable |= missing;
        }
    }
    return report;
}
inline void require_label(const View label) {
    require(
        std::ranges::none_of(label, [](const Byte byte) { return byte < 0x20 || byte == 0x7f; }),
        CS_INVALID_ARGUMENT);
}
} // namespace cryptseal
