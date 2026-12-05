#pragma once

#include <cryptseal/types/common.h>

#include <cstdint>
#include <algorithm>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace cryptseal {

using ByteBuffer = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;

enum class Status : std::uint32_t {
    OK = CS_OK, UNSUPPORTED = CS_UNSUPPORTED, UNAVAILABLE = CS_UNAVAILABLE,
    INVALID_ARGUMENT = CS_INVALID_ARGUMENT, INVALID_REFERENCE = CS_INVALID_REFERENCE,
    INVALID_CIPHERTEXT = CS_INVALID_CIPHERTEXT, WRONG_KEY = CS_WRONG_KEY,
    CANCELLED = CS_CANCELLED, AUTH_FAILED = CS_AUTH_FAILED, KEY_NOT_FOUND = CS_KEY_NOT_FOUND,
    KEY_INACCESSIBLE = CS_KEY_INACCESSIBLE, SECURITY_POLICY = CS_SECURITY_POLICY,
    LIMIT_EXCEEDED = CS_LIMIT_EXCEEDED, PLATFORM_ERROR = CS_PLATFORM_ERROR,
    OUT_OF_MEMORY = CS_OUT_OF_MEMORY, INCONCLUSIVE = CS_INCONCLUSIVE,
    PRF_UNAVAILABLE = CS_PRF_UNAVAILABLE, DEVICE_REQUIRED = CS_DEVICE_REQUIRED,
    PIN_REQUIRED = CS_PIN_REQUIRED, PIN_INVALID = CS_PIN_INVALID, PIN_BLOCKED = CS_PIN_BLOCKED,
    INVALID_SIGNATURE = CS_INVALID_SIGNATURE, TPM_MISSING = CS_TPM_MISSING,
    TPM_PROVIDER_UNAVAILABLE = CS_TPM_PROVIDER_UNAVAILABLE,
    HELLO_NOT_CONFIGURED = CS_HELLO_NOT_CONFIGURED, SECURE_ENCLAVE_MISSING = CS_SECURE_ENCLAVE_MISSING,
    BIOMETRY_NOT_ENROLLED = CS_BIOMETRY_NOT_ENROLLED, ENTITLEMENT_MISSING = CS_ENTITLEMENT_MISSING,
    AUTHENTICATOR_LOCKED = CS_AUTHENTICATOR_LOCKED, INTERACTION_REQUIRED = CS_INTERACTION_REQUIRED,
    TIMED_OUT = CS_TIMED_OUT, LIBRARY_NOT_LOADED = CS_LIBRARY_NOT_LOADED
};

enum class Backend : std::uint32_t {
    NONE = CS_BACKEND_NONE, SECURE_ENCLAVE = CS_BACKEND_SECURE_ENCLAVE,
    FIDO2 = CS_BACKEND_FIDO2, WINDOWS_HELLO = CS_BACKEND_WINDOWS_HELLO,
    WINDOWS_HELLO_TPM = CS_BACKEND_WINDOWS_HELLO_TPM, WINDOWS_TPM = CS_BACKEND_WINDOWS_TPM,
    LINUX_TPM = CS_BACKEND_LINUX_TPM, SECURE_ENCLAVE_SILENT = CS_BACKEND_SECURE_ENCLAVE_SILENT
};

enum class Availability : std::uint32_t {
    UNSUPPORTED = CS_AVAILABILITY_UNSUPPORTED, UNAVAILABLE = CS_AVAILABILITY_UNAVAILABLE,
    CANDIDATE = CS_AVAILABILITY_CANDIDATE
};

enum class Capability : std::uint32_t {
    NONE = 0, HARDWARE_BACKED = CS_HARDWARE_BACKED, DEVICE_BOUND = CS_DEVICE_BOUND,
    NON_EXPORTABLE_KEY = CS_NON_EXPORTABLE_KEY,
    USER_VERIFICATION_REQUIRED = CS_USER_VERIFICATION_REQUIRED,
    FRESH_USER_VERIFICATION = CS_FRESH_USER_VERIFICATION,
    BIOMETRIC_AUTHENTICATION = CS_BIOMETRIC_AUTHENTICATION, PIN_AUTHENTICATION = CS_PIN_AUTHENTICATION,
    PERSISTENT_KEYS = CS_PERSISTENT_KEYS,
    ENCRYPTION_WITHOUT_AUTHENTICATION = CS_ENCRYPTION_WITHOUT_AUTHENTICATION,
    DELETE_CREDENTIAL = CS_DELETE_CREDENTIAL, TPM_CREDENTIAL_REPORTED = CS_TPM_CREDENTIAL_REPORTED,
    USER_VERIFICATION_REQUESTED = CS_USER_VERIFICATION_REQUESTED, TPM_2_PRESENT = CS_TPM_2_PRESENT,
    SILENT_OPERATIONS = CS_SILENT_OPERATIONS
};

constexpr Capability operator|(const Capability left, const Capability right) noexcept {
    return static_cast<Capability>(static_cast<std::uint32_t>(left) | static_cast<std::uint32_t>(right));
}
constexpr Capability operator&(const Capability left, const Capability right) noexcept {
    return static_cast<Capability>(static_cast<std::uint32_t>(left) & static_cast<std::uint32_t>(right));
}
constexpr Capability& operator|=(Capability& left, const Capability right) noexcept { return left = left | right; }
constexpr Capability& operator&=(Capability& left, const Capability right) noexcept { return left = left & right; }

struct KeyPolicy {
    Capability required = Capability::NONE;
};

/** A value snapshot; reported or unknown properties do not satisfy requirements. */
struct Capabilities {
    Backend backend = Backend::NONE;
    Availability availability = Availability::UNSUPPORTED;
    Status reason = Status::UNSUPPORTED;
    Capability enforced = Capability::NONE;
    Capability reported = Capability::NONE;
    Capability unavailable = Capability::NONE;
    std::uint32_t native_detail = 0;

    [[nodiscard]] constexpr bool satisfies(const KeyPolicy policy) const noexcept {
        return availability == Availability::CANDIDATE && (enforced & policy.required) == policy.required;
    }
    [[nodiscard]] constexpr Capability unknown() const noexcept {
        constexpr std::uint32_t known = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY |
            CS_USER_VERIFICATION_REQUIRED | CS_FRESH_USER_VERIFICATION | CS_BIOMETRIC_AUTHENTICATION |
            CS_PIN_AUTHENTICATION | CS_PERSISTENT_KEYS | CS_ENCRYPTION_WITHOUT_AUTHENTICATION |
            CS_DELETE_CREDENTIAL | CS_TPM_CREDENTIAL_REPORTED | CS_USER_VERIFICATION_REQUESTED | CS_TPM_2_PRESENT |
            CS_SILENT_OPERATIONS;
        return static_cast<Capability>(known & ~static_cast<std::uint32_t>(enforced | reported | unavailable));
    }
    /** Windows can try to activate a caller-owned window before the prompt. */
    [[nodiscard]] bool supports_foreground_hint() const noexcept {
        return backend == Backend::WINDOWS_HELLO || backend == Backend::WINDOWS_HELLO_TPM;
    }
    /** The provider accepts cancellation of a pending operation. The OS owns any dialog. */
    [[nodiscard]] bool supports_operation_cancellation() const noexcept {
        return supports_foreground_hint();
    }
    [[nodiscard]] bool supports_prompt_reason() const noexcept {
        return backend == Backend::SECURE_ENCLAVE;
    }
};

/** A policy-specific, UI-free enrollment assessment, never proof about a key. */
struct Preflight {
    KeyPolicy policy;
    Capabilities capabilities;
    [[nodiscard]] bool can_create() const noexcept { return capabilities.availability == Availability::CANDIDATE; }
    [[nodiscard]] bool requires_key_assessment() const noexcept { return can_create() && !capabilities.satisfies(policy); }
};

/** Verification input for one operation; platform PINs remain in system UI. */
class Authentication final {
public:
    Authentication() = default;
    [[nodiscard]] static Authentication automatic() { return {}; }
    [[nodiscard]] static Authentication pin(const ByteView pin) {
        if (pin.empty() || pin.size() > CS_MAX_PIN || std::find(pin.begin(), pin.end(), 0) != pin.end())
            throw std::invalid_argument("Authenticator PIN must contain 1..63 UTF-8 bytes without NUL");
        Authentication result;
        result.pin_.assign(pin.begin(), pin.end());
        return result;
    }
private:
    friend class SecureKey;
    friend class SigningKey;
    ByteBuffer pin_;
};

class NativeError final : public std::runtime_error {
public:
    explicit NativeError(const Status status, const std::uint32_t native_detail = 0)
        : std::runtime_error(std::string(cs_status_message(static_cast<std::uint32_t>(status))) +
            " (status " + std::to_string(static_cast<std::uint32_t>(status)) + ")"),
          status_(status), native_detail_(native_detail) {}
    [[nodiscard]] Status status() const noexcept { return status_; }
    [[nodiscard]] std::uint32_t native_detail() const noexcept { return native_detail_; }

private:
    Status status_;
    std::uint32_t native_detail_;
};

} // namespace cryptseal
