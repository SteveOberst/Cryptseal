#include "abi_support.h"
#include <cryptseal/internal/operation.h>
using namespace cryptseal;
namespace {
thread_local uint32_t last_native_detail = 0;
}
thread_local const Operation* cryptseal::current_operation = nullptr;

cs_status cs_operation_create(const uint8_t* reason, const size_t size, const uint64_t parent_window,
                              const uint32_t timeout_ms, cs_operation** out) {
    return abi::boundary([&] {
        abi::clear(out);
        const auto text = abi::input(reason, size, 256);
        require(std::ranges::none_of(text, [](Byte byte) { return byte < 0x20 || byte == 0x7f; }),
                CS_INVALID_ARGUMENT);
        auto value = std::make_unique<cs_operation>();
        if (!text.empty())
            value->reason.assign(reinterpret_cast<const char*>(text.data()), text.size());
        value->parent_window = parent_window;
        value->timeout_ms = timeout_ms;
        *out = value.release();
    });
}

void cs_operation_cancel(cs_operation* operation) {
    if (operation != nullptr) operation->cancelled.store(true);
}

void cs_operation_close(cs_operation* operation) { delete operation; }
void cryptseal::wipe(const Output bytes) noexcept {
    auto *data = static_cast<volatile Byte *>(bytes.data());
    for (size_t i = 0; i < bytes.size(); ++i)
        data[i] = 0;
}

void cryptseal::abi::set_native_detail(const uint32_t detail) noexcept {
    last_native_detail = detail;
}
uint32_t cs_abi_version() { return CS_ABI_VERSION; }
uint32_t cs_last_native_detail() { return last_native_detail; }
const char *cs_status_message(const cs_status status) {
    switch (status) {
    case CS_OK:
        return "Success";
    case CS_UNSUPPORTED:
        return "Operation or platform unsupported";
    case CS_UNAVAILABLE:
        return "Authenticator unavailable in this environment";
    case CS_INVALID_ARGUMENT:
        return "Invalid argument";
    case CS_INVALID_REFERENCE:
        return "Invalid key reference or reference version";
    case CS_INVALID_CIPHERTEXT:
        return "Invalid or unauthentic ciphertext or associated data";
    case CS_WRONG_KEY:
        return "Ciphertext belongs to a different key or backend";
    case CS_CANCELLED:
        return "Authentication cancelled";
    case CS_AUTH_FAILED:
        return "Authentication failed or was refused by the platform";
    case CS_KEY_NOT_FOUND:
        return "Credential not found";
    case CS_KEY_INACCESSIBLE:
        return "Key inaccessible or invalidated";
    case CS_SECURITY_POLICY:
        return "Required security policy could not be established";
    case CS_LIMIT_EXCEEDED:
        return "Input exceeds its size limit";
    case CS_PLATFORM_ERROR:
        return "Native platform operation failed";
    case CS_OUT_OF_MEMORY:
        return "Out of memory";
    case CS_INCONCLUSIVE:
        return "Authentication gate check was inconclusive";
    case CS_PRF_UNAVAILABLE:
        return "Authenticator did not enable or return the required PRF";
    case CS_DEVICE_REQUIRED:
        return "Select an attached FIDO2 authenticator";
    case CS_PIN_REQUIRED:
        return "Authenticator requires its PIN";
    case CS_PIN_INVALID:
        return "Authenticator rejected the PIN";
    case CS_INVALID_SIGNATURE:
        return "Signature verification failed";
    case CS_PIN_BLOCKED:
        return "Authenticator PIN is blocked";
    case CS_TPM_MISSING:
        return "TPM 2.0 not available";
    case CS_TPM_PROVIDER_UNAVAILABLE:
        return "TPM provider unavailable";
    case CS_HELLO_NOT_CONFIGURED:
        return "Windows Hello is not available for the current user";
    case CS_SECURE_ENCLAVE_MISSING:
        return "Secure Enclave not available";
    case CS_BIOMETRY_NOT_ENROLLED:
        return "Biometric verification is not enrolled";
    case CS_ENTITLEMENT_MISSING:
        return "The host process lacks a required entitlement";
    case CS_AUTHENTICATOR_LOCKED:
        return "The platform temporarily locked the authenticator";
    case CS_INTERACTION_REQUIRED:
        return "The operation requires user interaction";
    case CS_TIMED_OUT:
        return "Operation timed out";
    case CS_LIBRARY_NOT_LOADED:
        return "Cryptseal native library is not loaded";
    default:
        return "Unknown Cryptseal status";
    }
}

void cs_buffer_free(cs_buffer *buffer) {
    if (buffer == nullptr)
        return;
    release_allocation(*buffer);
}
