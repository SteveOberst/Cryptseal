#ifndef CRYPTSEAL_TYPES_COMMON_H
#define CRYPTSEAL_TYPES_COMMON_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>
#include <cryptseal/abi/export.h>

#define CS_ABI_VERSION 5u
#define CS_MAX_PAYLOAD (64u * 1024u * 1024u)
#define CS_MAX_AAD (1024u * 1024u)
#define CS_MAX_REFERENCE 8192u
#define CS_MAX_LABEL 64u
#define CS_MAX_PUBLIC_KEY 4096u
#define CS_MAX_SIGNATURE 1024u
#define CS_MAX_CIPHERTEXT (CS_MAX_PAYLOAD + 4161u)
#define CS_MAX_PIN 63u
#define CS_MAX_DEVICE_PATH 4096u
#define CS_MAX_DEVICE_LIST (1024u * 1024u)

typedef uint32_t cs_status;
enum {
  CS_OK = 0,
  CS_UNSUPPORTED = 1,
  CS_UNAVAILABLE = 2,
  CS_INVALID_ARGUMENT = 4,
  CS_INVALID_REFERENCE = 5,
  CS_INVALID_CIPHERTEXT = 6,
  CS_WRONG_KEY = 7,
  CS_CANCELLED = 8,
  CS_AUTH_FAILED = 9,
  CS_KEY_NOT_FOUND = 10,
  CS_KEY_INACCESSIBLE = 11,
  CS_SECURITY_POLICY = 12,
  CS_LIMIT_EXCEEDED = 13,
  CS_PLATFORM_ERROR = 14,
  CS_OUT_OF_MEMORY = 15,
  CS_INCONCLUSIVE = 16,
  CS_PRF_UNAVAILABLE = 17,
  CS_DEVICE_REQUIRED = 20,
  CS_PIN_REQUIRED = 21,
  CS_PIN_INVALID = 22,
  CS_PIN_BLOCKED = 23,
  CS_INVALID_SIGNATURE = 24,
  CS_TPM_MISSING = 25,
  CS_TPM_PROVIDER_UNAVAILABLE = 26,
  CS_HELLO_NOT_CONFIGURED = 27,
  CS_SECURE_ENCLAVE_MISSING = 28,
  CS_BIOMETRY_NOT_ENROLLED = 29,
  CS_ENTITLEMENT_MISSING = 30,
  CS_AUTHENTICATOR_LOCKED = 31,
  CS_INTERACTION_REQUIRED = 32,
  CS_TIMED_OUT = 33,
  CS_LIBRARY_NOT_LOADED = 34
};

enum {
  CS_BACKEND_NONE = 0,
  CS_BACKEND_SECURE_ENCLAVE = 2,
  CS_BACKEND_FIDO2 = 3,
  CS_BACKEND_WINDOWS_HELLO = 4,
  CS_BACKEND_WINDOWS_HELLO_TPM = 5,
  CS_BACKEND_WINDOWS_TPM = 6,
  CS_BACKEND_LINUX_TPM = 7,
  CS_BACKEND_SECURE_ENCLAVE_SILENT = 8
};
enum {
  CS_AVAILABILITY_UNSUPPORTED = 0,
  CS_AVAILABILITY_UNAVAILABLE = 1,
  CS_AVAILABILITY_CANDIDATE = 2
};
enum {
  CS_HARDWARE_BACKED = 1u << 0,
  CS_DEVICE_BOUND = 1u << 1,
  CS_NON_EXPORTABLE_KEY = 1u << 2,
  CS_USER_VERIFICATION_REQUIRED = 1u << 3,
  CS_FRESH_USER_VERIFICATION = 1u << 4,
  CS_BIOMETRIC_AUTHENTICATION = 1u << 5,
  CS_PIN_AUTHENTICATION = 1u << 6,
  CS_PERSISTENT_KEYS = 1u << 7,
  CS_ENCRYPTION_WITHOUT_AUTHENTICATION = 1u << 8,
  CS_DELETE_CREDENTIAL = 1u << 9,
  CS_TPM_CREDENTIAL_REPORTED = 1u << 10,
  CS_USER_VERIFICATION_REQUESTED = 1u << 11,
  CS_TPM_2_PRESENT = 1u << 12,
  /* Requires storage operations to run without user verification or UI. */
  CS_SILENT_OPERATIONS = 1u << 13
};

typedef struct cs_capabilities {
    uint32_t backend;
    uint32_t availability;
    cs_status reason;
    uint32_t enforced;    /* Properties implemented by the backend policy. */
    uint32_t reported;    /* Properties reported by system APIs. */
    uint32_t unavailable; /* Properties known to be unavailable for this mechanism. */
    uint32_t native_detail; /* OS status code or zero. */
} cs_capabilities;

typedef struct cs_buffer { uint8_t *data; size_t size; } cs_buffer;
typedef struct cs_operation cs_operation;
/* Configures one call. Zero timeout leaves the call without a deadline.
 * The owner keeps the operation alive until use and cancellation complete. */
CS_API cs_status cs_operation_create(const uint8_t *reason, size_t reason_size,
                                     uint64_t parent_window, uint32_t timeout_ms,
                                     cs_operation **out);
CS_API void cs_operation_cancel(cs_operation *operation);
CS_API void cs_operation_close(cs_operation *operation);
CS_API uint32_t cs_abi_version(void);
CS_API const char *cs_status_message(cs_status status);
/* OS detail for the last status-returning operation on this thread, or zero.
 * Queries of the ABI version, status text, this detail, and cleanup preserve it. */
CS_API uint32_t cs_last_native_detail(void);
CS_API void cs_buffer_free(cs_buffer *buffer);

#ifdef __cplusplus
}
#endif

#endif
