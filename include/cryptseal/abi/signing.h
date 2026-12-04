#ifndef CRYPTSEAL_ABI_SIGNING_H
#define CRYPTSEAL_ABI_SIGNING_H

#include <cryptseal/types/common.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cs_signing_key cs_signing_key;

enum {
    CS_SIGNING_NONE = 0,
    CS_SIGNING_RSA_PKCS1_SHA256 = 1,
    CS_SIGNING_ECDSA_P256_SHA256 = 2
};

/* Reports the built-in signing mechanism without authentication UI. */
CS_API cs_status cs_signing_probe(cs_capabilities *out);
/* Checks whether enrollment can assess the requested signing policy, without UI. */
CS_API cs_status cs_signing_probe_for_policy(uint32_t required, cs_capabilities *out);
/* Signing keys have a separate purpose, reference format, and credential namespace. */
CS_API cs_status cs_signing_key_create(const uint8_t *label, size_t label_size,
                                      uint32_t required, cs_signing_key **out);
CS_API cs_status cs_signing_key_create_with_options(const uint8_t *label, size_t label_size,
                                                    uint32_t required, cs_operation *operation,
                                                    cs_signing_key **out);
CS_API cs_status cs_signing_key_open(const uint8_t *reference, size_t size,
                                    uint32_t required, cs_signing_key **out);
CS_API cs_status cs_signing_key_capabilities(const cs_signing_key *key, cs_capabilities *out);
CS_API cs_status cs_signing_key_algorithm(const cs_signing_key *key, uint32_t *out);
CS_API cs_status cs_signing_key_reference(const cs_signing_key *key, cs_buffer *out);
/* Returns a DER SubjectPublicKeyInfo public key. */
CS_API cs_status cs_signing_public_key(const cs_signing_key *key, cs_buffer *out);
/* Validates a supported algorithm and DER SubjectPublicKeyInfo without UI. */
CS_API cs_status cs_signing_public_key_validate(uint32_t algorithm, const uint8_t *public_key,
                                               size_t public_key_size);
/* Signs the message with SHA-256. RSA signatures are raw bytes; ECDSA signatures are DER. */
CS_API cs_status cs_sign(const cs_signing_key *key, const uint8_t *data, size_t size, cs_buffer *out);
CS_API cs_status cs_sign_with_options(const cs_signing_key *key, const uint8_t *data, size_t size,
                                     cs_operation *operation, cs_buffer *out);
/* Offline verification; no credential, authenticator, or authentication UI is needed.
 * Returns CS_INVALID_SIGNATURE for a signature mismatch. */
CS_API cs_status cs_verify(uint32_t algorithm, const uint8_t *public_key, size_t public_key_size,
                           const uint8_t *data, size_t size,
                           const uint8_t *signature, size_t signature_size);
CS_API cs_status cs_signing_key_delete(const cs_signing_key *key);
/* Identity-checked cleanup without requiring a successful open. Absence is complete. */
CS_API cs_status cs_signing_key_delete_reference(const uint8_t *reference, size_t size);
CS_API void cs_signing_key_close(cs_signing_key *key);

#ifdef __cplusplus
}
#endif

#endif
