#ifndef CRYPTSEAL_ABI_STORAGE_H
#define CRYPTSEAL_ABI_STORAGE_H

#include <cryptseal/types/common.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cs_key cs_key;

/* Checks compatibility without displaying authentication UI. Unclassified bits are unknown. */
CS_API cs_status cs_probe(cs_capabilities *out);
/* Checks the native storage path selected for required, without UI or enrollment.
 * CS_OK means the query completed. CANDIDATE means enrollment can assess all
 * requirements; key-specific properties can remain unknown until create/open. */
CS_API cs_status cs_probe_for_policy(uint32_t required, cs_capabilities *out);
/* Creates a new independent key. required is a mask that must be covered by enforced. */
CS_API cs_status cs_key_create(uint32_t required, cs_key **out);
/* Sets the display label with up to 64 UTF-8 bytes. An empty label uses the platform default. */
CS_API cs_status cs_key_create_named(const uint8_t *label, size_t label_size,
                                    uint32_t required, cs_key **out);
CS_API cs_status cs_key_create_with_options(const uint8_t *label, size_t label_size,
                                            uint32_t required, cs_operation *operation, cs_key **out);
/* Opens the exact opaque reference previously exported. It never creates a key. */
CS_API cs_status cs_key_open(const uint8_t *reference, size_t size,
                             uint32_t required, cs_key **out);
CS_API cs_status cs_key_capabilities(const cs_key *key, cs_capabilities *out);
CS_API cs_status cs_key_reference(const cs_key *key, cs_buffer *out);
/* Buffers may be null when size is zero. Each result must be released with cs_buffer_free. */
CS_API cs_status cs_protect(const cs_key *key, const uint8_t *data, size_t size,
                            const uint8_t *aad, size_t aad_size, cs_buffer *out);
CS_API cs_status cs_unprotect(const cs_key *key, const uint8_t *data, size_t size,
                              const uint8_t *aad, size_t aad_size, cs_buffer *out);
CS_API cs_status cs_protect_with_pin(const cs_key *key, const uint8_t *data, size_t size,
                                    const uint8_t *aad, size_t aad_size,
                                    const uint8_t *pin, size_t pin_size, cs_buffer *out);
CS_API cs_status cs_unprotect_with_pin(const cs_key *key, const uint8_t *data, size_t size,
                                      const uint8_t *aad, size_t aad_size,
                                      const uint8_t *pin, size_t pin_size, cs_buffer *out);
CS_API cs_status cs_protect_with_options(const cs_key *key, const uint8_t *data, size_t size,
                                        const uint8_t *aad, size_t aad_size,
                                        cs_operation *operation, cs_buffer *out);
CS_API cs_status cs_unprotect_with_options(const cs_key *key, const uint8_t *data, size_t size,
                                          const uint8_t *aad, size_t aad_size,
                                          cs_operation *operation, cs_buffer *out);
/* Attempts the underlying operation with UV discouraged or UI disabled on a test challenge. */
CS_API cs_status cs_key_check_gate(const cs_key *key);
/* Removes the OS credential where supported. Closing releases only the local handle. */
CS_API cs_status cs_key_delete(const cs_key *key);
/* Removes matching native credentials directly from an exported reference.
 * This supports retry after partial deletion. Keep the reference on failure.
 * Confirmed absence is already complete; mismatched identities are not deleted. */
CS_API cs_status cs_key_delete_reference(const uint8_t *reference, size_t size);
CS_API void cs_key_close(cs_key *key);

#ifdef __cplusplus
}
#endif

#endif
