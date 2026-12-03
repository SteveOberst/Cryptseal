#ifndef CRYPTSEAL_ABI_FIDO_H
#define CRYPTSEAL_ABI_FIDO_H

#include <cryptseal/abi/storage.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns UTF-8 device paths, each terminated by NUL, in an owned buffer. No authentication UI. */
CS_API cs_status cs_fido_devices(cs_buffer *out);
CS_API cs_status cs_fido_probe(const char *device_path, cs_capabilities *out);
CS_API cs_status cs_fido_probe_for_policy(const char *device_path, uint32_t required, cs_capabilities *out);
/* FIDO2 PINs are UTF-8 bytes used only for the current call. Zero length selects built-in UV. */
CS_API cs_status cs_fido_create(const char *device_path, const uint8_t *label, size_t label_size,
                               const uint8_t *pin, size_t pin_size, uint32_t required, cs_key **out);
CS_API cs_status cs_fido_open(const char *device_path, const uint8_t *reference, size_t size,
                             uint32_t required, cs_key **out);

#ifdef __cplusplus
}
#endif

#endif
