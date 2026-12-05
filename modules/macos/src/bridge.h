#pragma once
#include <cryptseal/cryptseal.h>
extern "C" {
uint32_t cs_mac_probe(uint32_t* detail);
uint32_t cs_mac_create(const uint8_t* label, size_t label_size, uint8_t* reference, size_t capacity,
                       size_t* written, const char* reason);
uint32_t cs_mac_open(const uint8_t* reference, size_t size);
uint32_t cs_mac_wrap(const uint8_t* reference, size_t size, uint8_t* capsule, uint8_t* key);
uint32_t cs_mac_unwrap(const uint8_t* reference, size_t size, const uint8_t* capsule, uint8_t* key,
                       const char* reason);
uint32_t cs_mac_check_gate(const uint8_t* reference, size_t size);
uint32_t cs_mac_has_enclave(void);
uint32_t cs_mac_create_silent(uint8_t* reference, size_t capacity, size_t* written);
uint32_t cs_mac_open_silent(const uint8_t* reference, size_t size);
uint32_t cs_mac_unwrap_silent(const uint8_t* reference, size_t size, const uint8_t* capsule, uint8_t* key);
uint32_t cs_mac_random(uint8_t* output, size_t size);
void cs_mac_sha256(const uint8_t* input, size_t size, uint8_t* output);
uint32_t cs_mac_aead(uint8_t encrypt, const uint8_t* key, const uint8_t* nonce,
                     const uint8_t* aad, size_t aad_size, const uint8_t* input, size_t input_size,
                     uint8_t* output, uint8_t* tag);
uint32_t cs_mac_verify_signature(uint32_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t);
uint32_t cs_mac_signing_create(const uint8_t*, size_t, uint8_t*, size_t, size_t*, const char* reason);
uint32_t cs_mac_signing_public(const uint8_t*, size_t, uint8_t*, size_t, size_t*);
uint32_t cs_mac_signing_open(const uint8_t*, size_t);
uint32_t cs_mac_signing_sign(const uint8_t*, size_t, const uint8_t*, size_t, uint8_t*, size_t, size_t*,
                             const char* reason);
}
