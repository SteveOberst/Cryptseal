#include "example.h"
int main(void) {
    const uint8_t data[] = "private setting";
    const uint8_t aad[] = "settings:1";
    cs_key *key = NULL;
    cs_buffer reference = {0}, ciphertext = {0}, plain = {0};
    checked(cs_key_create_named((const uint8_t *)"My app", 6, 0, &key));
    checked(cs_key_reference(key, &reference));
    checked(cs_protect(key, data, sizeof(data) - 1, aad, sizeof(aad) - 1,
                       &ciphertext));
    cs_key_close(key);
    key = NULL;
    checked(cs_key_open(reference.data, reference.size, 0, &key));
    checked(cs_unprotect(key, ciphertext.data, ciphertext.size, aad,
                         sizeof(aad) - 1, &plain));
    if (plain.size != sizeof(data) - 1 || memcmp(plain.data, data, plain.size))
        return 1;
    cs_buffer_free(&plain);
    cs_buffer_free(&ciphertext);
    cs_buffer_free(&reference);
    cs_key_close(key);
    puts("Round trip OK");
}
