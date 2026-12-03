#include <cryptseal/cryptseal.h>

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    cs_capabilities capabilities;
    cs_status status = cs_probe(&capabilities);
    if (status != CS_OK) return 1;
    printf("Backend %u, availability %u\n", capabilities.backend, capabilities.availability);
    if (argc == 1) return 0;
    if (argc != 2 || strcmp(argv[1], "--demo") != 0) return 2;

    cs_key *key = NULL;
    cs_buffer sealed = {0}, opened = {0};
    const uint8_t sample[] = {0, 1, 2, 255};
    status = cs_key_create(CS_USER_VERIFICATION_REQUIRED, &key);
    if (status == CS_OK) status = cs_protect(key, sample, sizeof sample, NULL, 0, &sealed);
    if (status == CS_OK) status = cs_unprotect(key, sealed.data, sealed.size, NULL, 0, &opened);
    if (status == CS_OK && (opened.size != sizeof sample || memcmp(opened.data, sample, sizeof sample) != 0)) {
        status = CS_INVALID_CIPHERTEXT;
    }
    puts(cs_status_message(status));
    cs_buffer_free(&opened);
    cs_buffer_free(&sealed);
    cs_key_close(key);
    return (int)status;
}
