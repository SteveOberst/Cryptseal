#include "example.h"
static const uint32_t required = CS_PERSISTENT_KEYS;
// #region fido
static void selected_device(const char *path) {
    cs_buffer paths = {0};
    checked(cs_fido_devices(&paths));
    int found = 0;
    for (size_t offset = 0; offset < paths.size;) {
        const char *candidate = (const char *)paths.data + offset;
        if (strcmp(candidate, path) == 0)
            found = 1;
        offset += strlen(candidate) + 1;
    }
    cs_buffer_free(&paths);
    if (!found) {
        fputs("Token is not attached\n", stderr);
        exit(1);
    }
    cs_capabilities report = {0};
    checked(cs_fido_probe(path, &report));
    if (report.availability != CS_AVAILABILITY_CANDIDATE) {
        fprintf(stderr, "Authenticator unavailable: %u\n", report.reason);
        exit(1);
    }
}
static cs_key *create_fido(const char *path, const uint8_t *pin) {
    selected_device(path);
    cs_key *key = NULL;
    checked(cs_fido_create(path, (const uint8_t *)"My app", 6, pin,
                           strlen((const char *)pin), required, &key));
    return key;
}
static cs_key *open_fido(const char *path, file_bytes reference) {
    selected_device(path);
    cs_key *key = NULL;
    checked(cs_fido_open(path, reference.data, reference.size, required, &key));
    return key;
}
// #endregion fido

int main(int argc, char **argv) {
    if (argc < 2)
        return 1;
    const char *mode = argv[1];
    const int external = strncmp(mode, "fido-", 5) == 0;
    if (external && argc != 3)
        return 1;
    uint8_t pin[CS_MAX_PIN + 3] = {0};
    if (external)
        read_pin(pin, sizeof(pin));
    const uint8_t aad[] = "settings:1:account-42";
    cs_key *key = NULL;
    if (!strcmp(mode, "init") || !strcmp(mode, "fido-init")) {
        require_absent("key.ref");
        require_absent("record.cse");
        if (external)
            key = create_fido(argv[2], pin);
        else
            checked(cs_key_create_named((const uint8_t *)"My app", 6, required,
                                        &key));
        // #region enroll
        cs_buffer reference = {0}, ciphertext = {0};
        checked(cs_key_reference(key, &reference));
        write_new("key.ref", reference.data, reference.size);
        const uint8_t data[] = "private setting";
        checked(cs_protect_with_pin(key, data, sizeof(data) - 1, aad,
                                    sizeof(aad) - 1, pin, strlen((char *)pin),
                                    &ciphertext));
        write_new("record.cse", ciphertext.data, ciphertext.size);
        cs_buffer_free(&reference);
        cs_buffer_free(&ciphertext);
        // #endregion enroll
        puts("Saved; run read in a separate process");
    } else if (!strcmp(mode, "read") || !strcmp(mode, "fido-read")) {
        file_bytes reference = read_file("key.ref");
        if (external)
            key = open_fido(argv[2], reference);
        else
            checked(
                cs_key_open(reference.data, reference.size, required, &key));
        free_file(&reference);
        // #region reopen
        file_bytes ciphertext = read_file("record.cse");
        cs_buffer plain = {0};
        checked(cs_unprotect_with_pin(key, ciphertext.data, ciphertext.size,
                                      aad, sizeof(aad) - 1, pin,
                                      strlen((char *)pin), &plain));
        if (plain.size != 15 || memcmp(plain.data, "private setting", 15))
            return 1;
        cs_buffer_free(&plain);
        free_file(&ciphertext);
        puts("Recovered setting OK");
        // #endregion reopen
    } else
        return 1;
    cs_key_close(key);
    volatile uint8_t *secret = pin;
    for (size_t i = 0; i < sizeof(pin); ++i)
        secret[i] = 0;
}
