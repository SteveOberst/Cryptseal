#include "example.h"
int main(int argc, char **argv) {
    if (argc != 2)
        return 1;
    if (!strcmp(argv[1], "init")) {
        require_absent("signing.ref");
        require_absent("public.der");
        require_absent("algorithm.txt");
        // #region enroll
        cs_signing_key *key = NULL;
        cs_buffer reference = {0}, public_key = {0};
        uint32_t algorithm = 0;
        checked(cs_signing_key_create((const uint8_t *)"My app signing", 14, 0,
                                      &key));
        checked(cs_signing_key_reference(key, &reference));
        write_new("signing.ref", reference.data, reference.size);
        checked(cs_signing_public_key(key, &public_key));
        checked(cs_signing_key_algorithm(key, &algorithm));
        write_new("public.der", public_key.data, public_key.size);
        char text[16];
        const int size = snprintf(text, sizeof(text), "%u", algorithm);
        write_new("algorithm.txt", (const uint8_t *)text, (size_t)size);
        cs_buffer_free(&public_key);
        cs_buffer_free(&reference);
        cs_signing_key_close(key);
        // #endregion enroll
        puts("Signing credential saved");
    } else if (!strcmp(argv[1], "sign")) {
        require_absent("message.bin");
        require_absent("signature.bin");
        // #region sign
        cs_signing_key *key = NULL;
        file_bytes reference = read_file("signing.ref");
        cs_buffer signature = {0};
        checked(cs_signing_key_open(reference.data, reference.size, 0, &key));
        const uint8_t message[] = "approval:invoice-42:sequence-1";
        checked(cs_sign(key, message, sizeof(message) - 1, &signature));
        write_new("message.bin", message, sizeof(message) - 1);
        write_new("signature.bin", signature.data, signature.size);
        cs_buffer_free(&signature);
        free_file(&reference);
        cs_signing_key_close(key);
        // #endregion sign
        puts("Message signed");
    } else if (!strcmp(argv[1], "verify")) {
        // #region verify
        /* Obtain this public key and algorithm through a trusted channel. */
        file_bytes algorithm_file = read_file("algorithm.txt");
        algorithm_file.data[algorithm_file.size] = 0;
        const uint32_t algorithm =
            (uint32_t)strtoul((const char *)algorithm_file.data, NULL, 10);
        file_bytes public_key = read_file("public.der");
        file_bytes message = read_file("message.bin");
        file_bytes signature = read_file("signature.bin");
        checked(cs_verify(algorithm, public_key.data, public_key.size,
                          message.data, message.size, signature.data,
                          signature.size));
        free_file(&algorithm_file);
        free_file(&public_key);
        free_file(&message);
        free_file(&signature);
        puts("Signature valid");
        // #endregion verify
    } else
        return 1;
}
