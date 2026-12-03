#ifndef CRYPTSEAL_DOC_EXAMPLE_H
#define CRYPTSEAL_DOC_EXAMPLE_H
#include <cryptseal/cryptseal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void checked(cs_status status) {
    if (status == CS_OK)
        return;
    fprintf(stderr, "%s (status %u, native 0x%08x)\n",
            cs_status_message(status), status, cs_last_native_detail());
    exit(1);
}
/* Sample files are limited to 1 MiB. This isn't the library's API limit. */
typedef struct file_bytes {
    uint8_t *data;
    size_t size;
} file_bytes;
static void free_file(file_bytes *buffer) {
    volatile uint8_t *data = buffer->data;
    for (size_t i = 0; i < buffer->size; ++i)
        data[i] = 0;
    free(buffer->data);
    buffer->data = NULL;
    buffer->size = 0;
}
static file_bytes read_file(const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        perror(path);
        exit(1);
    }
    if (fseek(file, 0, SEEK_END) || ftell(file) < 0)
        exit(1);
    const long size = ftell(file);
    if (size > 1024 * 1024 || fseek(file, 0, SEEK_SET))
        exit(1);
    file_bytes result = {(uint8_t *)malloc((size_t)size + 1), (size_t)size};
    if (!result.data)
        exit(1);
    const int failed = fread(result.data, 1, result.size, file) != result.size;
    if (fclose(file) || failed)
        exit(1);
    return result;
}
static void write_new(const char *path, const uint8_t *data, size_t size) {
    FILE *file = fopen(path, "wbx");
    if (!file) {
        perror(path);
        exit(1);
    }
    const int failed = fwrite(data, 1, size, file) != size;
    if (fclose(file) || failed) {
        perror(path);
        exit(1);
    }
}
static void require_absent(const char *path) {
    FILE *file = fopen(path, "rb");
    if (file) {
        fclose(file);
        fprintf(stderr, "%s exists\n", path);
        exit(1);
    }
}
#include "../terminal_pin.h"
#endif
