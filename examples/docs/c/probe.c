#include "example.h"
int main(void) {
    cs_capabilities report = {0};
    checked(cs_probe(&report));
    printf("backend=%u availability=%u reason=%u\n", report.backend,
           report.availability, report.reason);
    printf("enforced=0x%x reported=0x%x unavailable=0x%x\n", report.enforced,
           report.reported, report.unavailable);
    cs_buffer paths = {0};
    checked(cs_fido_devices(&paths));
    for (size_t offset = 0; offset < paths.size;) {
        const char *path = (const char *)paths.data + offset;
        printf("FIDO2: %s\n", path);
        offset += strlen(path) + 1;
    }
    cs_buffer_free(&paths);
}
