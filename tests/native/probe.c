#include <cryptseal/cryptseal.h>

#include <stdio.h>

int main(void) {
    cs_capabilities report;
    if (cs_abi_version() != CS_ABI_VERSION || cs_probe(&report) != CS_OK) return 1;
    printf("backend=%u availability=%u reason=%u detail=%08x\n", report.backend, report.availability,
           report.reason, report.native_detail);
    if (cs_probe(NULL) != CS_INVALID_ARGUMENT || cs_key_create(0, NULL) != CS_INVALID_ARGUMENT) return 2;
    cs_buffer devices = {0};
    if (cs_fido_devices(&devices) != CS_OK) return 6;
    if (devices.size && devices.data[devices.size - 1] != 0) return 7;
    cs_buffer_free(&devices);
    if (cs_fido_probe(NULL, &report) != CS_INVALID_ARGUMENT) return 8;
    if (cs_probe(&report) != CS_OK) return 9;
    cs_key *key = NULL;
    if (report.availability <= CS_AVAILABILITY_UNAVAILABLE) {
        if (cs_key_create(0, &key) != report.reason || key != NULL) return 3;
    }
    if (report.backend == CS_BACKEND_NONE) {
        if (report.enforced != 0 || report.reported != 0 || report.reason != CS_UNSUPPORTED) return 4;
        if (cs_key_open(NULL, 0, 0, &key) != CS_INVALID_REFERENCE || key != NULL) return 5;
    }
    return 0;
}
