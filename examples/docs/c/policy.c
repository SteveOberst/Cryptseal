#include "example.h"
int main(void) {
    cs_capabilities report = {0};
    const uint32_t required = CS_HARDWARE_BACKED | CS_DEVICE_BOUND |
                              CS_USER_VERIFICATION_REQUIRED;
    checked(cs_probe_for_policy(required, &report));
    if (report.availability != CS_AVAILABILITY_CANDIDATE) {
        printf("Unavailable: %u (native 0x%08x)\n", report.reason,
               report.native_detail);
        return 0;
    }
    require_absent("policy.ref");
    cs_key *key = NULL;
    const cs_status status = cs_key_create_named(
        (const uint8_t *)"Policy example", 14, required, &key);
    if (status == CS_CANCELLED)
        puts("Cancelled; preserve existing state");
    else if (status == CS_SECURITY_POLICY)
        puts("Requirement wasn't established; keep the policy");
    else {
        checked(status);
        cs_buffer reference = {0};
        checked(cs_key_reference(key, &reference));
        write_new("policy.ref", reference.data, reference.size);
        cs_buffer_free(&reference);
        puts("Saved policy.ref; retain it to reopen or delete the credential");
    }
    cs_key_close(key);
}
