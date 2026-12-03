#include <cryptseal/cryptseal.h>
#include <stdio.h>
int main(void) {
    if (cs_abi_version() != CS_ABI_VERSION) return 1;
    cs_capabilities report = {0};
    if (cs_probe_for_policy(CS_USER_VERIFICATION_REQUIRED, &report) != CS_OK) return 1;
    puts("Installed C headers, library and UI-free policy probe passed");
    return 0;
}
