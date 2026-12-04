#include "hello_signing.h"
#include "storage_tpm.h"

namespace cryptseal {
extern const Platform windows_tpm_silent;
namespace {
void protect(const View reference, const Output capsule, const Output key) {
    random(capsule);
    hello::derive(reference, capsule, key);
}
cs_status gate(const View reference) { return hello::gate(reference); }
}

const Platform platform{
    .backend = CS_BACKEND_WINDOWS_HELLO,
    .capsule_size = key_size,
    .probe = hello::probe,
    .create = hello::create,
    .open = hello::open,
    .protect_key = protect,
    .unprotect_key = hello::derive,
    .check_gate = gate,
    .delete_key = hello::remove,
    .assessable_capabilities = CS_NON_EXPORTABLE_KEY,
    .session = hello::session,
};

const Platform& storage_platform(const uint32_t required) {
    if ((required & CS_SILENT_OPERATIONS) != 0) return windows_tpm_silent;
    return (required & (CS_HARDWARE_BACKED | CS_DEVICE_BOUND)) != 0 ? windows_hello_tpm : platform;
}

const Platform& storage_platform_for(const uint32_t backend) {
    if (backend == CS_BACKEND_WINDOWS_TPM) return windows_tpm_silent;
    if (backend == CS_BACKEND_WINDOWS_HELLO_TPM) return windows_hello_tpm;
    require(backend == platform.backend, CS_WRONG_KEY);
    return platform;
}
}
