#include "storage_tpm.h"

namespace cryptseal {
namespace {
[[noreturn]] void unsupported() { throw Error{CS_UNSUPPORTED}; }
}

// Signing is not implemented by the Linux storage module. This platform exists
// as the default storage selector and preserves the unsupported signing path.
const Platform platform{
    .backend = CS_BACKEND_NONE,
    .capsule_size = 0,
    .probe = [] {
        return NativeCapabilities{.backend = CS_BACKEND_NONE,
                                  .availability = CS_AVAILABILITY_UNSUPPORTED,
                                  .reason = CS_UNSUPPORTED,
                                  .enforced = 0,
                                  .reported = 0,
                                  .unavailable = all_capabilities,
                                  .native_detail = 0};
    },
    .create = [](View, NativeCapabilities&) -> Bytes { unsupported(); },
    .open = [](View, NativeCapabilities&) { unsupported(); },
    .protect_key = [](View, Output, Output) { unsupported(); },
    .unprotect_key = [](View, View, Output) { unsupported(); },
    .check_gate = [](View) -> cs_status { unsupported(); },
    .delete_key = [](View) { unsupported(); },
};

const Platform& storage_platform(const uint32_t required) {
    return (required & CS_SILENT_OPERATIONS) != 0 ? silent_storage_platform() : platform;
}

const Platform& storage_platform_for(const uint32_t backend) {
    if (backend == CS_BACKEND_LINUX_TPM) return silent_storage_platform();
    require(backend == CS_BACKEND_NONE, CS_WRONG_KEY);
    return platform;
}
} // namespace cryptseal
