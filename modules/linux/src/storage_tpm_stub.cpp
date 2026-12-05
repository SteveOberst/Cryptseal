#include "storage_tpm.h"

namespace cryptseal {
namespace {
[[noreturn]] void unsupported() { throw Error{CS_UNSUPPORTED}; }
}

const Platform& silent_storage_platform() {
    static const Platform unavailable{
        .backend = CS_BACKEND_LINUX_TPM,
        .capsule_size = 0,
        .probe = [] {
            return NativeCapabilities{.backend = CS_BACKEND_LINUX_TPM,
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
    return unavailable;
}
} // namespace cryptseal
