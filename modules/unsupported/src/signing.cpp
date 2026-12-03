#include <cryptseal/internal/signing_backend.h>

namespace cryptseal {
const SigningPlatform signing_platform{
    .probe = [] {
        return NativeCapabilities{.backend = CS_BACKEND_NONE, .availability = CS_AVAILABILITY_UNSUPPORTED,
            .reason = CS_UNSUPPORTED, .enforced = 0, .reported = 0, .unavailable = all_capabilities,
            .native_detail = 0};
    },
};
}
