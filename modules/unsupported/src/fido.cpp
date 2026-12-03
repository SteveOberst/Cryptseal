#include <cryptseal/internal/fido_backend.h>

namespace cryptseal::fido {
Bytes devices() { return {}; }
NativeCapabilities probe(const std::string&) {
    return {
        .backend = CS_BACKEND_FIDO2,
        .availability = CS_AVAILABILITY_UNSUPPORTED,
        .reason = CS_UNSUPPORTED,
        .enforced = 0,
        .reported = 0,
        .unavailable = all_capabilities,
        .native_detail = 0,
    };
}
Bytes create(const std::string&, View, View, NativeCapabilities&) { throw Error{CS_UNSUPPORTED}; }
void open(const std::string&, View) { throw Error{CS_UNSUPPORTED}; }
void evaluate(const std::string&, View, View, View, Output) { throw Error{CS_UNSUPPORTED}; }
}
