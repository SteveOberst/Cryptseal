#include "hello_signing.h"
#include <cryptseal/internal/signing_backend.h>

namespace cryptseal {
namespace {
NativeCapabilities probe() {
    auto report = hello::probe();
    report.unavailable |= CS_ENCRYPTION_WITHOUT_AUTHENTICATION;
    return report;
}
}
const SigningPlatform signing_platform{
    .backend = CS_BACKEND_WINDOWS_HELLO,
    .algorithm = CS_SIGNING_RSA_PKCS1_SHA256,
    .probe = probe,
    .create = hello::create_signing,
    .open = hello::open_signing,
    .public_key = hello::signing_public_key,
    .sign = hello::sign_message,
    .delete_key = hello::remove_signing,
    .assessable_capabilities = CS_NON_EXPORTABLE_KEY,
    .session = hello::session,
};
}
