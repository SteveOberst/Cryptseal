#include "signing.h"
#include "policy.h"
#include <cryptseal/internal/operation.h>
namespace cryptseal {
namespace {
constexpr std::array<Byte, 4> magic{'C', 'S', 'S', 1};
constexpr size_t prefix_size = 5;
NativeCapabilities available(const uint32_t required) {
    validate_requirements(required);
    const auto report = signing_platform.probe();
    require_candidate(report);
    require_policy(report, required, signing_platform.assessable_capabilities);
    return report;
}
} // namespace
SigningKeyState SigningKeyState::create(const View name, const uint32_t required) {
    validate_requirements(required);
    require_label(name);
    SigningKeyState key;
    key.algorithm = signing_platform.algorithm;
    key.session = signing_platform.session != nullptr ? signing_platform.session() : nullptr;
    auto report = available(required);
    const auto reference = signing_platform.create(name, report);
    try {
        checkpoint();
        require_policy(report, required);
        require(!reference.empty() && reference.size() <= CS_MAX_REFERENCE - prefix_size,
                CS_PLATFORM_ERROR);
        key.reference.reserve(prefix_size + reference.size());
        key.reference.insert(key.reference.end(), magic.begin(), magic.end());
        key.reference.push_back(static_cast<Byte>(report.backend));
        key.reference.insert(key.reference.end(), reference.begin(), reference.end());
        key.capabilities = report;
    } catch (...) {
        try {
            signing_platform.delete_key(reference);
        } catch (const Error& error) {
            if (error.status != CS_UNSUPPORTED || current_operation == nullptr ||
                current_operation->status() == CS_OK)
                throw Error{CS_PLATFORM_ERROR, error.native_detail};
        }
        catch (...) { throw Error{CS_PLATFORM_ERROR}; }
        throw;
    }
    return key;
}
SigningKeyState SigningKeyState::open(const View bytes, const uint32_t required) {
    validate_requirements(required);
    require(bytes.size() > prefix_size && std::equal(magic.begin(), magic.end(), bytes.begin()),
            CS_INVALID_REFERENCE);
    SigningKeyState key;
    key.algorithm = signing_platform.algorithm;
    key.session = signing_platform.session != nullptr ? signing_platform.session() : nullptr;
    auto report = available(required);
    require(bytes[4] == report.backend, CS_WRONG_KEY);
    signing_platform.open(bytes.subspan(prefix_size), report);
    require_policy(report, required);
    key.reference.assign(bytes.begin(), bytes.end());
    key.capabilities = report;
    return key;
}
NativeCapabilities SigningKeyState::probe_for_policy(const uint32_t required) {
    validate_requirements(required);
    const auto session = signing_platform.session ? signing_platform.session() : nullptr;
    return preflight(signing_platform.probe(), required, signing_platform.assessable_capabilities);
}
void SigningKeyState::delete_reference(const View bytes) {
    require(bytes.size() > prefix_size && std::equal(magic.begin(), magic.end(), bytes.begin()),
            CS_INVALID_REFERENCE);
    require(signing_platform.backend != CS_BACKEND_NONE && signing_platform.delete_key != nullptr,
            CS_UNSUPPORTED);
    require(bytes[4] == signing_platform.backend, CS_WRONG_KEY);
    const auto session = signing_platform.session ? signing_platform.session() : nullptr;
    signing_platform.delete_key(bytes.subspan(prefix_size));
}
Bytes SigningKeyState::public_key() const {
    auto bytes = signing_platform.public_key(native_reference());
    require(!bytes.empty() && bytes.size() <= CS_MAX_PUBLIC_KEY, CS_PLATFORM_ERROR);
    return bytes;
}
Bytes SigningKeyState::sign(const View message) const {
    auto signature = signing_platform.sign(native_reference(), message);
    require(!signature.empty() && signature.size() <= CS_MAX_SIGNATURE, CS_PLATFORM_ERROR);
    return signature;
}
void SigningKeyState::delete_credential() const { signing_platform.delete_key(native_reference()); }
} // namespace cryptseal
