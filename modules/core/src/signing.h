#pragma once
#include <cryptseal/internal/signing_backend.h>
namespace cryptseal {
struct SigningKeyState final {
    SigningKeyState() = default;
    SigningKeyState(const SigningKeyState &) = delete;
    SigningKeyState &operator=(const SigningKeyState &) = delete;
    SigningKeyState(SigningKeyState &&) noexcept = default;
    SigningKeyState &operator=(SigningKeyState &&) noexcept = default;
    std::shared_ptr<void> session;
    Bytes reference;
    NativeCapabilities capabilities{};
    uint32_t algorithm = CS_SIGNING_NONE;
    static SigningKeyState create(const View label, const uint32_t required);
    static SigningKeyState open(const View reference, const uint32_t required);
    static NativeCapabilities probe_for_policy(uint32_t required);
    static void delete_reference(View reference);
    [[nodiscard]] View native_reference() const { return View(reference).subspan(5); }
    [[nodiscard]] Bytes public_key() const;
    [[nodiscard]] Bytes sign(const View message) const;
    void delete_credential() const;
};
} // namespace cryptseal
