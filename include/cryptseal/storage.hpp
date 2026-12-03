#pragma once

#include <cryptseal/fido.hpp>

namespace cryptseal {

/** An encryption credential handle. Destruction closes the handle, not the credential. */
class SecureKey final {
    using Handle = detail::Handle<cs_key, cs_key_close>;
public:
    [[nodiscard]] static Preflight probe(const KeyPolicy policy = {}) {
        detail::require_abi();
        cs_capabilities report{};
        detail::check(cs_probe_for_policy(detail::mask(policy), &report));
        return {policy, detail::decode(report)};
    }
    [[nodiscard]] static Preflight probe_fido(const FidoDevice& device, const KeyPolicy policy = {}) {
        detail::require_abi();
        cs_capabilities report{};
        const auto path = detail::device_path(device.path);
        detail::check(cs_fido_probe_for_policy(path.c_str(), detail::mask(policy), &report));
        return {policy, detail::decode(report)};
    }
    static void delete_reference(const ByteView reference) {
        detail::require_abi();
        detail::check(cs_key_delete_reference(reference.data(), reference.size()));
    }
    SecureKey(const SecureKey&) = delete;
    SecureKey& operator=(const SecureKey&) = delete;
    SecureKey(SecureKey&&) noexcept = default;
    SecureKey& operator=(SecureKey&&) noexcept = default;

    [[nodiscard]] static SecureKey create(const std::string_view label = {}, const KeyPolicy policy = {}) {
        detail::require_abi();
        cs_key* value = nullptr;
        const auto status = cs_key_create_named(reinterpret_cast<const std::uint8_t*>(label.data()),
            label.size(), detail::mask(policy), &value);
        return SecureKey(Handle::adopt(status, value));
    }
    [[nodiscard]] static SecureKey open(const ByteView reference, const KeyPolicy policy = {}) {
        detail::require_abi();
        cs_key* value = nullptr;
        const auto status = cs_key_open(reference.data(), reference.size(), detail::mask(policy), &value);
        return SecureKey(Handle::adopt(status, value));
    }
    [[nodiscard]] static SecureKey create_fido(const FidoDevice& device, const std::string_view label = {},
                                              const KeyPolicy policy = {}, const FidoAuthentication& authentication = {}) {
        detail::require_abi();
        const auto path = detail::device_path(device.path);
        cs_key* value = nullptr;
        const auto status = cs_fido_create(path.c_str(), reinterpret_cast<const std::uint8_t*>(label.data()),
            label.size(), authentication.pin_.data(), authentication.pin_.size(), detail::mask(policy), &value);
        return SecureKey(Handle::adopt(status, value));
    }
    [[nodiscard]] static SecureKey open_fido(const FidoDevice& device, const ByteView reference,
                                            const KeyPolicy policy = {}) {
        detail::require_abi();
        const auto path = detail::device_path(device.path);
        cs_key* value = nullptr;
        const auto status = cs_fido_open(path.c_str(), reference.data(), reference.size(), detail::mask(policy), &value);
        return SecureKey(Handle::adopt(status, value));
    }
    [[nodiscard]] Capabilities capabilities() const {
        cs_capabilities report{};
        detail::check(cs_key_capabilities(handle_.get(), &report));
        return detail::decode(report);
    }
    [[nodiscard]] ByteBuffer reference() const {
        detail::Buffer output;
        detail::check(cs_key_reference(handle_.get(), &output.value));
        return output.copy(CS_MAX_REFERENCE);
    }
    [[nodiscard]] ByteBuffer protect(const ByteView data, const ByteView aad = {}, const FidoAuthentication& authentication = {}) const {
        detail::Buffer output;
        detail::check(cs_protect_with_pin(handle_.get(), data.data(), data.size(), aad.data(), aad.size(),
            authentication.pin_.data(), authentication.pin_.size(), &output.value));
        return output.copy(CS_MAX_CIPHERTEXT);
    }
    [[nodiscard]] ByteBuffer unprotect(const ByteView ciphertext, const ByteView aad = {}, const FidoAuthentication& authentication = {}) const {
        detail::Buffer output;
        detail::check(cs_unprotect_with_pin(handle_.get(), ciphertext.data(), ciphertext.size(), aad.data(), aad.size(),
            authentication.pin_.data(), authentication.pin_.size(), &output.value));
        return output.copy(CS_MAX_PAYLOAD);
    }
    void check_gate() const { detail::check(cs_key_check_gate(handle_.get())); }
    void delete_credential() { detail::check(cs_key_delete(handle_.get())); close(); }
    void close() noexcept { handle_.close(); }
    [[nodiscard]] bool is_open() const noexcept { return handle_.is_open(); }

private:
    explicit SecureKey(Handle handle) noexcept : handle_(std::move(handle)) {}
    Handle handle_;
};

} // namespace cryptseal
