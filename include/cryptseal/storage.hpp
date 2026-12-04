#pragma once

#include <cryptseal/provider.hpp>

namespace cryptseal {

/** An encryption credential handle. Destruction closes the handle, not the credential. */
class SecureKey final {
    using Handle = detail::Handle<cs_key, cs_key_close>;
public:
    [[nodiscard]] static Preflight probe(const KeyPolicy policy = {}, const KeyProvider& provider = {}) {
        detail::require_abi();
        cs_capabilities report{};
        const auto required = detail::mask(policy);
        detail::check(provider.path_.empty() ? cs_probe_for_policy(required, &report)
            : cs_fido_probe_for_policy(provider.path_.c_str(), required, &report));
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

    [[nodiscard]] static SecureKey create(const std::string_view label = {}, const KeyPolicy policy = {},
                                         const KeyProvider& provider = {}, const Authentication& authentication = {},
                                         const OperationOptions& options = {}) {
        detail::require_abi();
        const auto required = detail::mask(policy);
        if (provider.path_.empty() && !authentication.pin_.empty()) throw NativeError(Status::INVALID_ARGUMENT);
        cs_key* value = nullptr;
        const auto* name = reinterpret_cast<const std::uint8_t*>(label.data());
        if (options.value_) {
            if (!provider.path_.empty()) throw NativeError(Status::UNSUPPORTED);
            const auto status = cs_key_create_with_options(name, label.size(), required,
                                                            options.value_.get(), &value);
            return SecureKey(Handle::adopt(status, value));
        }
        const auto status = provider.path_.empty() ? cs_key_create_named(name, label.size(), required, &value)
            : cs_fido_create(provider.path_.c_str(), name, label.size(), authentication.pin_.data(),
                             authentication.pin_.size(), required, &value);
        return SecureKey(Handle::adopt(status, value));
    }
    [[nodiscard]] static SecureKey open(const ByteView reference, const KeyPolicy policy = {},
                                       const KeyProvider& provider = {}) {
        detail::require_abi();
        cs_key* value = nullptr;
        const auto required = detail::mask(policy);
        const auto status = provider.path_.empty() ? cs_key_open(reference.data(), reference.size(), required, &value)
            : cs_fido_open(provider.path_.c_str(), reference.data(), reference.size(), required, &value);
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
    [[nodiscard]] ByteBuffer protect(const ByteView data, const ByteView aad = {},
                                     const Authentication& authentication = {}, const OperationOptions& options = {}) const {
        detail::Buffer output;
        if (options.value_) {
            if (!authentication.pin_.empty()) throw NativeError(Status::INVALID_ARGUMENT);
            detail::check(cs_protect_with_options(handle_.get(), data.data(), data.size(), aad.data(),
                                                  aad.size(), options.value_.get(), &output.value));
            return output.copy(CS_MAX_CIPHERTEXT);
        }
        detail::check(cs_protect_with_pin(handle_.get(), data.data(), data.size(), aad.data(), aad.size(),
            authentication.pin_.data(), authentication.pin_.size(), &output.value));
        return output.copy(CS_MAX_CIPHERTEXT);
    }
    [[nodiscard]] ByteBuffer unprotect(const ByteView ciphertext, const ByteView aad = {},
                                       const Authentication& authentication = {}, const OperationOptions& options = {}) const {
        detail::Buffer output;
        if (options.value_) {
            if (!authentication.pin_.empty()) throw NativeError(Status::INVALID_ARGUMENT);
            detail::check(cs_unprotect_with_options(handle_.get(), ciphertext.data(), ciphertext.size(),
                                                    aad.data(), aad.size(), options.value_.get(), &output.value));
            return output.copy(CS_MAX_PAYLOAD);
        }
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
