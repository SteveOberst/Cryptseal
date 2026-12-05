#pragma once

#include <cryptseal/abi/signing.h>
#include <cryptseal/provider.hpp>

#include <string_view>

namespace cryptseal {

enum class SigningAlgorithm : std::uint32_t {
    RSA_PKCS1_SHA256 = CS_SIGNING_RSA_PKCS1_SHA256, ECDSA_P256_SHA256 = CS_SIGNING_ECDSA_P256_SHA256
};

/** An immutable algorithm and validated DER public key, independent of a credential. */
class SigningPublicKey final {
public:
    [[nodiscard]] static SigningPublicKey from_der(const SigningAlgorithm algorithm, const ByteView der) {
        detail::require_abi();
        detail::check(cs_signing_public_key_validate(static_cast<uint32_t>(algorithm), der.data(), der.size()));
        return SigningPublicKey(algorithm, ByteBuffer(der.begin(), der.end()));
    }
    [[nodiscard]] SigningAlgorithm algorithm() const noexcept { return algorithm_; }
    [[nodiscard]] ByteBuffer export_der() const { return der_; }
    friend bool operator==(const SigningPublicKey& left, const SigningPublicKey& right) {
        return left.algorithm_ == right.algorithm_ && left.der_ == right.der_;
    }
    [[nodiscard]] bool verify(const ByteView data, const ByteView signature) const {
        const auto status = cs_verify(static_cast<uint32_t>(algorithm_), der_.data(), der_.size(),
            data.data(), data.size(), signature.data(), signature.size());
        if (status == CS_INVALID_SIGNATURE) return false;
        detail::check(status);
        return true;
    }
private:
    SigningPublicKey(SigningAlgorithm algorithm, ByteBuffer der) : algorithm_(algorithm), der_(std::move(der)) {}
    SigningAlgorithm algorithm_;
    ByteBuffer der_;
};

/** A signing-only credential handle, independent of encrypted-data keys. */
class SigningKey final {
    using Handle = detail::Handle<cs_signing_key, cs_signing_key_close>;
public:
    [[nodiscard]] static Preflight probe(const KeyPolicy policy = {}, const KeyProvider& provider = {}) {
        detail::require_abi();
        const auto required = detail::mask(policy);
        if (!provider.path_.empty())
            return {policy, {Backend::FIDO2, Availability::UNSUPPORTED, Status::UNSUPPORTED}};
        cs_capabilities report{};
        detail::check(cs_signing_probe_for_policy(required, &report));
        return {policy, detail::decode(report)};
    }
    static void delete_reference(const ByteView reference) {
        detail::require_abi();
        detail::check(cs_signing_key_delete_reference(reference.data(), reference.size()));
    }
    SigningKey(const SigningKey&) = delete;
    SigningKey& operator=(const SigningKey&) = delete;
    SigningKey(SigningKey&&) noexcept = default;
    SigningKey& operator=(SigningKey&&) noexcept = default;

    [[nodiscard]] static SigningKey create(const std::string_view label = {}, const KeyPolicy policy = {},
                                          const KeyProvider& provider = {}, const Authentication& authentication = {},
                                          const OperationOptions& options = {}) {
        detail::require_abi();
        const auto required = detail::mask(policy);
        if (!provider.path_.empty()) throw NativeError(Status::UNSUPPORTED);
        if (!authentication.pin_.empty()) throw NativeError(Status::INVALID_ARGUMENT);
        cs_signing_key* value = nullptr;
        const auto* name = reinterpret_cast<const std::uint8_t*>(label.data());
        const auto status = options.value_
            ? cs_signing_key_create_with_options(name, label.size(), required, options.value_.get(), &value)
            : cs_signing_key_create(name, label.size(), required, &value);
        return SigningKey(Handle::adopt(status, value));
    }
    [[nodiscard]] static SigningKey open(const ByteView reference, const KeyPolicy policy = {},
                                        const KeyProvider& provider = {}) {
        detail::require_abi();
        const auto required = detail::mask(policy);
        if (!provider.path_.empty()) throw NativeError(Status::UNSUPPORTED);
        cs_signing_key* value = nullptr;
        const auto status = cs_signing_key_open(reference.data(), reference.size(), required, &value);
        return SigningKey(Handle::adopt(status, value));
    }
    [[nodiscard]] Capabilities capabilities() const {
        cs_capabilities report{};
        detail::check(cs_signing_key_capabilities(handle_.get(), &report));
        return detail::decode(report);
    }
    [[nodiscard]] SigningAlgorithm algorithm() const {
        std::uint32_t result{};
        detail::check(cs_signing_key_algorithm(handle_.get(), &result));
        return static_cast<SigningAlgorithm>(result);
    }
    [[nodiscard]] ByteBuffer reference() const {
        detail::Buffer output;
        detail::check(cs_signing_key_reference(handle_.get(), &output.value));
        return output.copy(CS_MAX_REFERENCE);
    }
    [[nodiscard]] SigningPublicKey public_key() const {
        detail::Buffer output;
        detail::check(cs_signing_public_key(handle_.get(), &output.value));
        return SigningPublicKey::from_der(algorithm(), output.copy(CS_MAX_PUBLIC_KEY));
    }
    [[nodiscard]] ByteBuffer sign(const ByteView data, const Authentication& authentication = {},
                                  const OperationOptions& options = {}) const {
        if (!authentication.pin_.empty()) throw NativeError(Status::INVALID_ARGUMENT);
        detail::Buffer output;
        detail::check(options.value_
            ? cs_sign_with_options(handle_.get(), data.data(), data.size(), options.value_.get(), &output.value)
            : cs_sign(handle_.get(), data.data(), data.size(), &output.value));
        return output.copy(CS_MAX_SIGNATURE);
    }
    void delete_credential() { detail::check(cs_signing_key_delete(handle_.get())); close(); }
    void close() noexcept { handle_.close(); }
    [[nodiscard]] bool is_open() const noexcept { return handle_.is_open(); }

private:
    explicit SigningKey(Handle handle) noexcept : handle_(std::move(handle)) {}
    Handle handle_;
};

} // namespace cryptseal
