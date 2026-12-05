#pragma once

#include <cryptseal/abi/fido.h>
#include <cryptseal/detail/native.hpp>

#include <algorithm>
#include <string>
#include <vector>

namespace cryptseal {

/** Optional context for a single storage or signing call. Cancel from another thread. */
class OperationOptions final {
public:
    OperationOptions() = default;
    [[nodiscard]] static OperationOptions create(std::string_view reason = {},
                                                 std::uint32_t timeout_ms = {},
                                                 std::uint64_t parent_window = {}) {
        detail::require_abi();
        cs_operation* operation = nullptr;
        detail::check(cs_operation_create(reinterpret_cast<const std::uint8_t*>(reason.data()),
                                           reason.size(), parent_window, timeout_ms, &operation));
        OperationOptions options;
        options.value_ = std::shared_ptr<cs_operation>(operation, cs_operation_close);
        return options;
    }

    void cancel() const noexcept { cs_operation_cancel(value_.get()); }

private:
    friend class SecureKey;
    friend class SigningKey;
    std::shared_ptr<cs_operation> value_;
};

/** An opaque provider selection, not a credential or an authentication session. */
class KeyProvider final {
public:
    KeyProvider() = default;
    [[nodiscard]] static KeyProvider system() { return {}; }
    [[nodiscard]] static std::vector<KeyProvider> discover();
    [[nodiscard]] std::string display_name() const {
        return name_.empty() ? "System authentication" : name_;
    }
    /** Whether this adapter accepts application-supplied PIN input, not a PIN requirement. */
    [[nodiscard]] bool accepts_pin_input() const noexcept { return !path_.empty(); }

private:
    friend class SecureKey;
    friend class SigningKey;
    std::string path_;
    std::string name_;
};

inline std::vector<KeyProvider> KeyProvider::discover() {
    detail::require_abi();
    std::vector<KeyProvider> result{system()};
    detail::Buffer output;
    const auto status = cs_fido_devices(&output.value);
    if (status == CS_UNSUPPORTED) return result;
    detail::check(status);
    const auto bytes = output.copy(CS_MAX_DEVICE_LIST);
    for (auto begin = bytes.begin(); begin != bytes.end();) {
        const auto end = std::find(begin, bytes.end(), 0);
        if (end == bytes.end() || begin == end ||
            static_cast<std::size_t>(end - begin) > CS_MAX_DEVICE_PATH)
            throw NativeError(Status::PLATFORM_ERROR);
        KeyProvider provider;
        provider.path_.assign(begin, end);
        provider.name_ = "Authenticator " + std::to_string(result.size());
        result.push_back(std::move(provider));
        begin = end + 1;
    }
    return result;
}

} // namespace cryptseal
