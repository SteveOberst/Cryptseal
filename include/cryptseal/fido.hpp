#pragma once

#include <cryptseal/abi/fido.h>
#include <cryptseal/detail/native.hpp>

#include <algorithm>
#include <string_view>

namespace cryptseal {

struct FidoDevice {
    std::string path;
    [[nodiscard]] static std::vector<FidoDevice> discover();
};

namespace detail {
inline std::string device_path(const std::string_view path) {
    if (path.find('\0') != std::string_view::npos)
        throw std::invalid_argument("Device path contains NUL");
    if (path.size() > CS_MAX_DEVICE_PATH) throw NativeError(Status::LIMIT_EXCEEDED);
    return std::string(path);
}
}

inline std::vector<FidoDevice> FidoDevice::discover() {
    detail::require_abi();
    detail::Buffer output;
    detail::check(cs_fido_devices(&output.value));
    const auto bytes = output.copy(CS_MAX_DEVICE_LIST);
    std::vector<FidoDevice> result;
    for (auto begin = bytes.begin(); begin != bytes.end();) {
        const auto end = std::find(begin, bytes.end(), 0);
        if (end == bytes.end() || begin == end) throw NativeError(Status::PLATFORM_ERROR);
        std::string path(begin, end);
        result.push_back({std::move(path)});
        begin = end + 1;
    }
    return result;
}

} // namespace cryptseal
