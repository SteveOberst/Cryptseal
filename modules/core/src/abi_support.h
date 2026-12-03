#pragma once
#include "owned_buffer.h"
#include <new>
#include <string>

namespace cryptseal::abi {
void set_native_detail(const uint32_t detail) noexcept;
template <class Function> cs_status boundary(const Function &function) noexcept {
    set_native_detail(0);
    try {
        function();
        return CS_OK;
    } catch (const Error &error) {
        set_native_detail(error.native_detail);
        return error.status;
    } catch (const std::bad_alloc &) {
        return CS_OUT_OF_MEMORY;
    } catch (...) {
        return CS_PLATFORM_ERROR;
    }
}
inline View input(const Byte *data, const size_t size, const size_t limit) {
    require(size <= limit, CS_LIMIT_EXCEEDED);
    require(data != nullptr || size == 0, CS_INVALID_ARGUMENT);
    return {data, size};
}
template <class T> void clear(T *out) {
    require(out != nullptr, CS_INVALID_ARGUMENT);
    *out = {};
}
inline void output(const View data, cs_buffer *out) {
    OwnedBuffer buffer(data.size());
    std::ranges::copy(data, buffer.bytes().begin());
    buffer.release(out);
}
inline std::string device_path(const char *path) {
    require(path != nullptr, CS_INVALID_ARGUMENT);
    size_t size = 0;
    while (size <= CS_MAX_DEVICE_PATH && path[size] != '\0')
        ++size;
    require(size != 0, CS_INVALID_ARGUMENT);
    require(size <= CS_MAX_DEVICE_PATH, CS_LIMIT_EXCEEDED);
    return {path, size};
}
} // namespace cryptseal::abi
