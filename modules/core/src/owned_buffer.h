#pragma once
#include <cryptseal/internal/backend.h>
#include <cstdlib>
#include <utility>

namespace cryptseal {
inline void release_allocation(cs_buffer &buffer) noexcept {
    if (buffer.data != nullptr) {
        wipe({buffer.data, buffer.size});
        std::free(buffer.data);
    }
    buffer = {};
}
// One allocation passes from an operation to the ABI without copying plaintext.
class OwnedBuffer final {
    cs_buffer value_{};

  public:
    explicit OwnedBuffer(const size_t size) {
        if (size == 0)
            return;
        value_.data = static_cast<Byte *>(std::malloc(size));
        require(value_.data != nullptr, CS_OUT_OF_MEMORY);
        value_.size = size;
    }
    OwnedBuffer(const OwnedBuffer &) = delete;
    OwnedBuffer &operator=(const OwnedBuffer &) = delete;
    OwnedBuffer(OwnedBuffer &&other) noexcept : value_(std::exchange(other.value_, {})) {}
    ~OwnedBuffer() { release_allocation(value_); }
    [[nodiscard]] Output bytes() const noexcept { return {value_.data, value_.size}; }
    void release(cs_buffer *out) noexcept { *out = std::exchange(value_, {}); }
};
} // namespace cryptseal
