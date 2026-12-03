#pragma once

#include <cryptseal/common.hpp>

#include <memory>
#include <utility>

namespace cryptseal::detail {

inline void require_abi() {
    if (cs_abi_version() != CS_ABI_VERSION)
        throw std::runtime_error("Cryptseal ABI version mismatch");
}

inline void check(const cs_status status) {
    if (status != CS_OK) {
        const auto native_detail = cs_last_native_detail();
        throw NativeError(static_cast<Status>(status), native_detail);
    }
}

inline Capabilities decode(const cs_capabilities& report) noexcept {
    return {static_cast<Backend>(report.backend), static_cast<Availability>(report.availability),
        static_cast<Status>(report.reason), static_cast<Capability>(report.enforced),
        static_cast<Capability>(report.reported), static_cast<Capability>(report.unavailable), report.native_detail};
}

template <class Type, auto Release>
struct Deleter {
    void operator()(Type* value) const noexcept { Release(value); }
};

/** An owning, move-only slot. Callers serialize operations and close themselves. */
template <class Type, auto Release>
class Handle final {
public:
    static Handle adopt(const cs_status status, Type* value) {
        Handle handle(value);
        check(status);
        if (value == nullptr) throw NativeError(Status::PLATFORM_ERROR);
        return handle;
    }
    Handle(Handle&&) noexcept = default;
    Handle& operator=(Handle&&) noexcept = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    [[nodiscard]] Type* get() const {
        if (!value_) throw std::logic_error("Cryptseal key is closed");
        return value_.get();
    }
    [[nodiscard]] bool is_open() const noexcept { return value_ != nullptr; }
    void close() noexcept { value_.reset(); }

private:
    explicit Handle(Type* value) noexcept : value_(value) {}
    std::unique_ptr<Type, Deleter<Type, Release>> value_;
};

class Buffer final {
public:
    cs_buffer value{};
    Buffer() = default;
    Buffer(const Buffer&) = delete;
    Buffer& operator=(const Buffer&) = delete;
    ~Buffer() { cs_buffer_free(&value); }

    [[nodiscard]] ByteBuffer copy(const std::size_t limit) const {
        if (value.size > limit || (value.size != 0 && value.data == nullptr))
            throw NativeError(Status::PLATFORM_ERROR);
        if (value.size == 0) return {};
        return {value.data, value.data + value.size};
    }
};

inline std::uint32_t mask(const KeyPolicy policy) noexcept {
    return static_cast<std::uint32_t>(policy.required);
}

} // namespace cryptseal::detail
