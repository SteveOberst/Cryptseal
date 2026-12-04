#pragma once

#include <cryptseal/cryptseal.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <span>
#include <memory>
#include <vector>

namespace cryptseal {

using Byte = uint8_t;
using Bytes = std::vector<Byte>;
using View = std::span<const Byte>;
using Output = std::span<Byte>;
using NativeCapabilities = cs_capabilities;

constexpr size_t key_size = 32;
constexpr size_t nonce_size = 12;
constexpr size_t tag_size = 16;
constexpr uint32_t all_capabilities = (CS_SILENT_OPERATIONS << 1) - 1;

struct Error final : std::exception {
    cs_status status;
    uint32_t native_detail;

    explicit Error(cs_status code, uint32_t detail = 0) noexcept
        : status(code), native_detail(detail) {}

    const char* what() const noexcept override { return "Cryptseal operation failed"; }
};

inline void require(const bool condition, const cs_status status) {
    if (!condition) throw Error{status};
}

void wipe(Output bytes) noexcept;

template <size_t Size>
struct Secret {
    std::array<Byte, Size> bytes{};
    Secret() = default;
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    ~Secret() { wipe(bytes); }
};

constexpr size_t max_capsule = 4096;

struct Platform {
    uint8_t backend{};
    size_t capsule_size{};
    NativeCapabilities (*probe)() = nullptr;
    Bytes (*create)(View label, NativeCapabilities& capabilities) = nullptr;
    void (*open)(View reference, NativeCapabilities& capabilities) = nullptr;
    void (*protect_key)(View reference, Output capsule, Output key) = nullptr;
    void (*unprotect_key)(View reference, View capsule, Output key) = nullptr;
    cs_status (*check_gate)(View reference) = nullptr;
    void (*delete_key)(View reference) = nullptr;
    uint32_t assessable_capabilities = 0;
    std::shared_ptr<void> (*session)() = nullptr;
};

extern const Platform platform;
// Select before enrollment; reopening always follows the stored wire identity.
const Platform& storage_platform(uint32_t required);
const Platform& storage_platform_for(uint32_t backend);
void random(Output output);
void sha256(View input, Output digest);
void aead(bool encrypt, View key, View nonce, View aad, View input, Output output, Output tag);

} // namespace cryptseal
