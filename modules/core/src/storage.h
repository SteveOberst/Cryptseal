#pragma once
#include "owned_buffer.h"
#include <string>
namespace cryptseal {
struct StorageKey final {
    StorageKey() = default;
    StorageKey(const StorageKey &) = delete;
    StorageKey &operator=(const StorageKey &) = delete;
    StorageKey(StorageKey &&) noexcept = default;
    StorageKey &operator=(StorageKey &&) noexcept = default;
    std::shared_ptr<void> session;
    const Platform* selected = nullptr;
    Bytes reference;
    NativeCapabilities capabilities{};
    std::array<Byte, key_size> fingerprint{};
    std::string device_path;
    static StorageKey create(const View label, const uint32_t required);
    static StorageKey open(const View reference, const uint32_t required);
    static StorageKey create_fido(std::string path, const View label, const View pin,
                                  const uint32_t required);
    static StorageKey open_fido(std::string path, const View reference, const uint32_t required);
    static NativeCapabilities probe_for_policy(uint32_t required);
    static void delete_reference(View reference);
    [[nodiscard]] bool external() const { return capabilities.backend == CS_BACKEND_FIDO2; }
    [[nodiscard]] size_t capsule_size() const {
        return external() ? key_size : selected->capsule_size;
    }
    [[nodiscard]] View platform_reference() const { return View(reference).subspan(5); }
    [[nodiscard]] OwnedBuffer protect(const View plain, const View context,
                                      const View password) const;
    [[nodiscard]] OwnedBuffer unprotect(const View bytes, const View context,
                                        const View password) const;
    void check_gate() const;
    void delete_credential() const;
};
} // namespace cryptseal
